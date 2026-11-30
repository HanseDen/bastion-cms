//! Structural check of a component against the WIT world `hook-extension` v0
//! (`wit/hook-extension.wit`).
//!
//! # Security
//!
//! The host offers exactly two interfaces, `outcome` with the function `add-patch` and
//! `content` with the function `get`; a component may import either or both. Any other import
//! (WASI, sockets, clocks, other functions, other versions) refuses the component when it is
//! loaded. Exports must match the world exactly.

use wasmtime::Engine;
use wasmtime::component::types::{self, ComponentItem};
use wasmtime::component::{Component, Type};

/// The hook function the host calls.
pub(crate) const BEFORE_SAVE: &str = "before-save";
/// The interface the host offers.
pub(crate) const OUTCOME_INTERFACE: &str = "bastioncms:extension/outcome@0.1.0";
/// The only function of [`OUTCOME_INTERFACE`].
pub(crate) const ADD_PATCH: &str = "add-patch";
/// The read interface the host offers.
pub(crate) const CONTENT_INTERFACE: &str = "bastioncms:extension/content@0.1.0";
/// The only function of [`CONTENT_INTERFACE`].
pub(crate) const GET: &str = "get";

/// Why a component does not fit the world.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WorldMismatch {
    /// The component imports something the host does not offer.
    Import,
    /// The exports differ from the world.
    Export,
}

pub(crate) fn check(engine: &Engine, component: &Component) -> Result<(), WorldMismatch> {
    let ty = component.component_type();
    for (name, import) in ty.imports(engine) {
        let expected: Option<(&str, TypeCheck)> = match name {
            OUTCOME_INTERFACE => Some((ADD_PATCH, add_patch_fits)),
            CONTENT_INTERFACE => Some((GET, get_fits)),
            _ => None,
        };
        let offered = expected.is_some_and(|(function_name, fits)| {
            matches!(&import.ty, ComponentItem::ComponentInstance(instance) if {
                let mut functions = instance.exports(engine);
                matches!(
                    (functions.next(), functions.next()),
                    (Some((name, function)), None)
                        if name == function_name
                            && matches!(&function.ty, ComponentItem::ComponentFunc(f) if fits(f))
                )
            })
        });
        if !offered {
            return Err(WorldMismatch::Import);
        }
    }
    let mut exports = ty.exports(engine);
    let fits = match (exports.next(), exports.next()) {
        (Some((name, export)), None) if name == BEFORE_SAVE => {
            matches!(&export.ty, ComponentItem::ComponentFunc(func) if before_save_fits(func))
        }
        _ => false,
    };
    if fits {
        Ok(())
    } else {
        Err(WorldMismatch::Export)
    }
}

/// Structural check of one host function.
type TypeCheck = fn(&types::ComponentFunc) -> bool;

/// `func(page: u64) -> option<tuple<string, string, string, option<string>>>`, synchronous.
fn get_fits(func: &types::ComponentFunc) -> bool {
    let params: Vec<(&str, Type)> = func.params().collect();
    let mut results = func.results();
    let result_fits = match (results.next(), results.next()) {
        (Some(Type::Option(option)), None) => match option.ty() {
            Type::Tuple(tuple) => {
                let fields: Vec<Type> = tuple.types().collect();
                matches!(
                    fields.as_slice(),
                    [kind, title, slug, teaser]
                        if is_string(kind) && is_string(title) && is_string(slug)
                            && is_option_string(teaser)
                )
            }
            _ => false,
        },
        _ => false,
    };
    !func.async_() && matches!(params.as_slice(), [("page", Type::U64)]) && result_fits
}

/// `func(field: string, value: string)`, synchronous, no result.
fn add_patch_fits(func: &types::ComponentFunc) -> bool {
    let params: Vec<(&str, Type)> = func.params().collect();
    !func.async_()
        && func.results().len() == 0
        && matches!(
            params.as_slice(),
            [("field", field), ("value", value)] if is_string(field) && is_string(value)
        )
}

/// `func(title: string, slug: string, teaser: option<string>) -> result<_, string>`,
/// synchronous.
fn before_save_fits(func: &types::ComponentFunc) -> bool {
    let params: Vec<(&str, Type)> = func.params().collect();
    let params_fit = matches!(
        params.as_slice(),
        [("title", title), ("slug", slug), ("teaser", teaser)]
            if is_string(title) && is_string(slug) && is_option_string(teaser)
    );
    let mut results = func.results();
    let results_fit = match (results.next(), results.next()) {
        (Some(result), None) => is_hook_result(&result),
        _ => false,
    };
    !func.async_() && params_fit && results_fit
}

fn is_string(ty: &Type) -> bool {
    matches!(ty, Type::String)
}

fn is_option_string(ty: &Type) -> bool {
    matches!(ty, Type::Option(option) if is_string(&option.ty()))
}

fn is_hook_result(ty: &Type) -> bool {
    matches!(ty, Type::Result(result)
        if result.ok().is_none() && matches!(result.err(), Some(err) if is_string(&err)))
}
