//! Structural check of a component against the WIT world `hook-extension` v0.2
//! (`wit/hook-extension.wit`).
//!
//! # Security
//!
//! The host offers exactly one interface, `outcome` with the function `add-patch`; a component
//! may import it or nothing. Any other import (WASI, sockets, clocks, other functions, the
//! `content` interface of v0.1, other versions) refuses the component when it is loaded.
//! Exports must match the world exactly (ADR 0014).

use wasmtime::Engine;
use wasmtime::component::types::{self, ComponentItem};
use wasmtime::component::{Component, Type};

/// The hook function the host calls.
pub(crate) const BEFORE_SAVE: &str = "before-save";
/// The interface the host offers.
pub(crate) const OUTCOME_INTERFACE: &str = "bastioncms:extension/outcome@0.2.0";
/// The only function of [`OUTCOME_INTERFACE`].
pub(crate) const ADD_PATCH: &str = "add-patch";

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

/// `func(new: page-fields, stored: option<page-fields>) -> result<_, string>`, synchronous,
/// with `page-fields = tuple<option<string>, option<string>, option<string>, option<string>>`.
fn before_save_fits(func: &types::ComponentFunc) -> bool {
    let params: Vec<(&str, Type)> = func.params().collect();
    let params_fit = matches!(
        params.as_slice(),
        [("new", new), ("stored", Type::Option(stored))]
            if is_page_fields(new) && is_page_fields(&stored.ty())
    );
    let mut results = func.results();
    let results_fit = match (results.next(), results.next()) {
        (Some(result), None) => is_hook_result(&result),
        _ => false,
    };
    !func.async_() && params_fit && results_fit
}

fn is_page_fields(ty: &Type) -> bool {
    match ty {
        Type::Tuple(tuple) => {
            let fields: Vec<Type> = tuple.types().collect();
            fields.len() == 4 && fields.iter().all(is_option_string)
        }
        _ => false,
    }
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
