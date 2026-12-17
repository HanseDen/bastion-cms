//! Test extension for declared inputs (ADR 0014). Reports exactly what the host handed over,
//! so the host tests can check that an extension sees its declared inputs and nothing else.
//!
//! - new title `"copy"` -> proposes the stored title (or `-`) as teaser and accepts (data flow
//!   from the stored state into a patch)
//! - otherwise -> err("<new> ; <stored>"), where `<new>` is `title|slug|teaser|link` with `-`
//!   for every `none`, and `<stored>` is the same for the stored fields or `none`
#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::String;

#[global_allocator]
static ALLOC: dlmalloc::GlobalDlmalloc = dlmalloc::GlobalDlmalloc;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

wit_bindgen::generate!({
    world: "hook-extension",
    path: "../../crates/bastioncms-casemate/wit",
});

use bastioncms::extension::outcome::add_patch;

struct Extension;

fn show(field: &Option<String>) -> &str {
    field.as_deref().unwrap_or("-")
}

fn report((title, slug, teaser, link): &PageFields) -> String {
    format!(
        "{}|{}|{}|{}",
        show(title),
        show(slug),
        show(teaser),
        show(link)
    )
}

impl Guest for Extension {
    fn before_save(new: PageFields, stored: Option<PageFields>) -> Result<(), String> {
        if new.0.as_deref() == Some("copy") {
            let title = stored.and_then(|stored| stored.0);
            add_patch("teaser", title.as_deref().unwrap_or("-"));
            return Ok(());
        }
        let stored = stored.as_ref().map_or_else(|| String::from("none"), report);
        Err(format!("{} ; {stored}", report(&new)))
    }
}

export!(Extension);
