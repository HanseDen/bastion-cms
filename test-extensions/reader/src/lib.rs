//! Test extension for `content.get` (P0-10). Reads pages and reports what it saw as the reject
//! reason, so the host tests can check exactly what the host handed over.
//!
//! Titles:
//! - `"read:<id>"` -> err("<kind>|<title>|<slug>|<teaser or ->") or err("none")
//! - `"copy:<id>"` -> reads the page and proposes its title as teaser (data flow into a patch)
//! - `"flood"`     -> calls `get` 1000 times (the host must stop it after its read limit)
//! - `"echo:..."`  -> err("<title>|<slug>|<teaser or ->"): what the hook was handed (P0-21, M1)
//! - otherwise     -> ok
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

use bastioncms::extension::content::get;
use bastioncms::extension::outcome::add_patch;

struct Extension;

fn page_id(text: &str) -> u64 {
    text.parse().unwrap_or(0)
}

impl Guest for Extension {
    fn before_save(title: String, slug: String, teaser: Option<String>) -> Result<(), String> {
        if title.starts_with("echo:") {
            return Err(format!("{title}|{slug}|{}", teaser.as_deref().unwrap_or("-")));
        }
        if let Some(id) = title.strip_prefix("read:") {
            return Err(match get(page_id(id)) {
                Some((kind, title, slug, teaser)) => format!(
                    "{kind}|{title}|{slug}|{}",
                    teaser.as_deref().unwrap_or("-")
                ),
                None => String::from("none"),
            });
        }
        if let Some(id) = title.strip_prefix("copy:") {
            if let Some((_, title, _, _)) = get(page_id(id)) {
                add_patch("teaser", &title);
            }
            return Ok(());
        }
        if title == "flood" {
            for _ in 0..1000 {
                let _ = get(1);
            }
        }
        Ok(())
    }
}

export!(Extension);
