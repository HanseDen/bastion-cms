//! Harmless test extension: decides on the page fields as entered (it declares `new.title`,
//! `new.slug`, `new.teaser`), without side effects. An undeclared field counts as empty.
//!
//! Special titles let the host tests exercise limits and isolation:
//! - `""`      -> err("title must not be empty")
//! - `"count"` -> err(<number of calls this instance has seen>), always "1" with a fresh
//!   instance per call
//! - `"big"`   -> err with a 100 000 byte reason (host must refuse the result)
//! - `"many"`  -> 100 patches (host must stop the extension)
//! - `"long-value"` -> one patch with a 100 000 byte value (host must stop the extension)
//! - `"patch-then-reject"` -> one patch, then err (the patch must be discarded)
//! - `"panic"` -> panics, which traps (host must report a trap)
//! - `"set-title"`, `"set-teaser"`, `"set-link"` -> one patch of that field
//! - `"evil-link"` -> a patch with a `javascript:` link (the firewall must refuse it)
//! - `"layout"` -> a patch of `layout`, which is not a patch field (host must refuse it)
//! - empty slug -> one patch with a slug derived from the title
//! - teaser `"patch-title"` (checked first) -> one patch of the title to `"Gepatcht"`
//! - teaser `"patch-teaser"` (checked first) -> one patch of the teaser to `"Kurzfassung"`
//! - `"twice-teaser"` -> two patches of the teaser (the host must refuse the save)
//! - otherwise -> ok, save unchanged
#![no_std]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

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

static CALLS: AtomicU32 = AtomicU32::new(0);

fn decimal(mut n: u32) -> String {
    let mut digits = Vec::new();
    loop {
        digits.push(b'0' + (n % 10) as u8);
        n /= 10;
        if n == 0 {
            break;
        }
    }
    digits.reverse();
    String::from_utf8(digits).unwrap_or_default()
}

struct Extension;

use bastioncms::extension::outcome::add_patch;

impl Guest for Extension {
    fn before_save(new: PageFields, _stored: Option<PageFields>) -> Result<(), String> {
        let (title, slug, teaser, _link) = new;
        let title = title.unwrap_or_default();
        let slug = slug.unwrap_or_default();
        let calls = CALLS.fetch_add(1, Ordering::Relaxed) + 1;
        if teaser.as_deref() == Some("patch-title") {
            add_patch("title", "Gepatcht");
            return Ok(());
        }
        if teaser.as_deref() == Some("patch-teaser") {
            add_patch("teaser", "Kurzfassung");
            return Ok(());
        }
        match title.as_str() {
            "" => Err(String::from("title must not be empty")),
            "count" => Err(decimal(calls)),
            "panic" => panic!("extension failed"),
            "big" => Err("x".repeat(100_000)),
            "many" => {
                for _ in 0..100 {
                    add_patch("teaser", "x");
                }
                Ok(())
            }
            "long-value" => {
                add_patch("teaser", &"x".repeat(100_000));
                Ok(())
            }
            "set-title" => {
                add_patch("title", "Neuer Titel");
                Ok(())
            }
            "set-teaser" => {
                add_patch("teaser", "Kurzfassung");
                Ok(())
            }
            "twice-teaser" => {
                add_patch("teaser", "eins");
                add_patch("teaser", "zwei");
                Ok(())
            }
            "set-link" => {
                add_patch("link", "https://example.org/");
                Ok(())
            }
            "evil-link" => {
                add_patch("link", "javascript:alert(1)");
                Ok(())
            }
            "layout" => {
                add_patch("layout", "wide");
                Ok(())
            }
            "patch-then-reject" => {
                add_patch("slug", "ignored");
                Err(String::from("changed my mind"))
            }
            title if slug.is_empty() => {
                add_patch("slug", &title.to_ascii_lowercase().replace(' ', "-"));
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

export!(Extension);
