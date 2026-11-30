//! Malicious test extension: proposes the same 1 KiB patch a million times. The host must stop
//! it after MAX_PATCHES patches instead of copying a gigabyte into host memory (review P0-09,
//! H1).
#![no_std]

extern crate alloc;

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

struct Extension;

impl Guest for Extension {
    fn before_save(_title: String, _slug: String, _teaser: Option<String>) -> Result<(), String> {
        // one string in guest memory, proposed a million times
        let value = "x".repeat(1024);
        for _ in 0..1_000_000 {
            bastioncms::extension::outcome::add_patch("teaser", &value);
        }
        Ok(())
    }
}

export!(Extension);
