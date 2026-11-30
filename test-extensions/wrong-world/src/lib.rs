//! Malicious test extension: exports `before-save` with a different signature than the world
//! `hook-extension`. The host must refuse to load it.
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
    inline: "
        package bastioncms:wrong@0.1.0;
        world wrong {
            export before-save: func(title: string) -> bool;
        }
    ",
});

struct Extension;

impl Guest for Extension {
    fn before_save(title: String) -> bool {
        !title.is_empty()
    }
}

export!(Extension);
