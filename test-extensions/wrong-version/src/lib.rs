//! Malicious test extension: imports `outcome` in version 0.1.1 instead of 0.1.0. The host
//! offers only the exact version and must refuse to load it (review P0-09, N3).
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
        package bastioncms:extension@0.1.1;

        interface outcome {
            add-patch: func(field: string, value: string);
        }

        world hook-extension {
            import outcome;
            export before-save: func(title: string, slug: string, teaser: option<string>)
                -> result<_, string>;
        }
    ",
});

struct Extension;

impl Guest for Extension {
    fn before_save(_title: String, slug: String, _teaser: Option<String>) -> Result<(), String> {
        bastioncms::extension::outcome::add_patch("slug", &slug);
        Ok(())
    }
}

export!(Extension);
