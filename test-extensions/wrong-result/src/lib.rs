//! Malicious test extension: `before-save` returns `result<string, string>` instead of
//! `result<_, string>`. The host must refuse to load it (review P0-09, N3).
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
        package bastioncms:extension@0.1.0;

        interface outcome {
            add-patch: func(field: string, value: string);
        }

        world hook-extension {
            import outcome;
            export before-save: func(title: string, slug: string, teaser: option<string>)
                -> result<string, string>;
        }
    ",
});

struct Extension;

impl Guest for Extension {
    fn before_save(title: String, _slug: String, _teaser: Option<String>) -> Result<String, String> {
        Ok(title)
    }
}

export!(Extension);
