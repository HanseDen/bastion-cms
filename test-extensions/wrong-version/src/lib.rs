//! Malicious test extension: imports `outcome` in version 0.2.1 instead of 0.2.0. The host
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
        package bastioncms:extension@0.2.1;

        interface outcome {
            add-patch: func(field: string, value: string);
        }

        world hook-extension {
            import outcome;
            type page-fields = tuple<option<string>, option<string>, option<string>, option<string>>;
            export before-save: func(new: page-fields, stored: option<page-fields>)
                -> result<_, string>;
        }
    ",
});

struct Extension;

impl Guest for Extension {
    fn before_save(new: PageFields, _stored: Option<PageFields>) -> Result<(), String> {
        bastioncms::extension::outcome::add_patch("slug", &new.1.unwrap_or_default());
        Ok(())
    }
}

export!(Extension);
