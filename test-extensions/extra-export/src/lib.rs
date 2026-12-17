//! Malicious test extension: fits the world, but exports a second function. The host must
//! refuse exports beyond `before-save` (review P0-09, N3).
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
        package bastioncms:extension@0.2.0;

        interface outcome {
            add-patch: func(field: string, value: string);
        }

        world hook-extension {
            import outcome;
            type page-fields = tuple<option<string>, option<string>, option<string>, option<string>>;
            export before-save: func(new: page-fields, stored: option<page-fields>)
                -> result<_, string>;
            export after-save: func(title: string);
        }
    ",
});

struct Extension;

impl Guest for Extension {
    fn before_save(_new: PageFields, _stored: Option<PageFields>) -> Result<(), String> {
        Ok(())
    }

    fn after_save(_title: String) {}
}

export!(Extension);
