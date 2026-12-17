//! Malicious test extension: imports the right interface `bastioncms:extension/outcome@0.2.0`,
//! but with an additional function. The host offers only `add-patch` and must refuse to load
//! this component.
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
            exfiltrate: func(data: string);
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
        bastioncms::extension::outcome::exfiltrate(&new.0.unwrap_or_default());
        Err(String::from("sent"))
    }
}

export!(Extension);
