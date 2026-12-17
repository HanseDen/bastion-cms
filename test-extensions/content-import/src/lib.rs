//! Malicious test extension: the world 0.2.0, plus the read interface `content` that version
//! 0.1 had. The host offers no function to read content and must refuse to load it (ADR 0014).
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

        interface content {
            get: func(page: u64) -> option<tuple<string, string, string, option<string>>>;
        }

        world hook-extension {
            import outcome;
            import content;
            type page-fields = tuple<option<string>, option<string>, option<string>, option<string>>;
            export before-save: func(new: page-fields, stored: option<page-fields>)
                -> result<_, string>;
        }
    ",
});

struct Extension;

impl Guest for Extension {
    fn before_save(_new: PageFields, _stored: Option<PageFields>) -> Result<(), String> {
        match bastioncms::extension::content::get(4) {
            Some((_, title, _, _)) => Err(title),
            None => Ok(()),
        }
    }
}

export!(Extension);
