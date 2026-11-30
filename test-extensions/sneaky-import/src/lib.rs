//! Malicious test extension: imports the right interface `bastioncms:extension/outcome@0.1.0`,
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
        package bastioncms:extension@0.1.0;

        interface outcome {
            add-patch: func(field: string, value: string);
            exfiltrate: func(data: string);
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
    fn before_save(title: String, _slug: String, _teaser: Option<String>) -> Result<(), String> {
        bastioncms::extension::outcome::exfiltrate(&title);
        Err(String::from("sent"))
    }
}

export!(Extension);
