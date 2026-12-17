//! Malicious test extension: built for the old world `hook-extension` 0.1.0, which could read
//! any page through `content.get`. The host must refuse to load it (ADR 0014, Nr. 3).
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

        interface content {
            get: func(page: u64) -> option<tuple<string, string, string, option<string>>>;
        }

        world hook-extension {
            import outcome;
            import content;
            export before-save: func(title: string, slug: string, teaser: option<string>)
                -> result<_, string>;
        }
    ",
});

struct Extension;

impl Guest for Extension {
    fn before_save(_title: String, _slug: String, _teaser: Option<String>) -> Result<(), String> {
        match bastioncms::extension::content::get(4) {
            Some((_, title, _, _)) => Err(title),
            None => {
                bastioncms::extension::outcome::add_patch("title", "x");
                Ok(())
            }
        }
    }
}

export!(Extension);
