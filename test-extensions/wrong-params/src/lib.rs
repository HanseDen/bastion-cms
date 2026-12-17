//! Malicious test extension: imports the right `outcome@0.2.0`, but exports `before-save` with
//! the parameters of world 0.1 (title, slug, teaser). The host must refuse to load it
//! (ADR 0014, Nr. 3; review part 3, L2).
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
