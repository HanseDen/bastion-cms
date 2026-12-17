//! Malicious test extension: imports the right `outcome@0.2.0`, but its page fields are a
//! tuple of three, and `stored` is not optional. The host must refuse to load it (review
//! part 3, L2).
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
            type page-fields = tuple<option<string>, option<string>, option<string>>;
            export before-save: func(new: page-fields, stored: page-fields)
                -> result<_, string>;
        }
    ",
});

struct Extension;

impl Guest for Extension {
    fn before_save(new: PageFields, _stored: PageFields) -> Result<(), String> {
        bastioncms::extension::outcome::add_patch("slug", &new.1.unwrap_or_default());
        Ok(())
    }
}

export!(Extension);
