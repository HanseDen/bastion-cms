//! Malicious test extension: allocates memory until growing fails. The host must stop it at
//! its memory limit and stay available for other calls.
#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;

#[global_allocator]
static ALLOC: dlmalloc::GlobalDlmalloc = dlmalloc::GlobalDlmalloc;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

wit_bindgen::generate!({
    world: "hook-extension",
    path: "../../crates/bastioncms-casemate/wit",
});



struct Extension;

impl Guest for Extension {
    fn before_save(
        _title: alloc::string::String,
        _slug: alloc::string::String,
        _teaser: Option<alloc::string::String>,
    ) -> Result<(), alloc::string::String> {
        let mut hoard: Vec<Box<[u8; 65536]>> = Vec::new();
        loop {
            hoard.push(core::hint::black_box(Box::new([1u8; 65536])));
        }
    }
}

export!(Extension);
