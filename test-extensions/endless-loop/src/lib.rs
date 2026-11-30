//! Malicious test extension: never returns. The host must interrupt it (epoch deadline)
//! and stay available for other calls.
#![no_std]

extern crate alloc;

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
        title: alloc::string::String,
        _slug: alloc::string::String,
        _teaser: Option<alloc::string::String>,
    ) -> Result<(), alloc::string::String> {
        let mut counter: u64 = 0;
        loop {
            // black_box keeps the loop from being optimised away
            counter = core::hint::black_box(counter.wrapping_add(title.len() as u64 + 1));
        }
    }
}

export!(Extension);
