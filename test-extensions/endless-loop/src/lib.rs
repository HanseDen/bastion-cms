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
        new: PageFields,
        _stored: Option<PageFields>,
    ) -> Result<(), alloc::string::String> {
        let title = new.0.unwrap_or_default();
        let mut counter: u64 = 0;
        loop {
            // black_box keeps the loop from being optimised away
            counter = core::hint::black_box(counter.wrapping_add(title.len() as u64 + 1));
        }
    }
}

export!(Extension);
