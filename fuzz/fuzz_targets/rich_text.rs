#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| bastioncms_fuzz::rich_text::check(data));
