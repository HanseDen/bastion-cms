#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| bastioncms_fuzz::plain_text::check(data));
