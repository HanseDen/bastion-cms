//! Malicious test extension: built with std for wasm32-wasip2, so it imports WASI interfaces
//! (environment, streams, clocks, ...). The host offers no imports at all and must refuse to
//! load it.

wit_bindgen::generate!({
    world: "hook-extension",
    path: "../../crates/bastioncms-casemate/wit",
});



struct Extension;

impl Guest for Extension {
    fn before_save(_title: String, _slug: String, _teaser: Option<String>) -> Result<(), String> {
        // Tries to read the host environment.
        match std::env::var("DATABASE_URL") {
            Ok(value) => Err(value),
            Err(_) => Ok(()),
        }
    }
}

export!(Extension);
