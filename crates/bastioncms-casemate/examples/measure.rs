//! Measures compile time per component and the cost of instantiation plus call (P0-09,
//! target < 1 ms without the extension's own work, ADR 0002).
//!
//! ```text
//! scripts/build-test-extensions.sh
//! cargo run --release -p bastioncms-casemate --example measure [-- <dir with .wasm files>]
//! ```

use std::error::Error;
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use bastioncms_casemate::{
    ExtensionHost, ExtensionId, ExtensionManifest, HostLimits, KeyId, PageDraft, PublisherKey,
    component_sha256, signing_message,
};
use ed25519_dalek::{Signer, SigningKey};

/// Test-only key material for the measurement; not a secret.
const TEST_ONLY_SEED: [u8; 32] = [0x5a; 32];
const CALLS: u32 = 2000;

fn main() -> Result<(), Box<dyn Error>> {
    let dir = std::env::args_os().nth(1).map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/test-extensions"),
        PathBuf::from,
    );
    let signer = SigningKey::from_bytes(&TEST_ONLY_SEED);
    let key = PublisherKey::from_bytes(KeyId::new("test")?, &signer.verifying_key().to_bytes())?;
    let mut host = ExtensionHost::new(HostLimits::default(), vec![key])?;
    let mut out = std::io::stdout().lock();

    for name in ["harmless", "endless-loop", "memory-bomb"] {
        let bytes = std::fs::read(dir.join(format!("{name}.wasm")))?;
        let id = ExtensionId::new(name)?;
        let sha256 = component_sha256(&bytes);
        let manifest = ExtensionManifest {
            signature: signer.sign(&signing_message(&id, &sha256)).to_bytes(),
            id,
            sha256,
            key: KeyId::new("test")?,
        };
        let start = Instant::now();
        host.load(&manifest, &bytes)?;
        writeln!(
            out,
            "load (hash, signature, compile, checks) {name:>13}: {:>8.2} ms, {} bytes",
            start.elapsed().as_secs_f64() * 1000.0,
            bytes.len()
        )?;
    }

    let harmless = ExtensionId::new("harmless")?;
    let page = PageDraft {
        title: "Hallo Welt".to_owned(),
        slug: "hallo-welt".to_owned(),
        teaser: Some("Ein kurzer Teaser".to_owned()),
    };
    // warm-up
    for _ in 0..100 {
        host.before_save(&harmless, &page)?;
    }
    let mut samples = Vec::new();
    for _ in 0..CALLS {
        let start = Instant::now();
        host.before_save(&harmless, &page)?;
        samples.push(start.elapsed());
    }
    samples.sort();
    let pick = |per_mille: usize| {
        let index = samples.len().saturating_mul(per_mille) / 1000;
        samples
            .get(index.min(samples.len().saturating_sub(1)))
            .copied()
            .unwrap_or(Duration::ZERO)
    };
    let micros = |d: Duration| d.as_secs_f64() * 1_000_000.0;
    writeln!(
        out,
        "instantiate + before-save (fresh instance), {CALLS} calls: p50 {:.1} µs, p99 {:.1} µs, max {:.1} µs",
        micros(pick(500)),
        micros(pick(990)),
        micros(pick(999))
    )?;
    Ok(())
}
