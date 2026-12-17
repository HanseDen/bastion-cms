//! Measures compile time per component and the cost of saving a page through the hooks
//! (P0-09/P0-10, ADR 0002): with no hook and with one hook on a fresh instance; the difference
//! is the cost of instantiation plus call (target < 1 ms without the extension's own work).
//!
//! ```text
//! scripts/build-test-extensions.sh
//! cargo run --release -p bastioncms-casemate --example measure [-- <dir with .wasm files>]
//! ```

use std::error::Error;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bastioncms_casemate::{
    Capabilities, ContentKind, ExtensionHost, ExtensionId, ExtensionManifest, HookChain,
    HostLimits, InputField, Inputs, KeyId, PublisherKey, SaveRequest, component_sha256,
    save_page_with_hooks_in_memory, signing_message,
};
use bastioncms_domain::{PageId, PageTree, PrincipalId, SiteId};
use bastioncms_keep::InMemoryContentStore;
use bastioncms_portcullis::{
    DeploymentBase, PageInput, PageSchema, PageSchemaSpec, SchemaVersion, TextLimits,
};
use bastioncms_warden::{EditContent, Grant, PolicyEngine, PolicyVersion, Scope};
use ed25519_dalek::{Signer, SigningKey};

/// Test-only key material for the measurement; not a secret.
const TEST_ONLY_SEED: [u8; 32] = [0x5a; 32];
const CALLS: u32 = 2000;

/// Loads the measured extensions and reports the time per component. Every hook declares the
/// fields as entered, like a typical checking hook.
fn load_extensions(
    host: &mut ExtensionHost,
    signer: &SigningKey,
    dir: &std::path::Path,
    out: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    for name in ["harmless", "endless-loop", "memory-bomb"] {
        let bytes = std::fs::read(dir.join(format!("{name}.wasm")))?;
        let id = ExtensionId::new(name)?;
        let sha256 = component_sha256(&bytes);
        let capabilities = Capabilities::none().allow_read(ContentKind::new("page")?);
        let inputs = Inputs::none()
            .with(InputField::NewTitle)
            .with(InputField::NewSlug)
            .with(InputField::NewTeaser);
        let manifest = ExtensionManifest {
            signature: signer
                .sign(&signing_message(&id, &sha256, &capabilities, &inputs))
                .to_bytes(),
            id,
            sha256,
            capabilities,
            inputs,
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
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let dir = std::env::args_os().nth(1).map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/test-extensions"),
        PathBuf::from,
    );
    let signer = SigningKey::from_bytes(&TEST_ONLY_SEED);
    let key = PublisherKey::from_bytes(KeyId::new("test")?, &signer.verifying_key().to_bytes())?;
    let mut host = ExtensionHost::new(HostLimits::default(), vec![key])?;
    let mut out = std::io::stdout().lock();

    load_extensions(&mut host, &signer, &dir, &mut out)?;

    let host = Arc::new(host);
    let site = SiteId::new(1);
    let editor = PrincipalId::new(1);
    let (mut store, schema) = site_with_pages(site, editor)?;

    // the pipeline needs the multi-thread runtime (ADR 0010)
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .build()?;
    let harmless = ExtensionId::new("harmless")?;
    for (label, hooks) in [
        ("save without hooks           ", vec![]),
        ("save with one hook (harmless)", vec![harmless.clone()]),
    ] {
        let chain = HookChain::new(Arc::clone(&host), hooks)?;
        let mut save = || {
            let page = PageId::new(2);
            let expected = store.revision(site, page);
            runtime.block_on(async {
                save_page_with_hooks_in_memory(
                    &mut store,
                    &chain,
                    &schema,
                    SaveRequest {
                        principal: editor,
                        site,
                        page,
                        input: PageInput {
                            title: "Hallo Welt".to_owned(),
                            slug: "hallo-welt".to_owned(),
                            teaser: Some("Ein kurzer Teaser".to_owned()),
                            link: None,
                            layout: "standard".to_owned(),
                        },
                        expected,
                    },
                )
                .await
            })
        };
        // warm-up
        for _ in 0..100 {
            save()?;
        }
        let mut samples = Vec::new();
        for _ in 0..CALLS {
            let start = Instant::now();
            save()?;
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
            "{label}, 1000 pages, {CALLS} saves: p50 {:.1} µs, p99 {:.1} µs, max {:.1} µs",
            micros(pick(500)),
            micros(pick(990)),
            micros(pick(999))
        )?;
    }
    Ok(())
}

/// A site with 1000 pages; `editor` may edit all of them.
fn site_with_pages(
    site: SiteId,
    editor: PrincipalId,
) -> Result<(InMemoryContentStore, PageSchema), Box<dyn Error>> {
    let mut tree = PageTree::new(site, PageId::new(1));
    for raw in 2..=1000 {
        tree.insert(PageId::new(raw), PageId::new(1))?;
    }
    let policy = PolicyEngine::new(
        PolicyVersion::new(1),
        vec![Grant::new::<EditContent>(editor, Scope::Site(site))],
    );
    let schema = PageSchema::new(
        &DeploymentBase::new(TextLimits::hard_maximum(), 2048, 64),
        SchemaVersion::new(1),
        PageSchemaSpec {
            title: TextLimits::default(),
            teaser: TextLimits::default(),
            max_slug_len: 64,
            max_link_bytes: 2048,
            layouts: vec!["standard".to_owned()],
        },
    );
    let mut store = InMemoryContentStore::new(policy, schema.clone());
    store.add_site(PrincipalId::new(1000), tree)?;
    Ok((store, schema))
}
