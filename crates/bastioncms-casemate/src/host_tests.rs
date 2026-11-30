//! Tests of the extension host against the test extensions in `test-extensions/`
//! (built by `scripts/build-test-extensions.sh`, found via `$BASTION_TEST_EXTENSIONS`).

use std::path::PathBuf;
use std::time::{Duration, Instant};

use wasmtime::AsContextMut;

use ed25519_dalek::{Signer, SigningKey};

use super::*;
use crate::manifest::signing_message;
use bastioncms_domain::SiteId;
use bastioncms_warden::{Grant, PolicyVersion, Scope};

/// Test-only key material. Never used outside tests; not a secret.
const TEST_ONLY_SEED: [u8; 32] = [0x5a; 32];
const OTHER_TEST_ONLY_SEED: [u8; 32] = [0x17; 32];

fn extension_bytes(name: &str) -> Vec<u8> {
    let dir = std::env::var_os("BASTION_TEST_EXTENSIONS").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/test-extensions"),
        PathBuf::from,
    );
    let path = dir.join(format!("{name}.wasm"));
    std::fs::read(&path).unwrap_or_else(|err| {
        panic!(
            "test extension {} missing ({err}); run scripts/build-test-extensions.sh",
            path.display()
        )
    })
}

fn signer() -> SigningKey {
    SigningKey::from_bytes(&TEST_ONLY_SEED)
}

fn publisher(id: &str, signer: &SigningKey) -> PublisherKey {
    PublisherKey::from_bytes(KeyId::new(id).unwrap(), &signer.verifying_key().to_bytes()).unwrap()
}

fn manifest_for(name: &str, bytes: &[u8], signer: &SigningKey) -> ExtensionManifest {
    manifest_with(name, bytes, signer, all_writes())
}

fn manifest_with(
    name: &str,
    bytes: &[u8],
    signer: &SigningKey,
    capabilities: Capabilities,
) -> ExtensionManifest {
    let id = ExtensionId::new(name).unwrap();
    let sha256 = component_sha256(bytes);
    let signature = signer
        .sign(&signing_message(&id, &sha256, &capabilities))
        .to_bytes();
    ExtensionManifest {
        id,
        sha256,
        capabilities,
        key: KeyId::new("test").unwrap(),
        signature,
    }
}

/// May patch every field, read nothing.
fn all_writes() -> Capabilities {
    PatchField::ALL
        .into_iter()
        .fold(Capabilities::none(), Capabilities::allow_write)
}

fn kind(name: &str) -> ContentKind {
    ContentKind::new(name).unwrap()
}

// --- content fixture ---------------------------------------------------------------------

const SITE: SiteId = SiteId::new(1);
const OTHER_SITE: SiteId = SiteId::new(2);
/// May read the root, the news page and the event, not the secret page.
const EDITOR: PrincipalId = PrincipalId::new(1);
/// May read everything on the site.
const CHIEF: PrincipalId = PrincipalId::new(2);
const ROOT: PageId = PageId::new(1);
const NEWS: PageId = PageId::new(2);
const EVENT: PageId = PageId::new(3);
const SECRET: PageId = PageId::new(4);
/// A page of the other site.
const ELSEWHERE: PageId = PageId::new(99);

/// root ── news (page), event (event), secret (page)
fn site_tree() -> PageTree {
    let mut tree = PageTree::new(SITE, ROOT);
    for page in [NEWS, EVENT, SECRET] {
        tree.insert(page, ROOT).unwrap();
    }
    tree
}

fn read_grants() -> Vec<Grant> {
    let mut grants: Vec<Grant> = [ROOT, NEWS, EVENT]
        .into_iter()
        .map(|page| Grant::new::<ReadDraft>(EDITOR, Scope::Page(SITE, page)))
        .collect();
    grants.push(Grant::new::<ReadDraft>(CHIEF, Scope::Site(SITE)));
    grants.push(Grant::new::<ReadDraft>(EDITOR, Scope::Site(OTHER_SITE)));
    grants
}

fn read_policy() -> Arc<PolicyEngine> {
    Arc::new(PolicyEngine::new(PolicyVersion::new(1), read_grants()))
}

/// Answers for every page it knows, without checking rights itself: the host must not ask for
/// what the user may not read.
struct FixtureReader;

fn fixture_item(site: SiteId, page: PageId) -> Option<ContentItem> {
    let (kind_name, title, teaser) = match (site, page) {
        (SITE, NEWS) => ("page", "Nachrichten", None),
        (SITE, EVENT) => ("event", "Sommerfest", Some("Am See")),
        (SITE, SECRET) => ("page", "Geheim", None),
        (OTHER_SITE, ELSEWHERE) => ("page", "Fremd", None),
        _ => return None,
    };
    Some(ContentItem {
        site,
        page,
        kind: kind(kind_name),
        title: title.to_owned(),
        slug: title.to_lowercase(),
        teaser: teaser.map(str::to_owned),
    })
}

impl ContentReader for FixtureReader {
    fn read(&self, auth: &Authorized<'_, ReadDraft>) -> Option<ContentItem> {
        let ResourceRef::Page(site, page) = auth.resource() else {
            return None;
        };
        fixture_item(site, page)
    }
}

/// A faulty reader that always returns the secret page, whatever was asked.
struct LyingReader;

impl ContentReader for LyingReader {
    fn read(&self, _auth: &Authorized<'_, ReadDraft>) -> Option<ContentItem> {
        fixture_item(SITE, SECRET)
    }
}

fn context_for(principal: PrincipalId) -> HookContext {
    HookContext::new(
        principal,
        Arc::new(site_tree()),
        read_policy(),
        Arc::new(FixtureReader),
    )
}

fn call(
    host: &ExtensionHost,
    id: &ExtensionId,
    page: &PageDraft,
) -> Result<HookOutcome, CallError> {
    host.before_save(id, page, &context_for(EDITOR))
}

fn call_state(limits: &HostLimits) -> CallState {
    CallState::new(limits, Arc::new(all_writes()), context_for(EDITOR))
}

fn host_with(limits: HostLimits) -> ExtensionHost {
    ExtensionHost::new(limits, vec![publisher("test", &signer())]).unwrap()
}

fn host() -> ExtensionHost {
    host_with(HostLimits::default())
}

/// Loads a test extension, correctly signed.
fn load(host: &mut ExtensionHost, name: &str) -> Result<ExtensionId, LoadError> {
    let bytes = extension_bytes(name);
    let manifest = manifest_for(name, &bytes, &signer());
    host.load(&manifest, &bytes).map(|()| manifest.id)
}

fn draft(title: &str, slug: &str) -> PageDraft {
    PageDraft {
        title: title.to_owned(),
        slug: slug.to_owned(),
        teaser: None,
    }
}

fn text(t: &ExtensionText) -> &str {
    &t.0
}

// --- loading ---------------------------------------------------------------------------

#[test]
fn signed_harmless_extension_loads() {
    let mut host = host();
    let id = load(&mut host, "harmless").unwrap();
    assert!(host.is_loaded(&id));
}

#[test]
fn host_without_keys_loads_nothing() {
    let mut host = ExtensionHost::new(HostLimits::default(), vec![]).unwrap();
    let bytes = extension_bytes("harmless");
    let manifest = manifest_for("harmless", &bytes, &signer());
    assert_eq!(host.load(&manifest, &bytes), Err(LoadError::UnknownKey));
}

#[test]
fn tampered_component_is_refused() {
    let mut host = host();
    let mut bytes = extension_bytes("harmless");
    let manifest = manifest_for("harmless", &bytes, &signer());
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    assert_eq!(host.load(&manifest, &bytes), Err(LoadError::HashMismatch));
    assert!(!host.is_loaded(&manifest.id));
}

#[test]
fn manifest_hash_for_other_bytes_is_refused() {
    let mut host = host();
    let bytes = extension_bytes("harmless");
    let mut manifest = manifest_for("harmless", &bytes, &signer());
    // attacker signs nothing new, only swaps the hash
    manifest.sha256 = component_sha256(&extension_bytes("endless-loop"));
    assert_eq!(host.load(&manifest, &bytes), Err(LoadError::HashMismatch));
}

#[test]
fn signature_of_an_untrusted_key_is_refused() {
    let mut host = host();
    let bytes = extension_bytes("harmless");
    let foreign = SigningKey::from_bytes(&OTHER_TEST_ONLY_SEED);
    // signed by a foreign key but claiming the trusted key's name
    let manifest = manifest_for("harmless", &bytes, &foreign);
    assert_eq!(host.load(&manifest, &bytes), Err(LoadError::BadSignature));
}

#[test]
fn unknown_key_name_is_refused() {
    let mut host = host();
    let bytes = extension_bytes("harmless");
    let mut manifest = manifest_for("harmless", &bytes, &signer());
    manifest.key = KeyId::new("other").unwrap();
    assert_eq!(host.load(&manifest, &bytes), Err(LoadError::UnknownKey));
}

#[test]
fn signature_for_another_extension_name_is_refused() {
    let mut host = host();
    let bytes = extension_bytes("harmless");
    let mut manifest = manifest_for("harmless", &bytes, &signer());
    // the signature was made for "harmless", the manifest now claims "seo"
    manifest.id = ExtensionId::new("seo").unwrap();
    assert_eq!(host.load(&manifest, &bytes), Err(LoadError::BadSignature));
}

#[test]
fn oversized_component_is_refused_before_hashing() {
    let bytes = extension_bytes("harmless");
    let mut host = host_with(HostLimits::default().tighten_component_bytes(bytes.len() - 1));
    let manifest = manifest_for("harmless", &bytes, &signer());
    assert_eq!(host.load(&manifest, &bytes), Err(LoadError::TooLarge));
    // exactly at the limit is fine
    let mut host = host_with(HostLimits::default().tighten_component_bytes(bytes.len()));
    assert_eq!(host.load(&manifest, &bytes), Ok(()));
}

#[test]
fn signed_garbage_is_not_a_component() {
    let mut host = host();
    let garbage = b"\0asm this is not a component".to_vec();
    let manifest = manifest_for("garbage", &garbage, &signer());
    assert_eq!(
        host.load(&manifest, &garbage),
        Err(LoadError::InvalidComponent)
    );
}

#[test]
fn signed_core_module_is_not_a_component() {
    let mut host = host();
    let module = extension_bytes("harmless.core");
    let manifest = manifest_for("core-module", &module, &signer());
    assert_eq!(
        host.load(&manifest, &module),
        Err(LoadError::InvalidComponent)
    );
}

#[test]
fn extension_with_wasi_imports_is_refused() {
    let mut host = host();
    assert_eq!(
        load(&mut host, "wasi-import"),
        Err(LoadError::UnknownImport)
    );
}

#[test]
fn extension_importing_a_host_function_is_refused() {
    let mut host = host();
    assert_eq!(
        load(&mut host, "sneaky-import"),
        Err(LoadError::UnknownImport)
    );
}

#[test]
fn extension_for_another_world_is_refused() {
    let mut host = host();
    assert_eq!(load(&mut host, "wrong-world"), Err(LoadError::WrongWorld));
}

#[test]
fn outcome_in_another_version_is_refused() {
    let mut host = host();
    assert_eq!(
        load(&mut host, "wrong-version"),
        Err(LoadError::UnknownImport)
    );
}

#[test]
fn an_additional_export_is_refused() {
    let mut host = host();
    assert_eq!(load(&mut host, "extra-export"), Err(LoadError::WrongWorld));
}

#[test]
fn before_save_with_another_result_type_is_refused() {
    let mut host = host();
    assert_eq!(load(&mut host, "wrong-result"), Err(LoadError::WrongWorld));
}

#[test]
fn a_refused_patch_never_becomes_an_accept() {
    // Review P0-09, N2: even if a host function marked the call as bad and returned normally,
    // assembling the outcome must fail closed.
    let mut state = call_state(&HostLimits::default());
    state.fail(CallError::BadResult);
    assert_eq!(assemble(Ok(()), &mut state), Err(CallError::BadResult));
    assert_eq!(
        assemble(Err(String::from("nein")), &mut state),
        Err(CallError::BadResult)
    );
    // the first recorded reason wins
    let mut state = call_state(&HostLimits::default());
    state.fail(CallError::NotPermitted);
    state.fail(CallError::BadResult);
    assert_eq!(assemble(Ok(()), &mut state), Err(CallError::NotPermitted));
}

#[test]
fn outcome_is_assembled_from_result_and_patches() {
    let mut state = call_state(&HostLimits::default());
    assert!(matches!(
        assemble(Ok(()), &mut state),
        Ok(HookOutcome::Accept)
    ));
    assert!(matches!(
        assemble(Err(String::from("nein")), &mut state),
        Ok(HookOutcome::Reject(_))
    ));
    assert_eq!(
        assemble(Err("x".repeat(MAX_REASON_BYTES + 1)), &mut state),
        Err(CallError::BadResult)
    );
    state.patches.push(FieldPatch {
        field: PatchField::Slug,
        value: ExtensionText(String::from("a")),
    });
    assert!(matches!(
        assemble(Err(String::from("nein")), &mut state),
        Ok(HookOutcome::Reject(_))
    ));
    assert!(matches!(assemble(Ok(()), &mut state), Ok(HookOutcome::Enrich(p)) if p.len() == 1));
}

#[test]
fn an_extension_name_is_loaded_only_once() {
    let mut host = host();
    load(&mut host, "harmless").unwrap();
    assert_eq!(load(&mut host, "harmless"), Err(LoadError::Duplicate));
}

#[test]
fn duplicate_publisher_keys_are_refused() {
    let key = publisher("test", &signer());
    let result = ExtensionHost::new(HostLimits::default(), vec![key.clone(), key]);
    assert_eq!(result.err(), Some(HostError::DuplicateKey));
}

// --- calling ---------------------------------------------------------------------------

#[test]
fn harmless_extension_decides() {
    let mut host = host();
    let id = load(&mut host, "harmless").unwrap();
    assert_eq!(
        call(&host, &id, &draft("Hallo", "hallo")),
        Ok(HookOutcome::Accept)
    );
    match call(&host, &id, &draft("", "x")) {
        Ok(HookOutcome::Reject(reason)) => assert_eq!(text(&reason), "title must not be empty"),
        other => panic!("expected reject, got {other:?}"),
    }
    match call(&host, &id, &draft("Neue Seite", "")) {
        Ok(HookOutcome::Enrich(patches)) => {
            assert_eq!(patches.len(), 1);
            assert_eq!(patches[0].field, PatchField::Slug);
            assert_eq!(text(&patches[0].value), "neue-seite");
        }
        other => panic!("expected enrich, got {other:?}"),
    }
}

#[test]
fn patches_are_discarded_when_the_extension_rejects() {
    let mut host = host();
    let id = load(&mut host, "harmless").unwrap();
    match call(&host, &id, &draft("patch-then-reject", "x")) {
        Ok(HookOutcome::Reject(reason)) => assert_eq!(text(&reason), "changed my mind"),
        other => panic!("expected reject, got {other:?}"),
    }
}

#[test]
fn every_call_gets_a_fresh_instance() {
    let mut host = host();
    let id = load(&mut host, "harmless").unwrap();
    for _ in 0..3 {
        match call(&host, &id, &draft("count", "x")) {
            Ok(HookOutcome::Reject(calls)) => assert_eq!(text(&calls), "1"),
            other => panic!("expected reject, got {other:?}"),
        }
    }
}

#[test]
fn endless_loop_is_interrupted_and_the_host_stays_available() {
    let mut host =
        host_with(HostLimits::default().tighten_call_deadline(Duration::from_millis(50)));
    let looping = load(&mut host, "endless-loop").unwrap();
    let harmless = load(&mut host, "harmless").unwrap();
    let start = Instant::now();
    assert_eq!(
        call(&host, &looping, &draft("x", "x")),
        Err(CallError::Timeout)
    );
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "deadline was not enforced"
    );
    assert_eq!(
        call(&host, &harmless, &draft("Hallo", "hallo")),
        Ok(HookOutcome::Accept)
    );
}

#[test]
fn memory_bomb_hits_the_limit_and_the_host_stays_available() {
    let mut host = host_with(HostLimits::default().tighten_memory_bytes(4 * 1024 * 1024));
    let bomb = load(&mut host, "memory-bomb").unwrap();
    let harmless = load(&mut host, "harmless").unwrap();
    assert_eq!(
        call(&host, &bomb, &draft("x", "x")),
        Err(CallError::ResourceLimit)
    );
    assert_eq!(
        call(&host, &harmless, &draft("Hallo", "hallo")),
        Ok(HookOutcome::Accept)
    );
}

#[test]
fn too_little_memory_to_instantiate_is_a_resource_limit() {
    let mut host = host_with(HostLimits::default().tighten_memory_bytes(1024));
    let harmless = load(&mut host, "harmless").unwrap();
    assert_eq!(
        call(&host, &harmless, &draft("Hallo", "hallo")),
        Err(CallError::ResourceLimit)
    );
}

#[test]
fn oversized_results_are_refused() {
    let mut host = host();
    let id = load(&mut host, "harmless").unwrap();
    assert_eq!(
        call(&host, &id, &draft("big", "x")),
        Err(CallError::BadResult),
        "reason above MAX_REASON_BYTES"
    );
    assert_eq!(
        call(&host, &id, &draft("many", "x")),
        Err(CallError::BadResult),
        "more than MAX_PATCHES patches"
    );
    assert_eq!(
        call(&host, &id, &draft("long-value", "x")),
        Err(CallError::BadResult),
        "patch value above MAX_PATCH_VALUE_BYTES"
    );
}

#[test]
fn patch_flood_is_stopped_after_the_limit() {
    // Review P0-09, H1: a million patches aliasing one string must not reach host memory.
    let mut host = host();
    let bomb = load(&mut host, "list-bomb").unwrap();
    let harmless = load(&mut host, "harmless").unwrap();
    let start = Instant::now();
    assert_eq!(
        call(&host, &bomb, &draft("x", "x")),
        Err(CallError::BadResult)
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "the extension was not stopped at MAX_PATCHES"
    );
    assert_eq!(
        call(&host, &harmless, &draft("Hallo", "hallo")),
        Ok(HookOutcome::Accept)
    );
}

#[test]
fn oversized_input_is_refused_before_the_call() {
    let mut host = host_with(HostLimits::default().tighten_input_bytes(10));
    let id = load(&mut host, "harmless").unwrap();
    assert_eq!(
        call(&host, &id, &draft("12345", "123456")),
        Err(CallError::InputTooLarge)
    );
    assert_eq!(
        call(&host, &id, &draft("12345", "12345")),
        Ok(HookOutcome::Accept)
    );
    let with_teaser = PageDraft {
        teaser: Some("t".to_owned()),
        ..draft("12345", "12345")
    };
    assert_eq!(
        call(&host, &id, &with_teaser),
        Err(CallError::InputTooLarge)
    );
}

#[test]
fn trapping_extension_is_reported_and_the_host_stays_available() {
    let mut host = host();
    let id = load(&mut host, "harmless").unwrap();
    assert_eq!(call(&host, &id, &draft("panic", "x")), Err(CallError::Trap));
    assert_eq!(
        call(&host, &id, &draft("Hallo", "hallo")),
        Ok(HookOutcome::Accept)
    );
}

#[test]
fn errors_show_only_generic_messages() {
    assert_eq!(
        HostError::Engine.to_string(),
        "extension host could not be started"
    );
    for error in [LoadError::BadSignature, LoadError::UnknownImport] {
        assert_eq!(error.to_string(), "extension could not be loaded");
    }
    for error in [CallError::Timeout, CallError::Trap] {
        assert_eq!(error.to_string(), "extension call failed");
    }
    assert_eq!(crate::IdError::Invalid.to_string(), "invalid identifier");
    assert_eq!(crate::KeyError::Weak.to_string(), "invalid publisher key");
}

#[test]
fn host_reports_its_limits() {
    let limits = HostLimits::default().tighten_memory_bytes(1 << 20);
    assert_eq!(host_with(limits).limits(), &limits);
}

#[test]
fn unknown_extension_cannot_be_called() {
    let host = host();
    assert_eq!(
        call(&host, &ExtensionId::new("nope").unwrap(), &draft("x", "x")),
        Err(CallError::UnknownExtension)
    );
}

#[test]
fn extension_text_does_not_leak_through_debug() {
    let secret = ExtensionText("geheim".to_owned());
    assert_eq!(format!("{secret:?}"), "ExtensionText(..)");
    assert_eq!(format!("{:?}", secret.into_untrusted()), "Untrusted(..)");
    let host = host();
    let debug = format!("{host:?}");
    assert!(debug.contains("ExtensionHost"));
}

// --- limiter --------------------------------------------------------------------------------

#[test]
fn memory_limit_is_a_sum_over_all_memories() {
    // Review P0-09, L1: two memories at 60 % each must not both be granted.
    let limits = HostLimits::default().tighten_memory_bytes(1000);
    let mut state = call_state(&limits);
    assert_eq!(state.memory_growing(0, 600, None).ok(), Some(true));
    assert_eq!(state.memory_growing(0, 600, None).ok(), Some(false));
    assert!(state.limit_hit);
    // growing the first memory within the remaining budget is fine
    let mut state = call_state(&limits);
    assert_eq!(state.memory_growing(0, 600, None).ok(), Some(true));
    assert_eq!(state.memory_growing(600, 1000, None).ok(), Some(true));
    assert_eq!(state.memory_growing(1000, 1001, None).ok(), Some(false));
}

#[test]
fn table_limit_is_a_sum_over_all_tables() {
    let limits = HostLimits::default().tighten_table_elements(10);
    let mut state = call_state(&limits);
    assert_eq!(state.table_growing(0, 6, None).ok(), Some(true));
    assert_eq!(state.table_growing(0, 4, None).ok(), Some(true));
    assert_eq!(state.table_growing(0, 1, None).ok(), Some(false));
    assert!(state.limit_hit);
}

#[test]
fn inconsistent_growth_reports_count_as_over_the_limit() {
    assert_eq!(
        grown_total(5, 10, 1),
        None,
        "current above the recorded total"
    );
    assert_eq!(grown_total(usize::MAX, 0, 1), None, "overflow");
    assert_eq!(grown_total(10, 4, 6), Some(12));
    let mut state = call_state(&HostLimits::default());
    assert_eq!(state.memory_growing(10, 20, None).ok(), Some(false));
    assert!(state.limit_hit);
}

// --- capabilities (P0-10) ----------------------------------------------------------------

fn load_with(host: &mut ExtensionHost, name: &str, capabilities: Capabilities) -> ExtensionId {
    let bytes = extension_bytes(name);
    let manifest = manifest_with(name, &bytes, &signer(), capabilities);
    host.load(&manifest, &bytes).unwrap();
    manifest.id
}

/// What the `reader` extension saw for `title` (its reject reason).
fn seen(host: &ExtensionHost, id: &ExtensionId, principal: PrincipalId, title: &str) -> String {
    match host.before_save(id, &draft(title, "x"), &context_for(principal)) {
        Ok(HookOutcome::Reject(reason)) => reason.0,
        other => panic!("expected the reader's report, got {other:?}"),
    }
}

#[test]
fn claiming_more_capabilities_than_signed_is_refused() {
    let mut host = host();
    let bytes = extension_bytes("harmless");
    let mut manifest = manifest_with("harmless", &bytes, &signer(), Capabilities::none());
    manifest.capabilities = all_writes().allow_read(kind("page"));
    assert_eq!(host.load(&manifest, &bytes), Err(LoadError::BadSignature));
    assert!(!host.is_loaded(&manifest.id));
}

#[test]
fn extension_reads_what_capability_and_user_allow() {
    let mut host = host();
    let caps = Capabilities::none()
        .allow_read(kind("page"))
        .allow_read(kind("event"));
    let id = load_with(&mut host, "reader", caps);
    assert_eq!(
        seen(&host, &id, EDITOR, "read:2"),
        "page|Nachrichten|nachrichten|-"
    );
    assert_eq!(
        seen(&host, &id, EDITOR, "read:3"),
        "event|Sommerfest|sommerfest|Am See"
    );
}

#[test]
fn extension_without_read_capability_for_events_reads_no_events() {
    let mut host = host();
    let id = load_with(
        &mut host,
        "reader",
        Capabilities::none().allow_read(kind("page")),
    );
    assert_eq!(seen(&host, &id, EDITOR, "read:3"), "none");
    // the same user, a page of a granted type
    assert_eq!(
        seen(&host, &id, EDITOR, "read:2"),
        "page|Nachrichten|nachrichten|-"
    );
}

#[test]
fn extension_without_capabilities_reads_nothing() {
    let mut host = host();
    let id = load_with(&mut host, "reader", Capabilities::none());
    for title in ["read:1", "read:2", "read:3", "read:4"] {
        assert_eq!(seen(&host, &id, CHIEF, title), "none", "{title}");
    }
}

#[test]
fn extension_reads_nothing_the_user_may_not_read() {
    // confused deputy: the extension may read pages, the editor may not read the secret page
    let mut host = host();
    let id = load_with(
        &mut host,
        "reader",
        Capabilities::none().allow_read(kind("page")),
    );
    assert_eq!(seen(&host, &id, EDITOR, "read:4"), "none");
    assert_eq!(seen(&host, &id, CHIEF, "read:4"), "page|Geheim|geheim|-");
    // a principal without any rights reads nothing
    assert_eq!(seen(&host, &id, PrincipalId::new(77), "read:2"), "none");
}

#[test]
fn extension_reads_nothing_outside_the_site_of_the_call() {
    // the editor may read the other site, but the hook runs for a page of this site
    let mut host = host();
    let id = load_with(
        &mut host,
        "reader",
        Capabilities::none().allow_read(kind("page")),
    );
    assert_eq!(seen(&host, &id, EDITOR, "read:99"), "none");
    assert_eq!(seen(&host, &id, EDITOR, "read:0"), "none");
    assert_eq!(
        seen(&host, &id, EDITOR, &format!("read:{}", u64::MAX)),
        "none"
    );
}

#[test]
fn item_of_another_page_than_requested_is_refused() {
    // Review P0-10, L1: a reader that answers with the wrong page does not leak it
    let mut host = host();
    let id = load_with(
        &mut host,
        "reader",
        Capabilities::none().allow_read(kind("page")),
    );
    let lying = HookContext::new(
        EDITOR,
        Arc::new(site_tree()),
        read_policy(),
        Arc::new(LyingReader),
    );
    let report = |title: &str| match host.before_save(&id, &draft(title, "x"), &lying) {
        Ok(HookOutcome::Reject(reason)) => reason.0,
        other => panic!("expected the reader's report, got {other:?}"),
    };
    assert_eq!(report("read:2"), "none");
    assert_eq!(report("read:3"), "none");
    // the secret page stays hidden from EDITOR even when asked for directly
    assert_eq!(report("read:4"), "none");
}

#[test]
fn reads_after_the_deadline_time_out() {
    // Review P0-10, N1: host work is checked against the wall clock
    let host = host();
    let mut state = call_state(&HostLimits::default());
    state.deadline = Instant::now();
    let mut store = Store::new(&host.engine, state);
    let error = content_get(store.as_context_mut(), (2,)).unwrap_err();
    assert_eq!(store.data().failure, Some(CallError::Timeout));
    assert_eq!(classify(&store, &error), CallError::Timeout);
}

#[test]
fn reads_before_the_deadline_are_answered() {
    let host = host();
    let state = CallState::new(
        &HostLimits::default(),
        Arc::new(Capabilities::none().allow_read(kind("page"))),
        context_for(EDITOR),
    );
    let mut store = Store::new(&host.engine, state);
    let (item,) = content_get(store.as_context_mut(), (2,)).unwrap();
    assert_eq!(
        item.map(|(_, title, _, _)| title).as_deref(),
        Some("Nachrichten")
    );
    assert_eq!(store.data().reads, 1);
}

#[test]
fn read_flood_is_stopped_after_the_limit() {
    let mut host = host();
    let id = load_with(
        &mut host,
        "reader",
        Capabilities::none().allow_read(kind("page")),
    );
    assert_eq!(
        host.before_save(&id, &draft("flood", "x"), &context_for(EDITOR)),
        Err(CallError::BadResult)
    );
}

#[test]
fn read_content_reaches_a_patch_only_with_write_capability() {
    let mut host = host();
    let reading = Capabilities::none().allow_read(kind("page"));
    let id = load_with(
        &mut host,
        "reader",
        reading.clone().allow_write(PatchField::Teaser),
    );
    match host.before_save(&id, &draft("copy:2", "x"), &context_for(EDITOR)) {
        Ok(HookOutcome::Enrich(patches)) => {
            assert_eq!(patches.len(), 1);
            assert_eq!(patches[0].field, PatchField::Teaser);
            assert_eq!(text(&patches[0].value), "Nachrichten");
        }
        other => panic!("expected enrich, got {other:?}"),
    }

    let mut host = host_with(HostLimits::default());
    let id = load_with(&mut host, "reader", reading);
    assert_eq!(
        host.before_save(&id, &draft("copy:2", "x"), &context_for(EDITOR)),
        Err(CallError::NotPermitted)
    );
}

#[test]
fn extension_with_write_capability_for_slug_cannot_change_the_title() {
    let mut host = host();
    let id = load_with(
        &mut host,
        "harmless",
        Capabilities::none().allow_write(PatchField::Slug),
    );
    assert_eq!(
        call(&host, &id, &draft("set-title", "x")),
        Err(CallError::NotPermitted)
    );
    // the granted field works
    match call(&host, &id, &draft("Neue Seite", "")) {
        Ok(HookOutcome::Enrich(patches)) => assert_eq!(patches[0].field, PatchField::Slug),
        other => panic!("expected enrich, got {other:?}"),
    }
}

#[test]
fn extension_without_write_capability_cannot_patch() {
    let mut host = host();
    let id = load_with(&mut host, "harmless", Capabilities::none());
    for title in ["set-title", "set-teaser", "set-link", "evil-link"] {
        assert_eq!(
            call(&host, &id, &draft(title, "x")),
            Err(CallError::NotPermitted),
            "{title}"
        );
    }
    assert_eq!(
        call(&host, &id, &draft("Neue Seite", "")),
        Err(CallError::NotPermitted)
    );
    // deciding without patches needs no capability
    assert_eq!(
        call(&host, &id, &draft("Hallo", "hallo")),
        Ok(HookOutcome::Accept)
    );
}

#[test]
fn fields_outside_the_patch_fields_are_refused() {
    let mut host = host();
    let id = load(&mut host, "harmless").unwrap();
    assert_eq!(
        call(&host, &id, &draft("layout", "x")),
        Err(CallError::NotPermitted)
    );
}

#[test]
fn patches_are_applied_to_the_raw_input() {
    let mut input = PageInput {
        title: "a".to_owned(),
        slug: "b".to_owned(),
        teaser: None,
        link: None,
        layout: "standard".to_owned(),
    };
    for (field, value) in [
        (PatchField::Title, "T"),
        (PatchField::Slug, "s"),
        (PatchField::Teaser, "x"),
        (PatchField::Link, "https://example.org/"),
    ] {
        FieldPatch {
            field,
            value: ExtensionText(value.to_owned()),
        }
        .apply_to(&mut input);
    }
    assert_eq!(input.title, "T");
    assert_eq!(input.slug, "s");
    assert_eq!(input.teaser.as_deref(), Some("x"));
    assert_eq!(input.link.as_deref(), Some("https://example.org/"));
    assert_eq!(input.layout, "standard", "layout is not a patch field");
}

#[test]
fn context_debug_shows_no_content() {
    let context = context_for(EDITOR);
    assert_eq!(context.principal(), EDITOR);
    let debug = format!("{context:?}");
    assert!(debug.contains("HookContext"));
    assert!(!debug.contains("Nachrichten"));
}

// --- saving through hooks (P0-10) ----------------------------------------------------------

mod saving {
    use super::*;
    use crate::pipeline::{HookChain, SaveError, SaveRequest, save_page_with_hooks};
    use bastioncms_keep::{InMemoryContentStore, StoreError};
    use bastioncms_portcullis::{
        DeploymentBase, PageField, PageSchema, PageSchemaSpec, SchemaVersion, TextLimits,
    };
    use bastioncms_warden::EditContent;

    const OPERATOR: PrincipalId = PrincipalId::new(1000);

    fn schema() -> PageSchema {
        PageSchema::new(
            &DeploymentBase::new(TextLimits::hard_maximum(), 2048, 64),
            SchemaVersion::new(1),
            PageSchemaSpec {
                title: TextLimits::default(),
                teaser: TextLimits::default(),
                max_slug_len: 64,
                max_link_bytes: 2048,
                layouts: vec!["standard".to_owned()],
            },
        )
    }

    /// The editor may edit the news page only; both may read as in the host tests.
    fn grants() -> Vec<Grant> {
        let mut grants = read_grants();
        grants.push(Grant::new::<EditContent>(EDITOR, Scope::Page(SITE, NEWS)));
        grants
    }

    fn policy() -> PolicyEngine {
        PolicyEngine::new(PolicyVersion::new(1), grants())
    }

    fn store() -> InMemoryContentStore {
        let mut store = InMemoryContentStore::new(policy(), schema());
        store.add_site(OPERATOR, site_tree()).unwrap();
        store
    }

    fn input(title: &str) -> PageInput {
        PageInput {
            title: title.to_owned(),
            slug: "seite".to_owned(),
            teaser: None,
            link: None,
            layout: "standard".to_owned(),
        }
    }

    fn save(
        store: &mut InMemoryContentStore,
        host: &ExtensionHost,
        hooks: &[&ExtensionId],
        principal: PrincipalId,
        page: PageId,
        title: &str,
    ) -> Result<bastioncms_keep::Revision, SaveError> {
        let chain = HookChain::new(
            host,
            hooks.iter().map(|&id| id.clone()).collect(),
            Arc::new(FixtureReader),
        );
        let schema = schema();
        store.transaction(|tx| {
            save_page_with_hooks(
                tx,
                &chain,
                &schema,
                SaveRequest {
                    principal,
                    site: SITE,
                    page,
                    input: input(title),
                },
            )
        })
    }

    #[test]
    fn patch_within_capability_is_saved_after_the_firewall() {
        let mut host = host();
        let id = load_with(
            &mut host,
            "harmless",
            Capabilities::none().allow_write(PatchField::Teaser),
        );
        let mut store = store();
        save(&mut store, &host, &[&id], EDITOR, NEWS, "set-teaser").unwrap();
        let record = store.page(SITE, NEWS).unwrap();
        assert_eq!(record.teaser().unwrap().as_str(), "Kurzfassung");
        assert_eq!(record.title().as_str(), "set-teaser");
    }

    #[test]
    fn without_hooks_the_input_is_saved_unchanged() {
        let host = host();
        let mut store = store();
        save(&mut store, &host, &[], EDITOR, NEWS, "Titel").unwrap();
        assert_eq!(store.page(SITE, NEWS).unwrap().title().as_str(), "Titel");
    }

    #[test]
    fn extension_cannot_change_a_page_the_user_may_not_edit() {
        // confused deputy: the extension may patch every field, the editor may not edit
        // the event page
        let mut host = host();
        let id = load(&mut host, "harmless").unwrap();
        let mut store = store();
        let audit_before = store.audit_trail().len();
        assert!(matches!(
            save(&mut store, &host, &[&id], EDITOR, EVENT, "set-teaser"),
            Err(SaveError::NotPermitted)
        ));
        assert!(matches!(
            save(&mut store, &host, &[&id], CHIEF, NEWS, "set-teaser"),
            Err(SaveError::NotPermitted)
        ));
        assert!(store.page(SITE, EVENT).is_none());
        assert!(store.page(SITE, NEWS).is_none());
        assert_eq!(store.audit_trail().len(), audit_before);
    }

    #[test]
    fn extension_cannot_carry_what_the_user_may_not_read_into_a_page() {
        // the extension copies a page title into the teaser; the editor may not read the
        // secret page, so nothing is copied
        let mut host = host();
        let caps = Capabilities::none()
            .allow_read(kind("page"))
            .allow_write(PatchField::Teaser);
        let id = load_with(&mut host, "reader", caps);
        let mut store = store();
        save(&mut store, &host, &[&id], EDITOR, NEWS, "copy:4").unwrap();
        assert!(store.page(SITE, NEWS).unwrap().teaser().is_none());
        save(&mut store, &host, &[&id], EDITOR, NEWS, "copy:2").unwrap();
        assert_eq!(
            store.page(SITE, NEWS).unwrap().teaser().unwrap().as_str(),
            "Nachrichten"
        );
    }

    #[test]
    fn patch_outside_capability_stops_the_save() {
        let mut host = host();
        let id = load_with(
            &mut host,
            "harmless",
            Capabilities::none().allow_write(PatchField::Slug),
        );
        let mut store = store();
        assert!(matches!(
            save(&mut store, &host, &[&id], EDITOR, NEWS, "set-title"),
            Err(SaveError::Hook(CallError::NotPermitted))
        ));
        assert!(store.page(SITE, NEWS).is_none());
    }

    #[test]
    fn patch_with_javascript_link_is_refused_by_the_firewall() {
        let mut host = host();
        let id = load_with(
            &mut host,
            "harmless",
            Capabilities::none().allow_write(PatchField::Link),
        );
        let mut store = store();
        match save(&mut store, &host, &[&id], EDITOR, NEWS, "evil-link") {
            Err(SaveError::Firewall(rejection)) => assert_eq!(rejection.field, PageField::Link),
            other => panic!("expected a firewall rejection, got {other:?}"),
        }
        assert!(store.page(SITE, NEWS).is_none());
        // a safe link passes
        save(&mut store, &host, &[&id], EDITOR, NEWS, "set-link").unwrap();
        assert!(store.page(SITE, NEWS).unwrap().link().is_some());
    }

    #[test]
    fn rejecting_or_failing_hook_stops_the_save() {
        let mut host = host();
        let harmless = load(&mut host, "harmless").unwrap();
        let looping = load(&mut host, "endless-loop").unwrap();
        let mut store = store();
        match save(
            &mut store,
            &host,
            &[&harmless],
            EDITOR,
            NEWS,
            "patch-then-reject",
        ) {
            Err(SaveError::Rejected(reason)) => assert_eq!(text(&reason), "changed my mind"),
            other => panic!("expected a rejection, got {other:?}"),
        }
        assert!(matches!(
            save(
                &mut store,
                &host,
                &[&harmless, &looping],
                EDITOR,
                NEWS,
                "Titel"
            ),
            Err(SaveError::Hook(CallError::Timeout))
        ));
        let unknown = ExtensionId::new("unknown").unwrap();
        assert!(matches!(
            save(&mut store, &host, &[&unknown], EDITOR, NEWS, "Titel"),
            Err(SaveError::Hook(CallError::UnknownExtension))
        ));
        assert!(store.page(SITE, NEWS).is_none());
    }

    #[test]
    fn later_hooks_see_earlier_patches() {
        let mut host = host();
        let id = load(&mut host, "harmless").unwrap();
        let mut store = store();
        // the first call patches the title to "Neuer Titel"; the second sees it and accepts
        save(&mut store, &host, &[&id, &id], EDITOR, NEWS, "set-title").unwrap();
        assert_eq!(
            store.page(SITE, NEWS).unwrap().title().as_str(),
            "Neuer Titel"
        );
    }

    #[test]
    fn hooks_read_with_the_store_policy() {
        // Review P0-10, M1: what an extension may read for the user follows the store's
        // policy, also after it changed; no caller-supplied policy is involved.
        let mut host = host();
        let caps = Capabilities::none()
            .allow_read(kind("page"))
            .allow_write(PatchField::Teaser);
        let id = load_with(&mut host, "reader", caps);
        let mut store = store();
        save(&mut store, &host, &[&id], EDITOR, NEWS, "copy:4").unwrap();
        assert!(store.page(SITE, NEWS).unwrap().teaser().is_none());

        let mut wider = grants();
        wider.push(Grant::new::<ReadDraft>(EDITOR, Scope::Page(SITE, SECRET)));
        store
            .replace_policy(OPERATOR, PolicyEngine::new(PolicyVersion::new(2), wider))
            .unwrap();
        save(&mut store, &host, &[&id], EDITOR, NEWS, "copy:4").unwrap();
        assert_eq!(
            store.page(SITE, NEWS).unwrap().teaser().unwrap().as_str(),
            "Geheim"
        );
        let chain = HookChain::new(&host, vec![id], Arc::new(FixtureReader));
        assert!(format!("{chain:?}").contains("reader"));
    }

    #[test]
    fn store_refusal_is_reported() {
        let host = host();
        let mut store = store();
        let other_schema = PageSchema::new(
            &DeploymentBase::new(TextLimits::hard_maximum(), 2048, 64),
            SchemaVersion::new(2),
            PageSchemaSpec {
                title: TextLimits::default(),
                teaser: TextLimits::default(),
                max_slug_len: 64,
                max_link_bytes: 2048,
                layouts: vec!["standard".to_owned()],
            },
        );
        let chain = HookChain::new(&host, vec![], Arc::new(FixtureReader));
        let result = store.transaction(|tx| {
            save_page_with_hooks(
                tx,
                &chain,
                &other_schema,
                SaveRequest {
                    principal: EDITOR,
                    site: SITE,
                    page: NEWS,
                    input: input("Titel"),
                },
            )
        });
        assert!(matches!(
            result,
            Err(SaveError::Store(StoreError::StaleSchema))
        ));
        assert_eq!(
            SaveError::NotPermitted.to_string(),
            "page was not saved",
            "generic message"
        );
    }
}
