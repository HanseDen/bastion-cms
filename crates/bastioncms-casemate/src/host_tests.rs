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

    /// The editor saves the news page, never saved before.
    fn request(title: &str) -> SaveRequest {
        SaveRequest {
            principal: EDITOR,
            site: SITE,
            page: NEWS,
            input: input(title),
            expected: None,
        }
    }

    fn save(
        store: &mut InMemoryContentStore,
        host: &Arc<ExtensionHost>,
        hooks: &[&ExtensionId],
        principal: PrincipalId,
        page: PageId,
        title: &str,
    ) -> Result<bastioncms_keep::Revision, SaveError> {
        let expected = store.revision(SITE, page);
        save_expecting(store, host, hooks, (principal, page), title, expected)
    }

    /// As `save`, with the revision the editor started from given explicitly.
    fn save_expecting(
        store: &mut InMemoryContentStore,
        host: &Arc<ExtensionHost>,
        hooks: &[&ExtensionId],
        (principal, page): (PrincipalId, PageId),
        title: &str,
        expected: Option<bastioncms_keep::Revision>,
    ) -> Result<bastioncms_keep::Revision, SaveError> {
        let chain = HookChain::new(
            Arc::clone(host),
            hooks.iter().map(|&id| id.clone()).collect(),
            Arc::new(FixtureReader),
        )
        .unwrap();
        let schema = schema();
        run(store.transaction_async(async |tx| {
            save_page_with_hooks(
                tx,
                &chain,
                &schema,
                SaveRequest {
                    principal,
                    site: SITE,
                    page,
                    input: input(title),
                    expected,
                },
            )
            .await
        }))
    }

    /// Runs `future` on the multi-thread runtime the pipeline needs.
    pub(super) fn run<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap()
            .block_on(future)
    }

    /// The editor saves the news page with `input`, from its current revision.
    fn save_input(
        store: &mut InMemoryContentStore,
        host: &Arc<ExtensionHost>,
        hooks: &[&ExtensionId],
        input: PageInput,
    ) -> Result<bastioncms_keep::Revision, SaveError> {
        let chain = HookChain::new(
            Arc::clone(host),
            hooks.iter().map(|&id| id.clone()).collect(),
            Arc::new(FixtureReader),
        )
        .unwrap();
        let schema = schema();
        let expected = store.revision(SITE, NEWS);
        run(store.transaction_async(async |tx| {
            save_page_with_hooks(
                tx,
                &chain,
                &schema,
                SaveRequest {
                    principal: EDITOR,
                    site: SITE,
                    page: NEWS,
                    input,
                    expected,
                },
            )
            .await
        }))
    }

    fn rejection(result: Result<bastioncms_keep::Revision, SaveError>) -> String {
        match result {
            Err(SaveError::Rejected(reason)) => text(&reason).to_owned(),
            other => panic!("expected a rejection, got {other:?}"),
        }
    }

    #[test]
    fn hooks_see_the_input_as_the_firewall_normalised_it() {
        // P0-21, M1: a checking hook must judge what will be stored, not the raw input;
        // decomposed "e" + U+0301 is stored as the composed "é" and must reach the hook so
        let mut host = host();
        let echo = load(&mut host, "reader").unwrap();
        let host = Arc::new(host);
        let mut store = store();
        let mut raw = input("echo:Cafe\u{301}");
        raw.teaser = Some("  Kurz  ".to_owned());
        assert_eq!(
            rejection(save_input(&mut store, &host, &[&echo], raw)),
            "echo:Caf\u{e9}|seite|Kurz"
        );
    }

    #[test]
    fn a_hook_does_not_see_the_patches_of_earlier_hooks() {
        // P0-21, M1: every hook of a chain judges the same, checked state
        let mut host = host();
        let patcher = load_with(
            &mut host,
            "harmless",
            Capabilities::none().allow_write(PatchField::Title),
        );
        let echo = load(&mut host, "reader").unwrap();
        let host = Arc::new(host);
        let mut store = store();
        let mut raw = input("echo:x");
        raw.teaser = Some("patch-title".to_owned());
        assert_eq!(
            rejection(save_input(
                &mut store,
                &host,
                &[&patcher, &echo],
                raw.clone()
            )),
            "echo:x|seite|patch-title"
        );
        // positive control (review M1 fix, L4): the patcher alone does patch the title
        save_input(&mut store, &host, &[&patcher], raw).unwrap();
        assert_eq!(store.page(SITE, NEWS).unwrap().title().as_str(), "Gepatcht");
    }

    #[test]
    fn patches_of_different_hooks_on_different_fields_are_all_stored() {
        // review M1 fix, L1: the merge after the last hook keeps every patch and its source
        let mut host = host();
        let titler = load_with(
            &mut host,
            "harmless",
            Capabilities::none().allow_write(PatchField::Title),
        );
        let copier = load_with(
            &mut host,
            "reader",
            Capabilities::none()
                .allow_read(kind("page"))
                .allow_write(PatchField::Teaser),
        );
        let host = Arc::new(host);
        let mut store = store();
        let mut raw = input("copy:2");
        raw.teaser = Some("patch-title".to_owned());
        save_input(&mut store, &host, &[&titler, &copier], raw).unwrap();
        let page = store.page(SITE, NEWS).unwrap();
        assert_eq!(page.title().as_str(), "Gepatcht");
        assert_eq!(
            page.teaser().map(bastioncms_portcullis::PlainText::as_str),
            Some("Nachrichten")
        );
        assert_eq!(
            store.audit_trail().last().unwrap().sources,
            vec![
                bastioncms_keep::AuditSource::new("harmless", "title").unwrap(),
                bastioncms_keep::AuditSource::new("reader", "teaser").unwrap(),
            ]
        );
    }

    #[test]
    fn two_patches_of_the_same_field_refuse_the_save() {
        // P0-21, M1: no hook silently overrides another
        let mut host = host();
        let teaser = Capabilities::none().allow_write(PatchField::Teaser);
        let first = load_with(&mut host, "harmless", teaser.clone());
        let second = load_with(&mut host, "reader", teaser.allow_read(kind("page")));
        let host = Arc::new(host);
        let mut store = store();
        let audit_before = store.audit_trail().len();
        // the same extension twice
        assert!(matches!(
            save_input(&mut store, &host, &[&first, &first], input("set-teaser")),
            Err(SaveError::ConflictingPatches)
        ));
        // two different extensions (review M1 fix, L3)
        let mut both = input("copy:2");
        both.teaser = Some("patch-teaser".to_owned());
        assert!(matches!(
            save_input(&mut store, &host, &[&first, &second], both),
            Err(SaveError::ConflictingPatches)
        ));
        // one hook proposing the same field twice (L3)
        assert!(matches!(
            save_input(&mut store, &host, &[&first], input("twice-teaser")),
            Err(SaveError::ConflictingPatches)
        ));
        assert_eq!(store.revision(SITE, NEWS), None);
        assert_eq!(store.audit_trail().len(), audit_before);
        // one hook alone still enriches
        save_input(&mut store, &host, &[&first], input("set-teaser")).unwrap();
    }

    #[test]
    fn input_the_firewall_refuses_runs_no_hook() {
        // P0-21, M1: hooks never see raw input, so they cannot repair it either; an empty
        // slug used to be filled in by `harmless`
        let mut host = host();
        let id = load_with(
            &mut host,
            "harmless",
            Capabilities::none().allow_write(PatchField::Slug),
        );
        let host = Arc::new(host);
        let mut store = store();
        let mut raw = input("Neue Seite");
        raw.slug = String::new();
        assert!(matches!(
            save_input(&mut store, &host, &[&id], raw),
            Err(SaveError::Firewall(rejection)) if rejection.field == PageField::Slug
        ));
        assert_eq!(store.revision(SITE, NEWS), None);
    }

    #[test]
    fn patch_within_capability_is_saved_after_the_firewall() {
        let mut host = host();
        let id = load_with(
            &mut host,
            "harmless",
            Capabilities::none().allow_write(PatchField::Teaser),
        );
        let host = Arc::new(host);
        let mut store = store();
        save(&mut store, &host, &[&id], EDITOR, NEWS, "set-teaser").unwrap();
        let record = store.page(SITE, NEWS).unwrap();
        assert_eq!(record.teaser().unwrap().as_str(), "Kurzfassung");
        assert_eq!(record.title().as_str(), "set-teaser");
    }

    #[test]
    fn an_outdated_revision_is_refused_after_the_hooks() {
        // ADR 0010: no silent overwrite, also through the pipeline
        let mut host = host();
        let id = load_with(
            &mut host,
            "harmless",
            Capabilities::none().allow_write(PatchField::Teaser),
        );
        let host = Arc::new(host);
        let mut store = store();
        let first = save(&mut store, &host, &[&id], EDITOR, NEWS, "erst").unwrap();
        save(&mut store, &host, &[&id], EDITOR, NEWS, "zweit").unwrap();
        let audit_before = store.audit_trail().len();
        for outdated in [Some(first), None] {
            assert!(matches!(
                save_expecting(
                    &mut store,
                    &host,
                    &[&id],
                    (EDITOR, NEWS),
                    "set-teaser",
                    outdated
                ),
                Err(SaveError::Store(StoreError::Conflict))
            ));
        }
        let record = store.page(SITE, NEWS).unwrap();
        assert_eq!(record.title().as_str(), "zweit");
        assert!(record.teaser().is_none());
        assert_eq!(store.audit_trail().len(), audit_before);
    }

    #[test]
    fn patches_are_attributed_to_extension_and_field() {
        // review P0-10, L3: the audit names who changed what besides the editor
        let mut host = host();
        let id = load_with(
            &mut host,
            "harmless",
            Capabilities::none().allow_write(PatchField::Teaser),
        );
        let host = Arc::new(host);
        let mut store = store();
        save(&mut store, &host, &[&id], EDITOR, NEWS, "set-teaser").unwrap();
        let entry = store.audit_trail().last().unwrap();
        assert_eq!(entry.principal, EDITOR);
        assert_eq!(
            entry.sources,
            vec![bastioncms_keep::AuditSource::new("harmless", "teaser").unwrap()]
        );
        // a hook that only accepts leaves no source
        save(&mut store, &host, &[&id], EDITOR, NEWS, "Ruhig").unwrap();
        assert!(store.audit_trail().last().unwrap().sources.is_empty());
    }

    #[test]
    fn outside_a_tokio_runtime_no_hook_runs() {
        // ADR 0010: the hooks need a Tokio runtime for their worker thread; without one the
        // pipeline refuses before authorizing or running a hook
        let mut host = host();
        let id = load(&mut host, "endless-loop").unwrap();
        let host = Arc::new(host);
        let mut store = store();
        let audit_before = store.audit_trail().len();
        let chain = HookChain::new(host, vec![id], Arc::new(FixtureReader)).unwrap();
        let schema = schema();
        {
            // the future is ready at its first poll, before the looping hook could run
            let future = std::pin::pin!(store.transaction_async(async |tx| {
                save_page_with_hooks(tx, &chain, &schema, request("Titel")).await
            }));
            let polled = future.poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
            assert!(matches!(
                polled,
                std::task::Poll::Ready(Err(SaveError::Runtime))
            ));
        }
        assert!(store.page(SITE, NEWS).is_none());
        assert_eq!(store.audit_trail().len(), audit_before);
        assert_eq!(
            SaveError::from(StoreError::Conflict).to_string(),
            "page was not saved"
        );
    }

    #[test]
    fn hooks_run_on_every_kind_of_tokio_runtime_without_a_panic() {
        // security review P0-18, M2: `block_in_place` panicked on a current-thread runtime
        // that entered a multi-thread handle; with `panic = "abort"` that ended the process
        let mut host = host();
        let id = load_with(
            &mut host,
            "harmless",
            Capabilities::none().allow_write(PatchField::Teaser),
        );
        let chain = HookChain::new(Arc::new(host), vec![id], Arc::new(FixtureReader)).unwrap();
        let schema = schema();
        let multi = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        let single = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for entered in [false, true] {
            let mut store = store();
            // entered inside the current-thread task, so the pipeline sees the multi-thread
            // handle while it is driven by the current-thread runtime (re-review T1)
            let saved = single.block_on(async {
                let _guard = entered.then(|| multi.handle().enter());
                store
                    .transaction_async(async |tx| {
                        save_page_with_hooks(tx, &chain, &schema, request("set-teaser")).await
                    })
                    .await
            });
            assert!(saved.is_ok(), "entered multi-thread handle: {entered}");
            let record = store.page(SITE, NEWS).unwrap();
            assert_eq!(record.teaser().unwrap().as_str(), "Kurzfassung");
        }
    }

    #[test]
    fn running_chains_are_limited_and_an_abandoned_chain_stops_early() {
        // security review P0-18, N1: a dropped save must not leave unbounded work behind
        let mut host = host_with(HostLimits::default().tighten_running_chains(1));
        let looping = load(&mut host, "endless-loop").unwrap();
        let quick = load(&mut host, "harmless").unwrap();
        let host = Arc::new(host);
        let reader: Arc<dyn ContentReader> = Arc::new(FixtureReader);
        let slow = HookChain::new(
            Arc::clone(&host),
            vec![looping; crate::MAX_HOOKS],
            Arc::clone(&reader),
        )
        .unwrap();
        let fast = HookChain::new(host, vec![quick], reader).unwrap();
        let schema = schema();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut busy_store = store();
            let mut other = store();
            {
                let mut started = std::pin::pin!(busy_store.transaction_async(async |tx| {
                    save_page_with_hooks(tx, &slow, &schema, request("x")).await
                }));
                let first = std::future::poll_fn(|cx| {
                    std::task::Poll::Ready(started.as_mut().poll(cx).is_pending())
                })
                .await;
                assert!(first, "the slow chain runs on its worker");
                let refused = other
                    .transaction_async(async |tx| {
                        save_page_with_hooks(tx, &fast, &schema, request("Titel")).await
                    })
                    .await;
                assert!(matches!(refused, Err(SaveError::Busy)));
            }
            // abandoned: the worker keeps its permit until the running hook ends at its
            // deadline; then the slot is free again
            let abandoned_at = Instant::now();
            loop {
                let saved = other
                    .transaction_async(async |tx| {
                        save_page_with_hooks(tx, &fast, &schema, request("Titel")).await
                    })
                    .await;
                match saved {
                    Ok(_) => break,
                    Err(SaveError::Busy) => {
                        assert!(
                            abandoned_at.elapsed() < Duration::from_secs(1),
                            "the abandoned chain kept its slot"
                        );
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(other) => panic!("unexpected {other:?}"),
                }
            }
            assert!(busy_store.page(SITE, NEWS).is_none());
            assert_eq!(other.page(SITE, NEWS).unwrap().title().as_str(), "Titel");
        });
        assert_eq!(HostLimits::default().max_running_chains(), 64);
        assert_eq!(
            HostLimits::default()
                .tighten_running_chains(100)
                .max_running_chains(),
            64,
            "limits only tighten"
        );
    }

    #[test]
    fn an_abandoned_chain_starts_no_further_hook() {
        // security review P0-18, N1: the flag is checked before every hook
        let mut host = host();
        let id = load_with(
            &mut host,
            "harmless",
            Capabilities::none().allow_write(PatchField::Teaser),
        );
        let context = HookContext::new(
            EDITOR,
            Arc::new(site_tree()),
            Arc::new(policy()),
            Arc::new(FixtureReader),
        );
        let hooks = [id];
        let checked = draft("set-teaser", "seite");
        let mut patched = input("set-teaser");
        let running = std::sync::atomic::AtomicBool::new(false);
        let sources =
            crate::pipeline::run_hooks(&host, &hooks, &context, &checked, &mut patched, &running)
                .unwrap();
        assert_eq!(patched.teaser.as_deref(), Some("Kurzfassung"));
        assert_eq!(sources.len(), 1);

        let mut untouched = input("set-teaser");
        let abandoned = std::sync::atomic::AtomicBool::new(true);
        assert!(matches!(
            crate::pipeline::run_hooks(
                &host,
                &hooks,
                &context,
                &checked,
                &mut untouched,
                &abandoned
            ),
            Err(SaveError::Runtime)
        ));
        assert!(untouched.teaser.is_none());
    }

    #[test]
    fn a_chain_is_limited_in_length() {
        // security review P0-18, L2/H3: the chain bounds how long a save holds the site lock
        // and how many audit sources it can produce
        let mut host = host();
        let id = load(&mut host, "harmless").unwrap();
        let host = Arc::new(host);
        let reader: Arc<dyn ContentReader> = Arc::new(FixtureReader);
        let at_limit = vec![id.clone(); crate::MAX_HOOKS];
        assert!(HookChain::new(Arc::clone(&host), at_limit, Arc::clone(&reader)).is_ok());
        let over = vec![id; crate::MAX_HOOKS.saturating_add(1)];
        assert_eq!(
            HookChain::new(host, over, reader).unwrap_err(),
            crate::TooManyHooks
        );
        assert_eq!(crate::TooManyHooks.to_string(), "too many hooks");
        assert!(
            crate::MAX_HOOKS.saturating_mul(PatchField::ALL.len())
                <= bastioncms_keep::MAX_AUDIT_SOURCES
        );
    }

    #[test]
    fn without_hooks_the_input_is_saved_unchanged() {
        let host = Arc::new(host());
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
        let host = Arc::new(host);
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
        // the right is checked before the firewall: invalid input from someone without the
        // right is `NotPermitted`, so the firewall tells them nothing (review M1 fix, L5)
        assert!(matches!(
            save(&mut store, &host, &[&id], EDITOR, EVENT, ""),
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
        let host = Arc::new(host);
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
        let host = Arc::new(host);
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
        let host = Arc::new(host);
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
        let host = Arc::new(host);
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
    fn later_hooks_do_not_build_on_earlier_patches() {
        // Before ADR 0014 the second call saw the first call's title and accepted it. Now
        // every hook judges the same checked state, so both propose the title and the save
        // is refused instead of one silently winning (review P0-21, M1).
        let mut host = host();
        let id = load(&mut host, "harmless").unwrap();
        let host = Arc::new(host);
        let mut store = store();
        assert!(matches!(
            save(&mut store, &host, &[&id, &id], EDITOR, NEWS, "set-title"),
            Err(SaveError::ConflictingPatches)
        ));
        assert!(store.page(SITE, NEWS).is_none());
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
        let host = Arc::new(host);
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
        let chain = HookChain::new(Arc::clone(&host), vec![id], Arc::new(FixtureReader)).unwrap();
        assert!(format!("{chain:?}").contains("reader"));
    }

    #[test]
    fn store_refusal_is_reported() {
        let host = Arc::new(host());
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
        let chain = HookChain::new(Arc::clone(&host), vec![], Arc::new(FixtureReader)).unwrap();
        let result = run(store.transaction_async(async |tx| {
            save_page_with_hooks(
                tx,
                &chain,
                &other_schema,
                SaveRequest {
                    principal: EDITOR,
                    site: SITE,
                    page: NEWS,
                    input: input("Titel"),
                    expected: None,
                },
            )
            .await
        }));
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

// --- saving through hooks with PostgreSQL (ADR 0010) ---------------------------------------

mod saving_pg {
    use super::*;
    use crate::pipeline::{HookChain, SaveError, SaveRequest, save_page_with_hooks};
    use bastioncms_keep::{AuditSource, PgAdmin, PgContentStore, StoreError, migrator};
    use bastioncms_keep_read::{LocalPool, PageReader, StoredPage};
    use bastioncms_portcullis::{
        DeploymentBase, PageSchema, PageSchemaSpec, SchemaVersion, TextLimits,
    };
    use bastioncms_warden::{CreatePage, CreateSite, EditContent};
    use sqlx::Connection;
    use sqlx::postgres::PgConnectOptions;
    use std::str::FromStr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::sync::OnceCell;

    const OPERATOR: PrincipalId = PrincipalId::new(1000);

    struct Setup {
        operator: PgConnectOptions,
        backend: PgConnectOptions,
        delivery: PgConnectOptions,
    }

    static SETUP: OnceCell<Setup> = OnceCell::const_new();
    static NEXT_SITE: AtomicU64 = AtomicU64::new(1);

    fn random_hex(bytes: usize) -> String {
        let mut buffer = vec![0u8; bytes];
        let mut file = std::fs::File::open("/dev/urandom").unwrap();
        std::io::Read::read_exact(&mut file, &mut buffer).unwrap();
        buffer.iter().fold(String::new(), |mut hex, b| {
            let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{b:02x}"));
            hex
        })
    }

    /// A fresh, migrated database with login rights for the roles (test infrastructure; the
    /// test itself goes through Keep only).
    async fn setup() -> &'static Setup {
        SETUP
            .get_or_init(|| async {
                let url = std::env::var("DATABASE_URL").expect(
                    "DATABASE_URL missing; start the test database with scripts/test-db.sh",
                );
                let server = PgConnectOptions::from_str(&url).unwrap();
                let mut conn = sqlx::PgConnection::connect_with(&server).await.unwrap();
                let database = format!("bastion_casemate_{}", random_hex(6));
                sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {database}")))
                    .execute(&mut conn)
                    .await
                    .unwrap();
                // earlier test binaries may have given the roles login rights; the migration
                // refuses that
                sqlx::raw_sql(
                    "ALTER ROLE bastion_migrate NOLOGIN; ALTER ROLE bastion_backend NOLOGIN; \
                     ALTER ROLE bastion_delivery NOLOGIN; DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bastion_setup') THEN ALTER ROLE bastion_setup NOLOGIN; END IF; END $$",
                )
                .execute(&mut conn)
                .await
                .unwrap();
                let admin = server.clone().database(&database);
                let admin_pool = LocalPool::connect(admin.clone(), 1).await.unwrap();
                migrator().run(admin_pool.pool()).await.unwrap();
                let password = random_hex(16);
                for role in ["bastion_migrate", "bastion_backend", "bastion_delivery", "bastion_setup"] {
                    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                        "ALTER ROLE {role} LOGIN PASSWORD '{password}'"
                    )))
                    .execute(&mut conn)
                    .await
                    .unwrap();
                }
                let as_role = |role: &str| admin.clone().username(role).password(&password);
                Setup {
                    operator: as_role("bastion_setup"),
                    backend: as_role("bastion_backend"),
                    delivery: as_role("bastion_delivery"),
                }
            })
            .await
    }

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

    /// A fresh site `root ── news` on which the editor may edit and create the news page only.
    async fn site() -> (SiteId, PgContentStore) {
        let setup = setup().await;
        let site = SiteId::new(NEXT_SITE.fetch_add(1, Ordering::Relaxed));
        let admin = PgAdmin::new(
            LocalPool::connect(setup.operator.clone(), 1).await.unwrap(),
            PolicyEngine::new(
                PolicyVersion::new(1),
                vec![Grant::new::<CreateSite>(OPERATOR, Scope::Installation)],
            ),
        );
        admin
            .setup(async |setup| {
                let auth = setup
                    .authorize::<CreateSite>(OPERATOR)
                    .map_err(|_| StoreError::NotPermitted)?;
                setup
                    .create_site(&auth, site, ROOT, &[AuditSource::cli()])
                    .await
            })
            .await
            .unwrap();
        let store = PgContentStore::new(
            LocalPool::connect(setup.backend.clone(), 2).await.unwrap(),
            PolicyEngine::new(
                PolicyVersion::new(1),
                vec![
                    Grant::new::<CreatePage>(OPERATOR, Scope::Site(site)),
                    Grant::new::<EditContent>(EDITOR, Scope::Page(site, NEWS)),
                ],
            ),
            schema(),
        );
        store
            .transaction(site, async |tx| {
                let auth = tx
                    .authorize::<CreatePage>(OPERATOR, ResourceRef::Page(site, ROOT))
                    .map_err(|_| StoreError::NotPermitted)?;
                tx.create_page(&auth, NEWS).await
            })
            .await
            .unwrap();
        (site, store)
    }

    async fn stored(site: SiteId, page: PageId) -> Option<StoredPage> {
        let delivery = LocalPool::connect(setup().await.delivery.clone(), 1)
            .await
            .unwrap();
        PageReader::new(delivery).page(site, page).await.unwrap()
    }

    async fn save(
        store: &PgContentStore,
        host: &Arc<ExtensionHost>,
        hooks: &[&ExtensionId],
        (site, principal, page): (SiteId, PrincipalId, PageId),
        title: &str,
        expected: Option<u64>,
    ) -> Result<bastioncms_keep::Revision, SaveError> {
        let chain = HookChain::new(
            Arc::clone(host),
            hooks.iter().map(|&id| id.clone()).collect(),
            Arc::new(FixtureReader),
        )
        .unwrap();
        let schema = schema();
        store
            .transaction(site, async |tx| {
                save_page_with_hooks(
                    tx,
                    &chain,
                    &schema,
                    SaveRequest {
                        principal,
                        site,
                        page,
                        input: PageInput {
                            title: title.to_owned(),
                            slug: "seite".to_owned(),
                            teaser: None,
                            link: None,
                            layout: "standard".to_owned(),
                        },
                        expected: expected.map(bastioncms_keep::Revision::from_stored),
                    },
                )
                .await
            })
            .await
    }

    fn teaser_host() -> (Arc<ExtensionHost>, ExtensionId) {
        let mut host = host();
        let id = load_with(
            &mut host,
            "harmless",
            Capabilities::none().allow_write(PatchField::Teaser),
        );
        let host = Arc::new(host);
        (host, id)
    }

    /// How long another write of the same site waits while a save runs a chain of `hooks`
    /// copies of the extension `name` (P0-21: hooks inside the write transaction, ADR 0010
    /// Nr. 4). Returns the wait, the whole hooked save and its result.
    async fn blocked_during_hooks(
        name: &str,
        hooks: usize,
    ) -> (
        Duration,
        Duration,
        Result<bastioncms_keep::Revision, SaveError>,
    ) {
        let (site, store) = site().await;
        let mut host = super::host();
        let id = load(&mut host, name).unwrap();
        let host = Arc::new(host);
        let chain = vec![&id; hooks];
        let observer = LocalPool::connect(setup().await.backend.clone(), 1)
            .await
            .unwrap();
        let started = Instant::now();
        let (hooked, (created, blocked, created_at)) = tokio::join!(
            async {
                let result = save(&store, &host, &chain, (site, EDITOR, NEWS), "x", None).await;
                (result, started.elapsed())
            },
            async {
                // wait until the hooked save holds the site lock (review P0-21, N5); a fixed
                // head start could lose the race under load
                while !site_lock_held(&observer).await {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                let waiting = Instant::now();
                let created = store
                    .transaction(site, async |tx| {
                        let auth = tx
                            .authorize::<CreatePage>(OPERATOR, ResourceRef::Page(site, ROOT))
                            .map_err(|_| StoreError::NotPermitted)?;
                        tx.create_page(&auth, PageId::new(30)).await
                    })
                    .await;
                (created, waiting.elapsed(), started.elapsed())
            }
        );
        created.unwrap();
        let (result, total) = hooked;
        // ordering, not timing: the other write finished only after the hooked save
        assert!(created_at >= total, "{created_at:?} < {total:?}");
        (blocked, total, result)
    }

    /// Whether another session holds the row-share lock on the sites table that
    /// `FOR NO KEY UPDATE` takes (catalog views only; readable by any role).
    async fn site_lock_held(observer: &LocalPool) -> bool {
        sqlx::query_scalar!(
            r#"SELECT EXISTS (
                 SELECT 1 FROM pg_catalog.pg_locks l
                 JOIN pg_catalog.pg_class c ON c.oid = l.relation
                 WHERE c.relname = 'sites' AND l.mode = 'RowShareLock'
                   AND l.pid <> pg_catalog.pg_backend_pid()
               ) AS "held!""#
        )
        .fetch_one(observer.pool())
        .await
        .unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_hook_at_its_deadline_blocks_other_writes_of_the_site_today() {
        // Measures today's behaviour (P0-21): the site lock is held while the hooks run, so
        // another write of the site waits for them (ordering checked in
        // `blocked_during_hooks`); a hook at its deadline ends the chain.
        let deadline = HostLimits::default().call_deadline();
        let (blocked, total, result) = blocked_during_hooks("endless-loop", 1).await;
        assert!(matches!(result, Err(SaveError::Hook(CallError::Timeout))));
        report("1 hook at its deadline", blocked, total);
        assert!(
            blocked <= deadline.saturating_add(Duration::from_millis(500)),
            "{blocked:?}"
        );
        // a timeout ends the chain: 16 looping hooks block no longer than one
        let (blocked, total, result) = blocked_during_hooks("endless-loop", crate::MAX_HOOKS).await;
        assert!(matches!(result, Err(SaveError::Hook(CallError::Timeout))));
        report("16 hooks, the first at its deadline", blocked, total);
        assert!(
            blocked <= deadline.saturating_add(Duration::from_millis(500)),
            "{blocked:?}"
        );
        // the ordinary case: a full chain of quick hooks also holds the lock throughout
        let (blocked, total, result) = blocked_during_hooks("harmless", crate::MAX_HOOKS).await;
        result.unwrap();
        report("16 quick hooks", blocked, total);
    }

    fn report(label: &str, blocked: Duration, total: Duration) {
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stderr(),
            "P0-21: {label}: other write of the site waited {:.1} ms, hooked save {:.1} ms",
            blocked.as_secs_f64() * 1000.0,
            total.as_secs_f64() * 1000.0
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn accepted_and_enriched_saves_are_stored() {
        let (site, store) = site().await;
        let (host, id) = teaser_host();
        let first = save(&store, &host, &[&id], (site, EDITOR, NEWS), "Ruhig", None)
            .await
            .unwrap();
        assert_eq!(stored(site, NEWS).await.unwrap().title, "Ruhig");
        save(
            &store,
            &host,
            &[&id],
            (site, EDITOR, NEWS),
            "set-teaser",
            Some(first.get()),
        )
        .await
        .unwrap();
        let page = stored(site, NEWS).await.unwrap();
        assert_eq!(page.title, "set-teaser");
        assert_eq!(page.teaser.as_deref(), Some("Kurzfassung"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejections_and_hook_failures_store_nothing() {
        let (site, store) = site().await;
        let mut host = super::host();
        let id = load_with(
            &mut host,
            "harmless",
            Capabilities::none().allow_write(PatchField::Teaser),
        );
        let looping = load(&mut host, "endless-loop").unwrap();
        let host = Arc::new(host);
        // reject by a hook (`count` always answers with a reason)
        assert!(matches!(
            save(&store, &host, &[&id], (site, EDITOR, NEWS), "count", None).await,
            Err(SaveError::Rejected(_))
        ));
        // invalid input is refused by the firewall before any hook runs (P0-21, M1)
        assert!(matches!(
            save(&store, &host, &[&id], (site, EDITOR, NEWS), "", None).await,
            Err(SaveError::Firewall(_))
        ));
        // patch outside the capability (title) fails the save
        assert!(matches!(
            save(
                &store,
                &host,
                &[&id],
                (site, EDITOR, NEWS),
                "set-title",
                None
            )
            .await,
            Err(SaveError::Hook(CallError::NotPermitted))
        ));
        // a hook that runs past its deadline fails the save (and ends the site lock)
        assert!(matches!(
            save(&store, &host, &[&looping], (site, EDITOR, NEWS), "x", None).await,
            Err(SaveError::Hook(CallError::Timeout))
        ));
        // a patch the firewall refuses
        let linker = {
            let mut linking = super::host();
            let id = load_with(
                &mut linking,
                "harmless",
                Capabilities::none().allow_write(PatchField::Link),
            );
            (Arc::new(linking), id)
        };
        assert!(matches!(
            save(
                &store,
                &linker.0,
                &[&linker.1],
                (site, EDITOR, NEWS),
                "evil-link",
                None
            )
            .await,
            Err(SaveError::Firewall(_))
        ));
        assert!(stored(site, NEWS).await.is_none());
        // the site is not left locked: a following save goes through
        save(&store, &host, &[], (site, EDITOR, NEWS), "Danach", None)
            .await
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_request_for_another_site_is_refused_in_both() {
        // the transaction covers one site; a request naming another gets no token there
        let (other, _) = site().await;
        let (site, store) = site().await;
        let (host, id) = teaser_host();
        let chain = HookChain::new(host, vec![id], Arc::new(FixtureReader)).unwrap();
        let schema = schema();
        let result = store
            .transaction(site, async |tx| {
                save_page_with_hooks(
                    tx,
                    &chain,
                    &schema,
                    SaveRequest {
                        principal: EDITOR,
                        site: other,
                        page: NEWS,
                        input: PageInput {
                            title: "set-teaser".to_owned(),
                            slug: "seite".to_owned(),
                            teaser: None,
                            link: None,
                            layout: "standard".to_owned(),
                        },
                        expected: None,
                    },
                )
                .await
            })
            .await;
        assert!(matches!(result, Err(SaveError::NotPermitted)));
        assert!(stored(site, NEWS).await.is_none());
        assert!(stored(other, NEWS).await.is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_user_must_be_allowed_and_up_to_date() {
        let (site, store) = site().await;
        let (host, id) = teaser_host();
        // confused deputy: the extension may patch, the user may not edit the root
        assert!(matches!(
            save(
                &store,
                &host,
                &[&id],
                (site, EDITOR, ROOT),
                "set-teaser",
                None
            )
            .await,
            Err(SaveError::NotPermitted)
        ));
        assert!(matches!(
            save(
                &store,
                &host,
                &[&id],
                (site, CHIEF, NEWS),
                "set-teaser",
                None
            )
            .await,
            Err(SaveError::NotPermitted)
        ));
        let first = save(&store, &host, &[&id], (site, EDITOR, NEWS), "erst", None)
            .await
            .unwrap();
        save(
            &store,
            &host,
            &[&id],
            (site, EDITOR, NEWS),
            "zweit",
            Some(first.get()),
        )
        .await
        .unwrap();
        for outdated in [Some(first.get()), None] {
            assert!(matches!(
                save(
                    &store,
                    &host,
                    &[&id],
                    (site, EDITOR, NEWS),
                    "set-teaser",
                    outdated
                )
                .await,
                Err(SaveError::Store(StoreError::Conflict))
            ));
        }
        assert_eq!(stored(site, NEWS).await.unwrap().title, "zweit");
    }
}
