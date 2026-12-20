//! Tests of the extension host against the test extensions in `test-extensions/`
//! (built by `scripts/build-test-extensions.sh`, found via `$BASTION_TEST_EXTENSIONS`).

use std::path::PathBuf;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer, SigningKey};

use super::*;
use crate::inputs::{InputField, Inputs};
use crate::manifest::signing_message;
use bastioncms_domain::{PageTree, PrincipalId, ResourceRef, SiteId};
use bastioncms_warden::{Grant, PolicyEngine, PolicyVersion, ReadDraft, Scope};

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

/// Signed with `capabilities` plus `content.read:page` and the fields as entered as inputs:
/// what the hooks of these tests decide on.
fn manifest_with(
    name: &str,
    bytes: &[u8],
    signer: &SigningKey,
    capabilities: Capabilities,
) -> ExtensionManifest {
    manifest_declaring(
        name,
        bytes,
        signer,
        capabilities.allow_read(kind("page")),
        entered(),
    )
}

fn manifest_declaring(
    name: &str,
    bytes: &[u8],
    signer: &SigningKey,
    capabilities: Capabilities,
    inputs: Inputs,
) -> ExtensionManifest {
    let id = ExtensionId::new(name).unwrap();
    let sha256 = component_sha256(bytes);
    let signature = signer
        .sign(&signing_message(&id, &sha256, &capabilities, &inputs))
        .to_bytes();
    ExtensionManifest {
        id,
        sha256,
        capabilities,
        inputs,
        key: KeyId::new("test").unwrap(),
        signature,
    }
}

/// The fields as entered.
fn entered() -> Inputs {
    [
        InputField::NewTitle,
        InputField::NewSlug,
        InputField::NewTeaser,
        InputField::NewLink,
    ]
    .into_iter()
    .fold(Inputs::none(), Inputs::with)
}

/// The fields as stored.
fn stored() -> Inputs {
    [
        InputField::StoredTitle,
        InputField::StoredSlug,
        InputField::StoredTeaser,
        InputField::StoredLink,
    ]
    .into_iter()
    .fold(Inputs::none(), Inputs::with)
}

/// May patch every field.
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

fn call(
    host: &ExtensionHost,
    id: &ExtensionId,
    page: &PageDraft,
) -> Result<HookOutcome, CallError> {
    host.before_save(id, page)
}

fn call_state(limits: &HostLimits) -> CallState {
    CallState::new(limits, Arc::new(all_writes()))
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

fn fields(title: &str, slug: &str) -> PageFields {
    PageFields {
        title: title.to_owned(),
        slug: slug.to_owned(),
        teaser: None,
        link: None,
    }
}

/// The fields as entered; the stored state was not read.
fn draft(title: &str, slug: &str) -> PageDraft {
    PageDraft {
        new: fields(title, slug),
        stored: StoredFields::NotRead,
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
fn an_extension_of_the_old_world_is_refused() {
    // ADR 0014, Nr. 3: world 0.1.0 could read any page through `content.get`
    let mut host = host();
    assert_eq!(load(&mut host, "old-world"), Err(LoadError::UnknownImport));
}

#[test]
fn before_save_with_other_parameters_is_refused() {
    // review part 3, L2: the right import, but the parameters of world 0.1, or page fields
    // of another shape
    let mut host = host();
    for name in ["wrong-params", "wrong-fields"] {
        assert_eq!(load(&mut host, name), Err(LoadError::WrongWorld), "{name}");
    }
}

#[test]
fn a_content_import_is_refused() {
    // ADR 0014, Nr. 3: the host offers no function to read content, in no version
    let mut host = host();
    assert_eq!(
        load(&mut host, "content-import"),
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
    let mut with_teaser = draft("12345", "12345");
    with_teaser.new.teaser = Some("t".to_owned());
    assert_eq!(
        call(&host, &id, &with_teaser),
        Err(CallError::InputTooLarge)
    );
}

#[test]
fn the_input_limit_counts_only_declared_fields_new_and_stored_together() {
    // ADR 0014, Nr. 3: the sum of everything handed to a call is bounded
    let mut host = host_with(HostLimits::default().tighten_input_bytes(10));
    let titles = Inputs::none()
        .with(InputField::NewTitle)
        .with(InputField::StoredTitle);
    let id = load_declaring(&mut host, "reader", page_reader(), titles);
    let mut page = PageDraft {
        new: fields("12345", "a long slug that is not declared"),
        stored: StoredFields::Saved(fields("12345", "another long slug")),
    };
    assert_eq!(
        reported(&host, &id, &page),
        "12345|-|-|- ; 12345|-|-|-",
        "exactly at the limit, undeclared fields do not count"
    );
    page.stored = StoredFields::Saved(fields("123456", "x"));
    assert_eq!(call(&host, &id, &page), Err(CallError::InputTooLarge));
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

/// Loads the component `file` `count` times, as `file-1`, `file-2`, … (a chain lists every
/// extension once).
fn load_copies(
    host: &mut ExtensionHost,
    file: &str,
    count: usize,
    capabilities: &Capabilities,
) -> Vec<ExtensionId> {
    let bytes = extension_bytes(file);
    (1..=count)
        .map(|n| {
            let manifest = manifest_with(
                &format!("{file}-{n}"),
                &bytes,
                &signer(),
                capabilities.clone(),
            );
            host.load(&manifest, &bytes).unwrap();
            manifest.id
        })
        .collect()
}

fn load_with(host: &mut ExtensionHost, name: &str, capabilities: Capabilities) -> ExtensionId {
    let bytes = extension_bytes(name);
    let manifest = manifest_with(name, &bytes, &signer(), capabilities);
    host.load(&manifest, &bytes).unwrap();
    manifest.id
}

fn load_declaring(
    host: &mut ExtensionHost,
    name: &str,
    capabilities: Capabilities,
    inputs: Inputs,
) -> ExtensionId {
    let bytes = extension_bytes(name);
    let manifest = manifest_declaring(name, &bytes, &signer(), capabilities, inputs);
    host.load(&manifest, &bytes).unwrap();
    manifest.id
}

/// May see pages.
fn page_reader() -> Capabilities {
    Capabilities::none().allow_read(kind("page"))
}

/// What the `reader` extension was handed (its reject reason).
fn reported(host: &ExtensionHost, id: &ExtensionId, page: &PageDraft) -> String {
    match call(host, id, page) {
        Ok(HookOutcome::Reject(reason)) => reason.0,
        other => panic!("expected the reader's report, got {other:?}"),
    }
}

/// A full draft: every field entered and stored.
fn full_draft() -> PageDraft {
    PageDraft {
        new: PageFields {
            title: "Neu".to_owned(),
            slug: "neu".to_owned(),
            teaser: Some("Kurz".to_owned()),
            link: Some("https://example.org/neu".to_owned()),
        },
        stored: StoredFields::Saved(PageFields {
            title: "Alt".to_owned(),
            slug: "alt".to_owned(),
            teaser: Some("Vorher".to_owned()),
            link: Some("page:3".to_owned()),
        }),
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
fn changing_the_declared_inputs_breaks_the_signature() {
    // ADR 0014, Nr. 4: what an extension sees is signed like what it may do
    let mut host = host();
    let bytes = extension_bytes("reader");
    let signed = manifest_declaring("reader", &bytes, &signer(), page_reader(), entered());
    for changed in [
        entered().with(InputField::StoredTitle),
        Inputs::none().with(InputField::NewTitle),
        Inputs::none(),
    ] {
        let mut manifest = signed.clone();
        manifest.inputs = changed;
        assert_eq!(host.load(&manifest, &bytes), Err(LoadError::BadSignature));
    }
    assert!(!host.is_loaded(&signed.id));
    assert_eq!(host.load(&signed, &bytes), Ok(()));
}

#[test]
fn declared_inputs_need_the_capability_to_read_pages() {
    // ADR 0014, Nr. 1: a declaration outside the capabilities refuses the extension
    let mut host = host();
    let bytes = extension_bytes("reader");
    for capabilities in [
        Capabilities::none(),
        all_writes(),
        Capabilities::none().allow_read(kind("event")),
    ] {
        for inputs in [
            Inputs::none().with(InputField::NewTitle),
            Inputs::none().with(InputField::StoredLink),
        ] {
            let manifest =
                manifest_declaring("reader", &bytes, &signer(), capabilities.clone(), inputs);
            assert_eq!(
                host.load(&manifest, &bytes),
                Err(LoadError::InputsNotPermitted)
            );
        }
    }
    assert!(!host.is_loaded(&ExtensionId::new("reader").unwrap()));
    // seeing nothing needs no capability
    let blind = manifest_declaring(
        "reader",
        &bytes,
        &signer(),
        Capabilities::none(),
        Inputs::none(),
    );
    assert_eq!(host.load(&blind, &bytes), Ok(()));
}

#[test]
fn an_extension_sees_only_the_inputs_it_declared() {
    let mut host = host();
    let new_title = load_declaring(
        &mut host,
        "reader",
        page_reader(),
        Inputs::none().with(InputField::NewTitle),
    );
    assert_eq!(
        reported(&host, &new_title, &full_draft()),
        "Neu|-|-|- ; none"
    );

    let mut host = host_with(HostLimits::default());
    let everything = load_declaring(&mut host, "reader", page_reader(), entered());
    assert_eq!(
        reported(&host, &everything, &full_draft()),
        "Neu|neu|Kurz|https://example.org/neu ; none",
        "the stored state is not handed over without a declaration"
    );

    let mut host = host_with(HostLimits::default());
    let old = load_declaring(
        &mut host,
        "reader",
        page_reader(),
        Inputs::none()
            .with(InputField::StoredSlug)
            .with(InputField::StoredLink),
    );
    assert_eq!(
        reported(&host, &old, &full_draft()),
        "-|-|-|- ; -|alt|-|page:3"
    );

    let mut host = host_with(HostLimits::default());
    let all = load_declaring(
        &mut host,
        "reader",
        page_reader(),
        InputField::ALL
            .into_iter()
            .fold(Inputs::none(), Inputs::with),
    );
    assert_eq!(
        reported(&host, &all, &full_draft()),
        "Neu|neu|Kurz|https://example.org/neu ; Alt|alt|Vorher|page:3"
    );
}

#[test]
fn an_empty_teaser_or_link_is_handed_over_as_none() {
    // review part 3, N2: as the world documents it
    let mut host = host();
    let id = load_declaring(&mut host, "reader", page_reader(), entered());
    let mut page = full_draft();
    page.new.teaser = Some(String::new());
    page.new.link = Some(String::new());
    assert_eq!(reported(&host, &id, &page), "Neu|neu|-|- ; none");
}

#[test]
fn without_a_declaration_an_extension_sees_nothing() {
    // ADR 0014: empty declaration, empty parameters
    let mut host = host();
    let blind = load_declaring(&mut host, "reader", all_writes(), Inputs::none());
    assert_eq!(reported(&host, &blind, &full_draft()), "-|-|-|- ; none");
}

#[test]
fn stored_fields_that_were_not_read_are_never_replaced_by_nothing() {
    // I12: a hook never runs with less than it declared
    let mut host = host();
    let id = load_declaring(&mut host, "reader", page_reader(), stored());
    let mut page = full_draft();
    page.stored = StoredFields::NotRead;
    assert_eq!(call(&host, &id, &page), Err(CallError::InputUnavailable));
    // read, but the page was never saved: there is nothing to see
    page.stored = StoredFields::NeverSaved;
    assert_eq!(reported(&host, &id, &page), "-|-|-|- ; none");
    // without stored fields declared, nothing needs to be read
    let mut host = host_with(HostLimits::default());
    let fresh = load_declaring(&mut host, "reader", page_reader(), entered());
    page.stored = StoredFields::NotRead;
    assert_eq!(
        reported(&host, &fresh, &page),
        "Neu|neu|Kurz|https://example.org/neu ; none"
    );
}

#[test]
fn the_host_knows_which_chains_need_the_stored_state() {
    let mut host = host();
    let blind = load_declaring(&mut host, "reader", page_reader(), entered());
    let bytes = extension_bytes("reader");
    let manifest = manifest_declaring("old", &bytes, &signer(), page_reader(), stored());
    host.load(&manifest, &bytes).unwrap();
    assert!(!host.needs_stored(&[]));
    assert!(!host.needs_stored(std::slice::from_ref(&blind)));
    assert!(host.needs_stored(&[blind, manifest.id]));
    assert!(!host.needs_stored(&[ExtensionId::new("unknown").unwrap()]));
}

#[test]
fn inputs_without_the_read_capability_are_refused_at_the_call_too() {
    // defence in depth: the call checks the capability again, not only the loader
    let mut host = host();
    let id = load_declaring(&mut host, "reader", page_reader(), entered());
    let loaded = host.extensions.get_mut(&id).unwrap();
    loaded.capabilities = Arc::new(Capabilities::none());
    assert_eq!(
        call(&host, &id, &full_draft()),
        Err(CallError::NotPermitted)
    );
}

#[test]
fn a_read_patch_needs_the_write_capability() {
    let mut host = host();
    let both = Inputs::none()
        .with(InputField::NewTitle)
        .with(InputField::StoredTitle);
    let id = load_declaring(
        &mut host,
        "reader",
        page_reader().allow_write(PatchField::Teaser),
        both.clone(),
    );
    let mut page = full_draft();
    page.new.title = "copy".to_owned();
    match call(&host, &id, &page) {
        Ok(HookOutcome::Enrich(patches)) => {
            assert_eq!(patches.len(), 1);
            assert_eq!(patches[0].field, PatchField::Teaser);
            assert_eq!(text(&patches[0].value), "Alt");
        }
        other => panic!("expected enrich, got {other:?}"),
    }
    let mut host = host_with(HostLimits::default());
    let id = load_declaring(&mut host, "reader", page_reader(), both);
    assert_eq!(call(&host, &id, &page), Err(CallError::NotPermitted));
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

// --- saving through hooks (P0-10) ----------------------------------------------------------

mod saving {
    use super::*;
    use crate::pipeline::{HookChain, SaveError, SaveRequest, save_page_with_hooks_in_memory};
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

    /// A store in which the editor may edit the whole site.
    fn store_editing_the_site() -> InMemoryContentStore {
        let mut grants = grants();
        grants.push(Grant::new::<EditContent>(EDITOR, Scope::Site(SITE)));
        let mut store =
            InMemoryContentStore::new(PolicyEngine::new(PolicyVersion::new(1), grants), schema());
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
        )
        .unwrap();
        let schema = schema();
        run(save_page_with_hooks_in_memory(
            store,
            &chain,
            &schema,
            SaveRequest {
                principal,
                site: SITE,
                page,
                input: input(title),
                expected,
            },
        ))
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
        )
        .unwrap();
        let schema = schema();
        let expected = store.revision(SITE, NEWS);
        run(save_page_with_hooks_in_memory(
            store,
            &chain,
            &schema,
            SaveRequest {
                principal: EDITOR,
                site: SITE,
                page: NEWS,
                input,
                expected,
            },
        ))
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
            "echo:Caf\u{e9}|seite|Kurz|- ; none"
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
            "echo:x|seite|patch-title|- ; none"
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
        let copier = load_declaring(
            &mut host,
            "reader",
            page_reader().allow_write(PatchField::Teaser),
            entered().with(InputField::StoredTitle),
        );
        let host = Arc::new(host);
        let mut store = store();
        save(&mut store, &host, &[], EDITOR, NEWS, "Alt").unwrap();
        let mut raw = input("copy");
        raw.teaser = Some("patch-title".to_owned());
        save_input(&mut store, &host, &[&titler, &copier], raw).unwrap();
        let page = store.page(SITE, NEWS).unwrap();
        assert_eq!(page.title().as_str(), "Gepatcht");
        assert_eq!(
            page.teaser().map(bastioncms_portcullis::PlainText::as_str),
            Some("Alt")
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
        let copy = load_copies(&mut host, "harmless", 1, &teaser).remove(0);
        let second = load_with(&mut host, "reader", teaser);
        let host = Arc::new(host);
        let mut store = store();
        let audit_before = store.audit_trail().len();
        // the same component under two names
        assert!(matches!(
            save_input(&mut store, &host, &[&first, &copy], input("set-teaser")),
            Err(SaveError::ConflictingPatches)
        ));
        // two different extensions (review M1 fix, L3)
        let mut both = input("copy");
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

    /// Steps 0 to 2 of a save of the news page by `principal` (ADR 0014), on one runtime.
    fn decide(
        store: &InMemoryContentStore,
        host: &Arc<ExtensionHost>,
        hooks: &[&ExtensionId],
        principal: PrincipalId,
        title: &str,
    ) -> Result<crate::pipeline::steps::Decided, SaveError> {
        let chain = HookChain::new(
            Arc::clone(host),
            hooks.iter().map(|&id| id.clone()).collect(),
        )
        .unwrap();
        let schema = schema();
        let request = SaveRequest {
            principal,
            expected: store.revision(SITE, NEWS),
            ..request(title)
        };
        run(async {
            let runtime = crate::pipeline::steps::runtime().unwrap();
            let prepared = store
                .check(SITE, async |rx| {
                    crate::pipeline::steps::prepare(rx, &schema, &chain, runtime, request).await
                })
                .await?;
            prepared.run_hooks().await
        })
    }

    /// Step 3 of a decided save.
    fn commit(
        store: &mut InMemoryContentStore,
        decided: crate::pipeline::steps::Decided,
    ) -> Result<bastioncms_keep::Revision, SaveError> {
        let schema = schema();
        run(store.transaction_async(async |tx| {
            crate::pipeline::steps::commit(tx, &schema, decided).await
        }))
    }

    #[test]
    fn a_conflict_before_the_hooks_runs_no_hook() {
        // ADR 0014, step 1: the stored revision must be the one the editor started from, or
        // no hook runs (the looping hook would end in a timeout, not in `Conflict`)
        let mut host = host();
        let looping = load(&mut host, "endless-loop").unwrap();
        let host = Arc::new(host);
        let mut store = store();
        let first = save(&mut store, &host, &[], EDITOR, NEWS, "erst").unwrap();
        save(&mut store, &host, &[], EDITOR, NEWS, "zweit").unwrap();
        let audit_before = store.audit_trail().len();
        for outdated in [Some(first), None] {
            let started = Instant::now();
            assert!(matches!(
                save_expecting(
                    &mut store,
                    &host,
                    &[&looping],
                    (EDITOR, NEWS),
                    "x",
                    outdated
                ),
                Err(SaveError::Store(StoreError::Conflict))
            ));
            assert!(started.elapsed() < HostLimits::default().call_deadline());
        }
        assert_eq!(store.page(SITE, NEWS).unwrap().title().as_str(), "zweit");
        assert_eq!(store.audit_trail().len(), audit_before);
    }

    #[test]
    fn a_user_without_the_right_learns_nothing_about_revisions() {
        // ADR 0014, step 1: the right comes first, so `Conflict` tells an unauthorized user
        // nothing
        let mut host = host();
        let looping = load(&mut host, "endless-loop").unwrap();
        let host = Arc::new(host);
        let mut store = store();
        for expected in [None, Some(bastioncms_keep::Revision::from_stored(12_345))] {
            assert!(matches!(
                save_expecting(
                    &mut store,
                    &host,
                    &[&looping],
                    (EDITOR, EVENT),
                    "x",
                    expected
                ),
                Err(SaveError::NotPermitted)
            ));
        }
        assert!(
            store
                .audit_trail()
                .iter()
                .all(|entry| entry.principal != EDITOR)
        );
    }

    #[test]
    fn a_save_while_the_hooks_ran_is_a_conflict() {
        // ADR 0014, step 3: saved with exactly the revision the editor started from; no
        // second run
        let mut host = host();
        let id = load_with(
            &mut host,
            "harmless",
            Capabilities::none().allow_write(PatchField::Teaser),
        );
        let host = Arc::new(host);
        let mut store = store();
        let decided = decide(&store, &host, &[&id], EDITOR, "set-teaser").unwrap();
        save(&mut store, &host, &[], EDITOR, NEWS, "dazwischen").unwrap();
        let audit_before = store.audit_trail().len();
        assert!(matches!(
            commit(&mut store, decided),
            Err(SaveError::Store(StoreError::Conflict))
        ));
        let record = store.page(SITE, NEWS).unwrap();
        assert_eq!(record.title().as_str(), "dazwischen");
        assert!(record.teaser().is_none());
        assert_eq!(store.audit_trail().len(), audit_before);
    }

    #[test]
    fn rights_revoked_while_the_hooks_ran_refuse_the_save() {
        // ADR 0014, step 3: a fresh token against the current policy (I4, I11)
        let mut host = host();
        let id = load_with(
            &mut host,
            "harmless",
            Capabilities::none().allow_write(PatchField::Teaser),
        );
        let host = Arc::new(host);
        let mut store = store();
        let decided = decide(&store, &host, &[&id], EDITOR, "set-teaser").unwrap();
        store
            .replace_policy(
                OPERATOR,
                PolicyEngine::new(PolicyVersion::new(2), read_grants()),
            )
            .unwrap();
        let audit_before = store.audit_trail().len();
        assert!(matches!(
            commit(&mut store, decided),
            Err(SaveError::NotPermitted)
        ));
        assert!(store.page(SITE, NEWS).is_none());
        assert_eq!(store.audit_trail().len(), audit_before);
    }

    #[test]
    fn a_sibling_taking_the_slug_while_the_hooks_ran_is_refused() {
        // ADR 0014, step 3: the store checks the slug again
        let host = Arc::new(host());
        let mut store = store_editing_the_site();
        let decided = decide(&store, &host, &[], EDITOR, "Titel").unwrap();
        // `input` always uses the slug "seite"; EVENT is a sibling of NEWS
        save(&mut store, &host, &[], EDITOR, EVENT, "Termine").unwrap();
        assert!(matches!(
            commit(&mut store, decided),
            Err(SaveError::Store(StoreError::SlugTaken))
        ));
        assert!(store.page(SITE, NEWS).is_none());
    }

    /// May move every page; may edit everything (so it gains nothing by a move).
    const MOVER: PrincipalId = PrincipalId::new(4);

    /// root ── event ── news, secret; the editor may edit below the event page only, moves
    /// need no second principal.
    fn store_with_moves() -> InMemoryContentStore {
        let grants = vec![
            Grant::new::<EditContent>(EDITOR, Scope::Subtree(SITE, EVENT)),
            Grant::new::<EditContent>(MOVER, Scope::Site(SITE)),
            Grant::new::<bastioncms_warden::MovePage>(MOVER, Scope::Site(SITE)),
        ];
        let mut tree = PageTree::new(SITE, ROOT);
        tree.insert(EVENT, ROOT).unwrap();
        tree.insert(NEWS, EVENT).unwrap();
        tree.insert(SECRET, EVENT).unwrap();
        let mut store = InMemoryContentStore::with_move_review(
            PolicyEngine::new(PolicyVersion::new(1), grants),
            schema(),
            bastioncms_keep::MoveReview::Direct,
        );
        store.add_site(OPERATOR, tree).unwrap();
        store
    }

    fn move_news_below(store: &mut InMemoryContentStore, parent: PageId) {
        store
            .transaction(|tx| {
                let page = tx
                    .authorize::<bastioncms_warden::MovePage>(MOVER, ResourceRef::Page(SITE, NEWS))
                    .map_err(|_| StoreError::NotPermitted)?;
                let target = tx
                    .authorize::<bastioncms_warden::MovePage>(
                        MOVER,
                        ResourceRef::Page(SITE, parent),
                    )
                    .map_err(|_| StoreError::NotPermitted)?;
                tx.move_page(&page, &target)
            })
            .unwrap();
    }

    #[test]
    fn a_page_moved_while_the_hooks_ran_is_saved_against_the_new_tree() {
        // ADR 0014: a move does not change the revision; step 3 authorizes against the new
        // tree, so a move out of the editor's subtree refuses the save, a move within it
        // does not
        let host = Arc::new(host());
        let mut store = store_with_moves();
        let decided = decide(&store, &host, &[], EDITOR, "Titel").unwrap();
        move_news_below(&mut store, SECRET);
        commit(&mut store, decided).unwrap();
        assert_eq!(store.page(SITE, NEWS).unwrap().title().as_str(), "Titel");

        let decided = decide(&store, &host, &[], EDITOR, "Weiter").unwrap();
        move_news_below(&mut store, ROOT);
        let audit_before = store.audit_trail().len();
        assert!(matches!(
            commit(&mut store, decided),
            Err(SaveError::NotPermitted)
        ));
        assert_eq!(store.page(SITE, NEWS).unwrap().title().as_str(), "Titel");
        assert_eq!(store.audit_trail().len(), audit_before);
    }

    #[test]
    fn a_decided_save_is_written_with_its_base_revision() {
        // ADR 0014, step 3: the audit names the revision the hooks decided on
        let mut host = host();
        let id = load_with(
            &mut host,
            "harmless",
            Capabilities::none().allow_write(PatchField::Teaser),
        );
        let host = Arc::new(host);
        let mut store = store();
        let first = save(&mut store, &host, &[], EDITOR, NEWS, "erst").unwrap();
        let decided = decide(&store, &host, &[&id], EDITOR, "set-teaser").unwrap();
        commit(&mut store, decided).unwrap();
        let entry = store.audit_trail().last().unwrap();
        assert_eq!(
            entry.action,
            bastioncms_keep::AuditAction::SavePage { base: Some(first) }
        );
        assert_eq!(
            store.page(SITE, NEWS).unwrap().teaser().unwrap().as_str(),
            "Kurzfassung"
        );
    }

    #[test]
    fn a_user_without_the_right_never_takes_a_place() {
        // security review of the rebuild, M1: the place among the running chains is taken
        // only after the right is proven. With no place free at all, a user without the right
        // still gets `NotPermitted` (so they never took one), the editor gets `Busy`.
        let mut host = host_with(HostLimits::default().tighten_running_chains(0));
        let id = load(&mut host, "harmless").unwrap();
        let host = Arc::new(host);
        let mut store = store();
        assert!(matches!(
            save(&mut store, &host, &[&id], CHIEF, NEWS, "Titel"),
            Err(SaveError::NotPermitted)
        ));
        assert!(matches!(
            save(&mut store, &host, &[&id], EDITOR, EVENT, "Titel"),
            Err(SaveError::NotPermitted)
        ));
        assert!(matches!(
            save(&mut store, &host, &[&id], EDITOR, NEWS, "Titel"),
            Err(SaveError::Busy)
        ));
        let mut per_site = host_with(HostLimits::default().tighten_running_chains_per_site(0));
        let id = load(&mut per_site, "harmless").unwrap();
        let per_site = Arc::new(per_site);
        assert!(matches!(
            save(&mut store, &per_site, &[&id], CHIEF, NEWS, "Titel"),
            Err(SaveError::NotPermitted)
        ));
        assert!(matches!(
            save(&mut store, &per_site, &[&id], EDITOR, NEWS, "Titel"),
            Err(SaveError::Busy)
        ));
        assert!(store.page(SITE, NEWS).is_none());
    }

    #[test]
    fn a_page_runs_one_chain_at_a_time() {
        // ADR 0014, Nr. 5: a second save of the same page while its hooks run is refused at
        // once, without a hook; only a user who may edit the page learns why
        let mut host = host();
        let looping = load(&mut host, "endless-loop").unwrap();
        let quick = load(&mut host, "harmless").unwrap();
        let host = Arc::new(host);
        let slow = HookChain::new(Arc::clone(&host), vec![looping]).unwrap();
        let fast = HookChain::new(host, vec![quick]).unwrap();
        let schema = schema();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut busy_store = store();
            let mut other = store_editing_the_site();
            let mut started = std::pin::pin!(save_page_with_hooks_in_memory(
                &mut busy_store,
                &slow,
                &schema,
                request("x")
            ));
            let pending = std::future::poll_fn(|cx| {
                std::task::Poll::Ready(started.as_mut().poll(cx).is_pending())
            })
            .await;
            assert!(pending, "the slow chain runs on its worker");
            let same_page =
                save_page_with_hooks_in_memory(&mut other, &fast, &schema, request("Titel")).await;
            assert!(
                matches!(same_page, Err(SaveError::PageBusy)),
                "{same_page:?}"
            );
            let stranger = SaveRequest {
                principal: CHIEF,
                ..request("Titel")
            };
            let hidden = save_page_with_hooks_in_memory(&mut other, &fast, &schema, stranger).await;
            assert!(matches!(hidden, Err(SaveError::NotPermitted)), "{hidden:?}");
            let other_page = SaveRequest {
                page: ROOT,
                ..request("Titel")
            };
            save_page_with_hooks_in_memory(&mut other, &fast, &schema, other_page)
                .await
                .unwrap();
            assert!(other.page(SITE, NEWS).is_none());
        });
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
        let chain = HookChain::new(host, vec![id]).unwrap();
        let schema = schema();
        {
            // the future is ready at its first poll, before the looping hook could run
            let future = std::pin::pin!(save_page_with_hooks_in_memory(
                &mut store,
                &chain,
                &schema,
                request("Titel")
            ));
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
        let chain = HookChain::new(Arc::new(host), vec![id]).unwrap();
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
                save_page_with_hooks_in_memory(&mut store, &chain, &schema, request("set-teaser"))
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
        let looping = load_copies(&mut host, "endless-loop", crate::MAX_HOOKS, &all_writes());
        let quick = load(&mut host, "harmless").unwrap();
        let host = Arc::new(host);
        let slow = HookChain::new(Arc::clone(&host), looping).unwrap();
        let fast = HookChain::new(host, vec![quick]).unwrap();
        let schema = schema();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        // the other saves are for another page, so the host's total refuses them, not the
        // limit per page
        let root = |title: &str| SaveRequest {
            page: ROOT,
            ..request(title)
        };
        runtime.block_on(async {
            let mut busy_store = store();
            let mut other = store_editing_the_site();
            {
                let mut started = std::pin::pin!(save_page_with_hooks_in_memory(
                    &mut busy_store,
                    &slow,
                    &schema,
                    request("x")
                ));
                let first = std::future::poll_fn(|cx| {
                    std::task::Poll::Ready(started.as_mut().poll(cx).is_pending())
                })
                .await;
                assert!(first, "the slow chain runs on its worker");
                let refused =
                    save_page_with_hooks_in_memory(&mut other, &fast, &schema, root("Titel")).await;
                assert!(matches!(refused, Err(SaveError::Busy)), "{refused:?}");
            }
            // abandoned: the worker keeps its permit until the running hook ends at its
            // deadline; then the slot is free again
            let abandoned_at = Instant::now();
            loop {
                let saved =
                    save_page_with_hooks_in_memory(&mut other, &fast, &schema, root("Titel")).await;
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
            assert_eq!(other.page(SITE, ROOT).unwrap().title().as_str(), "Titel");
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
        let hooks = [id];
        let checked = draft("set-teaser", "seite");
        let mut patched = input("set-teaser");
        let running = std::sync::atomic::AtomicBool::new(false);
        let sources =
            crate::pipeline::steps::run_hooks(&host, &hooks, &checked, &mut patched, &running)
                .unwrap();
        assert_eq!(patched.teaser.as_deref(), Some("Kurzfassung"));
        assert_eq!(sources.len(), 1);

        let mut untouched = input("set-teaser");
        let abandoned = std::sync::atomic::AtomicBool::new(true);
        assert!(matches!(
            crate::pipeline::steps::run_hooks(&host, &hooks, &checked, &mut untouched, &abandoned),
            Err(SaveError::Runtime)
        ));
        assert!(untouched.teaser.is_none());
    }

    #[test]
    fn a_chain_is_limited_in_length() {
        // security review P0-18, L2/H3: the chain bounds how long a save runs foreign code
        let mut host = host();
        let ids = load_copies(
            &mut host,
            "harmless",
            crate::MAX_HOOKS.saturating_add(1),
            &all_writes(),
        );
        let host = Arc::new(host);
        let at_limit = ids.iter().take(crate::MAX_HOOKS).cloned().collect();
        assert!(HookChain::new(Arc::clone(&host), at_limit).is_ok());
        assert_eq!(
            HookChain::new(host, ids).unwrap_err(),
            crate::ChainError::TooManyHooks
        );
        assert_eq!(
            crate::ChainError::TooManyHooks.to_string(),
            "too many hooks"
        );
        // each field is changed at most once per save (`ConflictingPatches`), so a save has
        // at most one audit source per field
        assert!(PatchField::ALL.len() <= bastioncms_keep::MAX_AUDIT_SOURCES);
    }

    #[test]
    fn a_chain_lists_every_extension_once() {
        // review of the M1 fix, L2: a duplicate would fail every save at runtime
        let mut host = host();
        let id = load(&mut host, "harmless").unwrap();
        let other = load(&mut host, "reader").unwrap();
        let host = Arc::new(host);
        assert_eq!(
            HookChain::new(
                Arc::clone(&host),
                vec![id.clone(), other.clone(), id.clone()]
            )
            .unwrap_err(),
            crate::ChainError::DuplicateHook
        );
        assert_eq!(
            crate::ChainError::DuplicateHook.to_string(),
            "hook listed twice"
        );
        assert!(HookChain::new(host, vec![id, other]).is_ok());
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

    /// May edit the news page; may read its drafts only in `store_with_writer(true)`.
    const WRITER: PrincipalId = PrincipalId::new(3);

    fn store_with_writer(read: bool) -> InMemoryContentStore {
        let mut grants = grants();
        grants.push(Grant::new::<EditContent>(WRITER, Scope::Page(SITE, NEWS)));
        if read {
            grants.push(Grant::new::<ReadDraft>(WRITER, Scope::Page(SITE, NEWS)));
        }
        let mut store =
            InMemoryContentStore::new(PolicyEngine::new(PolicyVersion::new(1), grants), schema());
        store.add_site(OPERATOR, site_tree()).unwrap();
        store
    }

    #[test]
    fn a_hook_sees_the_stored_state_it_declared() {
        let mut host = host();
        let all = InputField::ALL
            .into_iter()
            .fold(Inputs::none(), Inputs::with);
        let id = load_declaring(&mut host, "reader", page_reader(), all);
        let host = Arc::new(host);
        let mut store = store();
        // never saved: read, nothing there
        assert_eq!(
            rejection(save(&mut store, &host, &[&id], EDITOR, NEWS, "Neu")),
            "Neu|seite|-|- ; none"
        );
        let mut first = input("Alt");
        first.teaser = Some("Vorher".to_owned());
        first.link = Some("https://example.org/alt".to_owned());
        save_input(&mut store, &host, &[], first).unwrap();
        let mut second = input("Neu");
        second.link = Some("page:3".to_owned());
        assert_eq!(
            rejection(save_input(&mut store, &host, &[&id], second)),
            "Neu|seite|-|page:3 ; Alt|seite|Vorher|https://example.org/alt"
        );
    }

    #[test]
    fn an_empty_declaration_hands_over_nothing() {
        let mut host = host();
        let blind = load_declaring(&mut host, "reader", Capabilities::none(), Inputs::none());
        let host = Arc::new(host);
        let mut store = store();
        save(&mut store, &host, &[], EDITOR, NEWS, "Alt").unwrap();
        assert_eq!(
            rejection(save(&mut store, &host, &[&blind], EDITOR, NEWS, "Neu")),
            "-|-|-|- ; none"
        );
    }

    #[test]
    fn stored_fields_need_the_users_right_to_read_drafts() {
        // ADR 0014: a declared input that cannot be delivered refuses the save; no hook runs
        // with less than it declared (I12), and the editor learns no stored content
        let mut host = host();
        let copier = load_declaring(
            &mut host,
            "reader",
            page_reader().allow_write(PatchField::Teaser),
            entered().with(InputField::StoredTitle),
        );
        let fresh = load_copies(&mut host, "harmless", 1, &all_writes()).remove(0);
        let host = Arc::new(host);
        let mut store = store_with_writer(false);
        save(&mut store, &host, &[], WRITER, NEWS, "Alt").unwrap();
        let audit_before = store.audit_trail().len();
        let revision = store.revision(SITE, NEWS);
        assert!(matches!(
            save(&mut store, &host, &[&fresh, &copier], WRITER, NEWS, "copy"),
            Err(SaveError::InputUnavailable)
        ));
        assert_eq!(store.revision(SITE, NEWS), revision);
        assert_eq!(store.audit_trail().len(), audit_before);
        // a chain that declares only the fields as entered needs no read right
        save(&mut store, &host, &[&fresh], WRITER, NEWS, "Hallo").unwrap();

        // with the read right, the stored title flows into the patch
        let mut store = store_with_writer(true);
        save(&mut store, &host, &[], WRITER, NEWS, "Alt").unwrap();
        save(&mut store, &host, &[&copier], WRITER, NEWS, "copy").unwrap();
        assert_eq!(
            store.page(SITE, NEWS).unwrap().teaser().unwrap().as_str(),
            "Alt"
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
        let [first, second] =
            <[ExtensionId; 2]>::try_from(load_copies(&mut host, "harmless", 2, &all_writes()))
                .unwrap();
        let host = Arc::new(host);
        let mut store = store();
        assert!(matches!(
            save(
                &mut store,
                &host,
                &[&first, &second],
                EDITOR,
                NEWS,
                "set-title"
            ),
            Err(SaveError::ConflictingPatches)
        ));
        assert!(store.page(SITE, NEWS).is_none());
    }

    #[test]
    fn reading_alone_or_elsewhere_is_not_enough() {
        // review part 3, N1: a user who may only read gets `NotPermitted` (no hint at hooks),
        // the read right on another page does not deliver the stored state of this one
        let mut host = host();
        let copier = load_declaring(
            &mut host,
            "reader",
            page_reader().allow_write(PatchField::Teaser),
            entered().with(InputField::StoredTitle),
        );
        let host = Arc::new(host);
        let mut grants = grants();
        grants.push(Grant::new::<EditContent>(WRITER, Scope::Page(SITE, NEWS)));
        grants.push(Grant::new::<ReadDraft>(WRITER, Scope::Page(SITE, EVENT)));
        let reader_only = PrincipalId::new(5);
        grants.push(Grant::new::<ReadDraft>(
            reader_only,
            Scope::Page(SITE, NEWS),
        ));
        let mut store =
            InMemoryContentStore::new(PolicyEngine::new(PolicyVersion::new(1), grants), schema());
        store.add_site(OPERATOR, site_tree()).unwrap();
        save(&mut store, &host, &[], WRITER, NEWS, "Alt").unwrap();
        assert!(matches!(
            save(&mut store, &host, &[&copier], reader_only, NEWS, "copy"),
            Err(SaveError::NotPermitted)
        ));
        assert!(matches!(
            save(&mut store, &host, &[&copier], WRITER, NEWS, "copy"),
            Err(SaveError::InputUnavailable)
        ));
        assert_eq!(store.page(SITE, NEWS).unwrap().title().as_str(), "Alt");
    }

    #[test]
    fn stored_fields_follow_the_store_policy() {
        // Review P0-10, M1: whether the stored state is handed over follows the store's
        // policy, also after it changed; no caller-supplied policy is involved.
        let mut host = host();
        let id = load_declaring(
            &mut host,
            "reader",
            page_reader().allow_write(PatchField::Teaser),
            entered().with(InputField::StoredTitle),
        );
        let host = Arc::new(host);
        let mut store = store_with_writer(false);
        save(&mut store, &host, &[], WRITER, NEWS, "Alt").unwrap();
        assert!(matches!(
            save(&mut store, &host, &[&id], WRITER, NEWS, "copy"),
            Err(SaveError::InputUnavailable)
        ));

        let mut wider = grants();
        wider.push(Grant::new::<EditContent>(WRITER, Scope::Page(SITE, NEWS)));
        wider.push(Grant::new::<ReadDraft>(WRITER, Scope::Page(SITE, NEWS)));
        store
            .replace_policy(OPERATOR, PolicyEngine::new(PolicyVersion::new(2), wider))
            .unwrap();
        save(&mut store, &host, &[&id], WRITER, NEWS, "copy").unwrap();
        assert_eq!(
            store.page(SITE, NEWS).unwrap().teaser().unwrap().as_str(),
            "Alt"
        );
        let chain = HookChain::new(Arc::clone(&host), vec![id]).unwrap();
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
        let chain = HookChain::new(Arc::clone(&host), vec![]).unwrap();
        let result = run(save_page_with_hooks_in_memory(
            &mut store,
            &chain,
            &other_schema,
            request("Titel"),
        ));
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
        admin: PgConnectOptions,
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
                    admin: admin.clone(),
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
            site_policy(site),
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

    /// The operator may create pages, the editor may edit the news page.
    fn site_policy(site: SiteId) -> PolicyEngine {
        PolicyEngine::new(
            PolicyVersion::new(1),
            vec![
                Grant::new::<CreatePage>(OPERATOR, Scope::Site(site)),
                Grant::new::<EditContent>(EDITOR, Scope::Page(site, NEWS)),
            ],
        )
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
        )
        .unwrap();
        let schema = schema();
        save_page_with_hooks(
            store,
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stored_fields_come_from_the_check_and_need_the_read_right() {
        // ADR 0014: step 1 reads the declared stored fields in its snapshot, with `ReadDraft`;
        // without the right the save is refused and nothing is written
        let mut host = host();
        let copier = load_declaring(
            &mut host,
            "reader",
            page_reader().allow_write(PatchField::Teaser),
            entered().with(InputField::StoredTitle),
        );
        let host = Arc::new(host);
        let (site, store) = site().await;
        save(&store, &host, &[], (site, EDITOR, NEWS), "Alt", None)
            .await
            .unwrap();
        let revision = stored(site, NEWS).await.unwrap().revision;
        let audit_before = audit_entries(site).await;
        assert!(matches!(
            save(
                &store,
                &host,
                &[&copier],
                (site, EDITOR, NEWS),
                "copy",
                Some(revision)
            )
            .await,
            Err(SaveError::InputUnavailable)
        ));
        assert_eq!(stored(site, NEWS).await.unwrap().revision, revision);
        assert_eq!(audit_entries(site).await, audit_before);

        let grants = vec![
            Grant::new::<CreatePage>(OPERATOR, Scope::Site(site)),
            Grant::new::<EditContent>(EDITOR, Scope::Page(site, NEWS)),
            Grant::new::<ReadDraft>(EDITOR, Scope::Page(site, NEWS)),
        ];
        let reading = PgContentStore::new(
            LocalPool::connect(setup().await.backend.clone(), 1)
                .await
                .unwrap(),
            PolicyEngine::new(PolicyVersion::new(1), grants),
            schema(),
        );
        save(
            &reading,
            &host,
            &[&copier],
            (site, EDITOR, NEWS),
            "copy",
            Some(revision),
        )
        .await
        .unwrap();
        let page = stored(site, NEWS).await.unwrap();
        assert_eq!(page.title, "copy");
        assert_eq!(page.teaser.as_deref(), Some("Alt"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_hook_at_its_deadline_holds_no_connection_and_no_lock() {
        // ADR 0014, Nr. 6: with a pool of one connection, another write of the site finishes
        // while a hook runs to its deadline. Before ADR 0014 the hooks ran inside the write
        // transaction and the other write waited for them (measured in P0-21). Ordering, not
        // timing: the other write ends before the hooks do.
        let (site, _) = site().await;
        let store = PgContentStore::new(
            LocalPool::connect(setup().await.backend.clone(), 1)
                .await
                .unwrap(),
            site_policy(site),
            schema(),
        );
        let mut host = host_with(HostLimits::default());
        let looping = load(&mut host, "endless-loop").unwrap();
        let chain = HookChain::new(Arc::new(host), vec![looping]).unwrap();
        let schema = schema();
        let request = SaveRequest {
            principal: EDITOR,
            site,
            page: NEWS,
            input: PageInput {
                title: "x".to_owned(),
                slug: "seite".to_owned(),
                teaser: None,
                link: None,
                layout: "standard".to_owned(),
            },
            expected: None,
        };
        let runtime = crate::pipeline::steps::runtime().unwrap();
        let prepared = store
            .check(site, async |rx| {
                crate::pipeline::steps::prepare(rx, &schema, &chain, runtime, request).await
            })
            .await
            .unwrap();
        // the hook runs on its worker once the save is polled (review of the rebuild, L2)
        let mut hooks = std::pin::pin!(prepared.run_hooks());
        let running =
            std::future::poll_fn(|cx| std::task::Poll::Ready(hooks.as_mut().poll(cx).is_pending()))
                .await;
        assert!(running, "the hook runs");
        store
            .transaction(site, async |tx| {
                let auth = tx
                    .authorize::<CreatePage>(OPERATOR, ResourceRef::Page(site, ROOT))
                    .map_err(|_| StoreError::NotPermitted)?;
                tx.create_page(&auth, PageId::new(30)).await
            })
            .await
            .unwrap();
        // the other write took the only connection and is done; the hook still runs
        let still_running =
            std::future::poll_fn(|cx| std::task::Poll::Ready(hooks.as_mut().poll(cx).is_pending()))
                .await;
        assert!(still_running, "the hook ended before the other write");
        assert!(matches!(
            hooks.await,
            Err(SaveError::Hook(CallError::Timeout))
        ));
    }

    #[test]
    fn outside_a_tokio_runtime_nothing_runs_against_postgres() {
        // as with the in-memory store: refused at the first poll, before any check
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (site, store) = runtime.block_on(site());
        let mut host = host_with(HostLimits::default());
        let looping = load(&mut host, "endless-loop").unwrap();
        let chain = HookChain::new(Arc::new(host), vec![looping]).unwrap();
        let schema = schema();
        let request = SaveRequest {
            principal: EDITOR,
            site,
            page: NEWS,
            input: PageInput {
                title: "x".to_owned(),
                slug: "seite".to_owned(),
                teaser: None,
                link: None,
                layout: "standard".to_owned(),
            },
            expected: None,
        };
        {
            let future = std::pin::pin!(save_page_with_hooks(&store, &chain, &schema, request));
            let polled = future.poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
            assert!(matches!(
                polled,
                std::task::Poll::Ready(Err(SaveError::Runtime))
            ));
        }
        assert!(runtime.block_on(stored(site, NEWS)).is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_conflict_before_the_hooks_runs_no_hook_and_writes_nothing() {
        // ADR 0014, step 1, with PostgreSQL: the looping hook never starts
        let (site, store) = site().await;
        let mut host = host_with(HostLimits::default());
        let looping = load(&mut host, "endless-loop").unwrap();
        let host = Arc::new(host);
        let first = save(&store, &host, &[], (site, EDITOR, NEWS), "erst", None)
            .await
            .unwrap();
        let audit_before = audit_entries(site).await;
        for outdated in [None, Some(first.get().saturating_add(1_000))] {
            let started = Instant::now();
            let result = save(
                &store,
                &host,
                &[&looping],
                (site, EDITOR, NEWS),
                "x",
                outdated,
            )
            .await;
            assert!(
                matches!(result, Err(SaveError::Store(StoreError::Conflict))),
                "{result:?}"
            );
            assert!(started.elapsed() < HostLimits::default().call_deadline());
        }
        assert_eq!(audit_entries(site).await, audit_before);
        assert_eq!(stored(site, NEWS).await.unwrap().title, "erst");
        // and the save with the right revision names it as its base in the audit
        save(
            &store,
            &host,
            &[],
            (site, EDITOR, NEWS),
            "zweit",
            Some(first.get()),
        )
        .await
        .unwrap();
        assert_eq!(last_base_revision(site).await, Some(first.get()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn of_two_first_saves_exactly_one_wins() {
        // ADR 0014: both start from "never saved"; the other one is refused (`PageBusy` while
        // the first runs, `Conflict` after it), never silently overwritten
        let (site, store) = site().await;
        let host = Arc::new(host_with(HostLimits::default()));
        let (a, b) = tokio::join!(
            save(&store, &host, &[], (site, EDITOR, NEWS), "a", None),
            save(&store, &host, &[], (site, EDITOR, NEWS), "b", None)
        );
        let won = [&a, &b].iter().filter(|result| result.is_ok()).count();
        assert_eq!(won, 1, "{a:?} {b:?}");
        for result in [&a, &b] {
            assert!(
                matches!(
                    result,
                    Ok(_) | Err(SaveError::PageBusy | SaveError::Store(StoreError::Conflict))
                ),
                "{result:?}"
            );
        }
        assert_eq!(audit_entries(site).await, 1);
    }

    /// Page saves in the audit of the site (as the superuser of the test database).
    async fn audit_entries(site: SiteId) -> i64 {
        let admin = sqlx::PgPool::connect_with(setup().await.admin.clone())
            .await
            .unwrap();
        sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!" FROM bastion.audit
               WHERE site_id = $1 AND action = 'save_page'"#,
            i64::try_from(site.get()).unwrap()
        )
        .fetch_one(&admin)
        .await
        .unwrap()
    }

    async fn last_base_revision(site: SiteId) -> Option<u64> {
        let admin = sqlx::PgPool::connect_with(setup().await.admin.clone())
            .await
            .unwrap();
        sqlx::query_scalar!(
            "SELECT base_revision FROM bastion.audit
             WHERE site_id = $1 AND action = 'save_page' ORDER BY id DESC LIMIT 1",
            i64::try_from(site.get()).unwrap()
        )
        .fetch_one(&admin)
        .await
        .unwrap()
        .map(|base| u64::try_from(base).unwrap())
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
        let mut host = host_with(HostLimits::default());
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
            let mut linking = host_with(HostLimits::default());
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
        // a check covers one site; a request naming another gets no token there
        let (other, _) = site().await;
        let (site, store) = site().await;
        let (host, id) = teaser_host();
        let chain = HookChain::new(host, vec![id]).unwrap();
        let schema = schema();
        let request = SaveRequest {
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
        };
        let runtime = crate::pipeline::steps::runtime().unwrap();
        let result = store
            .check(site, async |rx| {
                crate::pipeline::steps::prepare(rx, &schema, &chain, runtime, request).await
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

// --- only UTF-8 (P0-27) --------------------------------------------------------------------

#[test]
fn signed_component_with_utf16_strings_is_refused() {
    for encoding in [0x01, 0x02] {
        for nested in [false, true] {
            let mut host = host();
            let bytes = crate::encoding::tests::component_lifting(encoding, nested);
            let manifest = manifest_for("utf16", &bytes, &signer());
            assert_eq!(
                host.load(&manifest, &bytes),
                Err(LoadError::NotUtf8),
                "{encoding} {nested}"
            );
            assert!(!host.is_loaded(&manifest.id));
        }
    }
}

#[test]
fn the_encoding_is_read_only_after_the_signature() {
    // unsigned bytes with UTF-16 fail on the signature, not on the encoding
    let mut host = host();
    let bytes = crate::encoding::tests::component_lifting(0x01, false);
    let mut manifest = manifest_for(
        "utf16",
        &bytes,
        &SigningKey::from_bytes(&OTHER_TEST_ONLY_SEED),
    );
    assert_eq!(host.load(&manifest, &bytes), Err(LoadError::BadSignature));
    manifest = manifest_for("utf16", b"other bytes", &signer());
    assert_eq!(host.load(&manifest, &bytes), Err(LoadError::HashMismatch));
}
