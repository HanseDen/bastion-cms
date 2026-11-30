//! Tests of the extension host against the test extensions in `test-extensions/`
//! (built by `scripts/build-test-extensions.sh`, found via `$BASTION_TEST_EXTENSIONS`).

use std::path::PathBuf;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer, SigningKey};

use super::*;
use crate::manifest::signing_message;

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
    let id = ExtensionId::new(name).unwrap();
    let sha256 = component_sha256(bytes);
    let signature = signer.sign(&signing_message(&id, &sha256)).to_bytes();
    ExtensionManifest {
        id,
        sha256,
        key: KeyId::new("test").unwrap(),
        signature,
    }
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
    let mut state = CallState::new(&HostLimits::default());
    state.bad_result = true;
    assert_eq!(assemble(Ok(()), &mut state), Err(CallError::BadResult));
    assert_eq!(
        assemble(Err(String::from("nein")), &mut state),
        Err(CallError::BadResult)
    );
}

#[test]
fn outcome_is_assembled_from_result_and_patches() {
    let mut state = CallState::new(&HostLimits::default());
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
        field: ExtensionText(String::from("slug")),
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
        host.before_save(&id, &draft("Hallo", "hallo")),
        Ok(HookOutcome::Accept)
    );
    match host.before_save(&id, &draft("", "x")) {
        Ok(HookOutcome::Reject(reason)) => assert_eq!(text(&reason), "title must not be empty"),
        other => panic!("expected reject, got {other:?}"),
    }
    match host.before_save(&id, &draft("Neue Seite", "")) {
        Ok(HookOutcome::Enrich(patches)) => {
            assert_eq!(patches.len(), 1);
            assert_eq!(text(&patches[0].field), "slug");
            assert_eq!(text(&patches[0].value), "neue-seite");
        }
        other => panic!("expected enrich, got {other:?}"),
    }
}

#[test]
fn patches_are_discarded_when_the_extension_rejects() {
    let mut host = host();
    let id = load(&mut host, "harmless").unwrap();
    match host.before_save(&id, &draft("patch-then-reject", "x")) {
        Ok(HookOutcome::Reject(reason)) => assert_eq!(text(&reason), "changed my mind"),
        other => panic!("expected reject, got {other:?}"),
    }
}

#[test]
fn every_call_gets_a_fresh_instance() {
    let mut host = host();
    let id = load(&mut host, "harmless").unwrap();
    for _ in 0..3 {
        match host.before_save(&id, &draft("count", "x")) {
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
        host.before_save(&looping, &draft("x", "x")),
        Err(CallError::Timeout)
    );
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "deadline was not enforced"
    );
    assert_eq!(
        host.before_save(&harmless, &draft("Hallo", "hallo")),
        Ok(HookOutcome::Accept)
    );
}

#[test]
fn memory_bomb_hits_the_limit_and_the_host_stays_available() {
    let mut host = host_with(HostLimits::default().tighten_memory_bytes(4 * 1024 * 1024));
    let bomb = load(&mut host, "memory-bomb").unwrap();
    let harmless = load(&mut host, "harmless").unwrap();
    assert_eq!(
        host.before_save(&bomb, &draft("x", "x")),
        Err(CallError::ResourceLimit)
    );
    assert_eq!(
        host.before_save(&harmless, &draft("Hallo", "hallo")),
        Ok(HookOutcome::Accept)
    );
}

#[test]
fn too_little_memory_to_instantiate_is_a_resource_limit() {
    let mut host = host_with(HostLimits::default().tighten_memory_bytes(1024));
    let harmless = load(&mut host, "harmless").unwrap();
    assert_eq!(
        host.before_save(&harmless, &draft("Hallo", "hallo")),
        Err(CallError::ResourceLimit)
    );
}

#[test]
fn oversized_results_are_refused() {
    let mut host = host();
    let id = load(&mut host, "harmless").unwrap();
    assert_eq!(
        host.before_save(&id, &draft("big", "x")),
        Err(CallError::BadResult),
        "reason above MAX_REASON_BYTES"
    );
    assert_eq!(
        host.before_save(&id, &draft("many", "x")),
        Err(CallError::BadResult),
        "more than MAX_PATCHES patches"
    );
    assert_eq!(
        host.before_save(&id, &draft("long-value", "x")),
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
        host.before_save(&bomb, &draft("x", "x")),
        Err(CallError::BadResult)
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "the extension was not stopped at MAX_PATCHES"
    );
    assert_eq!(
        host.before_save(&harmless, &draft("Hallo", "hallo")),
        Ok(HookOutcome::Accept)
    );
}

#[test]
fn oversized_input_is_refused_before_the_call() {
    let mut host = host_with(HostLimits::default().tighten_input_bytes(10));
    let id = load(&mut host, "harmless").unwrap();
    assert_eq!(
        host.before_save(&id, &draft("12345", "123456")),
        Err(CallError::InputTooLarge)
    );
    assert_eq!(
        host.before_save(&id, &draft("12345", "12345")),
        Ok(HookOutcome::Accept)
    );
    let with_teaser = PageDraft {
        teaser: Some("t".to_owned()),
        ..draft("12345", "12345")
    };
    assert_eq!(
        host.before_save(&id, &with_teaser),
        Err(CallError::InputTooLarge)
    );
}

#[test]
fn trapping_extension_is_reported_and_the_host_stays_available() {
    let mut host = host();
    let id = load(&mut host, "harmless").unwrap();
    assert_eq!(
        host.before_save(&id, &draft("panic", "x")),
        Err(CallError::Trap)
    );
    assert_eq!(
        host.before_save(&id, &draft("Hallo", "hallo")),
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
        host.before_save(&ExtensionId::new("nope").unwrap(), &draft("x", "x")),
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
    let mut state = CallState::new(&limits);
    assert_eq!(state.memory_growing(0, 600, None).ok(), Some(true));
    assert_eq!(state.memory_growing(0, 600, None).ok(), Some(false));
    assert!(state.limit_hit);
    // growing the first memory within the remaining budget is fine
    let mut state = CallState::new(&limits);
    assert_eq!(state.memory_growing(0, 600, None).ok(), Some(true));
    assert_eq!(state.memory_growing(600, 1000, None).ok(), Some(true));
    assert_eq!(state.memory_growing(1000, 1001, None).ok(), Some(false));
}

#[test]
fn table_limit_is_a_sum_over_all_tables() {
    let limits = HostLimits::default().tighten_table_elements(10);
    let mut state = CallState::new(&limits);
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
    let mut state = CallState::new(&HostLimits::default());
    assert_eq!(state.memory_growing(10, 20, None).ok(), Some(false));
    assert!(state.limit_hit);
}
