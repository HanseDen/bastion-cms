//! Only UTF-8 between host and extensions (P0-27): a component whose canonical functions pass
//! strings as UTF-16 or latin1+UTF-16 is refused before it is compiled.
//!
//! # Security
//!
//! The host never converts character sets: a conversion could map distinct guest strings to
//! the same host string (or back) and so slip past checks that compare strings. The canonical
//! ABI's default is UTF-8; only the options `string-encoding=utf16` and
//! `string-encoding=latin1+utf16` choose otherwise, and those are refused wherever they
//! appear, also in nested components. Bytes that cannot be read are refused as well (fail
//! closed, I12). The bytes are bounded by `HostLimits::max_component_bytes` before this runs.

use wasmparser::{CanonicalFunction, CanonicalOption, Parser, Payload};

/// Why the string encoding of a component was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EncodingError {
    /// A canonical function uses UTF-16 or latin1+UTF-16.
    NotUtf8,
    /// The bytes could not be read as a WebAssembly binary.
    Unreadable,
}

/// Accepts `component` if no canonical function in it (or in a nested component) chooses a
/// string encoding other than UTF-8.
pub(crate) fn only_utf8(component: &[u8]) -> Result<(), EncodingError> {
    for payload in Parser::new(0).parse_all(component) {
        let payload = payload.map_err(|_| EncodingError::Unreadable)?;
        if let Payload::ComponentCanonicalSection(section) = payload {
            for function in section {
                let function = function.map_err(|_| EncodingError::Unreadable)?;
                if options(&function).iter().copied().any(not_utf8) {
                    return Err(EncodingError::NotUtf8);
                }
            }
        }
    }
    Ok(())
}

const fn not_utf8(option: CanonicalOption) -> bool {
    matches!(
        option,
        CanonicalOption::UTF16 | CanonicalOption::CompactUTF16
    )
}

/// The canonical options of `function`. Deliberately without a wildcard: should a new
/// version of wasmparser add a function, this stops compiling until it is sorted in
/// (the version follows wasmtime's).
fn options(function: &CanonicalFunction) -> &[CanonicalOption] {
    match function {
        CanonicalFunction::Lift { options, .. }
        | CanonicalFunction::Lower { options, .. }
        | CanonicalFunction::TaskReturn { options, .. }
        | CanonicalFunction::StreamRead { options, .. }
        | CanonicalFunction::StreamWrite { options, .. }
        | CanonicalFunction::FutureRead { options, .. }
        | CanonicalFunction::FutureWrite { options, .. }
        | CanonicalFunction::ErrorContextNew { options }
        | CanonicalFunction::ErrorContextDebugMessage { options } => options,
        CanonicalFunction::ResourceNew { .. }
        | CanonicalFunction::ResourceDrop { .. }
        | CanonicalFunction::ResourceRep { .. }
        | CanonicalFunction::ThreadSpawnRef { .. }
        | CanonicalFunction::ThreadSpawnIndirect { .. }
        | CanonicalFunction::ThreadAvailableParallelism
        | CanonicalFunction::BackpressureInc
        | CanonicalFunction::BackpressureDec
        | CanonicalFunction::TaskCancel
        | CanonicalFunction::ContextGet { .. }
        | CanonicalFunction::ContextSet { .. }
        | CanonicalFunction::ThreadYield
        | CanonicalFunction::SubtaskDrop
        | CanonicalFunction::SubtaskCancel { .. }
        | CanonicalFunction::StreamNew { .. }
        | CanonicalFunction::StreamForward { .. }
        | CanonicalFunction::StreamCancelRead { .. }
        | CanonicalFunction::StreamCancelWrite { .. }
        | CanonicalFunction::StreamDropReadable { .. }
        | CanonicalFunction::StreamDropWritable { .. }
        | CanonicalFunction::FutureNew { .. }
        | CanonicalFunction::FutureForward { .. }
        | CanonicalFunction::FutureCancelRead { .. }
        | CanonicalFunction::FutureCancelWrite { .. }
        | CanonicalFunction::FutureDropReadable { .. }
        | CanonicalFunction::FutureDropWritable { .. }
        | CanonicalFunction::ErrorContextDrop
        | CanonicalFunction::WaitableSetNew
        | CanonicalFunction::WaitableSetWait { .. }
        | CanonicalFunction::WaitableSetPoll { .. }
        | CanonicalFunction::WaitableSetDrop
        | CanonicalFunction::WaitableJoin
        | CanonicalFunction::ThreadIndex
        | CanonicalFunction::ThreadNewIndirect { .. }
        | CanonicalFunction::ThreadResumeLater
        | CanonicalFunction::ThreadSuspend
        | CanonicalFunction::ThreadSuspendThenResume
        | CanonicalFunction::ThreadYieldThenResume
        | CanonicalFunction::ThreadSuspendThenPromote
        | CanonicalFunction::ThreadYieldThenPromote => &[],
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Preamble of a component binary (version 0x0d, layer 1).
    const COMPONENT: [u8; 8] = [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];

    /// A component whose canonical section has one `canon lift` (core function 0, type 0) with
    /// the string encoding `encoding` (0 = utf8, 1 = utf16, 2 = latin1+utf16), optionally
    /// nested inside an outer component.
    pub(crate) fn component_lifting(encoding: u8, nested: bool) -> Vec<u8> {
        // section 8 (canon), 1 function: lift 0x00 0x00, core func 0, 1 option, type 0
        let canon = [0x08, 0x07, 0x01, 0x00, 0x00, 0x00, 0x01, encoding, 0x00];
        let mut inner = COMPONENT.to_vec();
        inner.extend_from_slice(&canon);
        if !nested {
            return inner;
        }
        let mut outer = COMPONENT.to_vec();
        // section 4 (component) holding the inner component
        outer.push(0x04);
        outer.push(u8::try_from(inner.len()).unwrap());
        outer.extend_from_slice(&inner);
        outer
    }

    /// Like [`component_lifting`], with a `canon lower` (component function 0) instead.
    fn component_lowering(encoding: u8) -> Vec<u8> {
        let mut bytes = COMPONENT.to_vec();
        // lower 0x01 0x00, func 0, 1 option
        bytes.extend_from_slice(&[0x08, 0x06, 0x01, 0x01, 0x00, 0x00, 0x01, encoding]);
        bytes
    }

    #[test]
    fn utf16_and_latin1_utf16_are_refused_wherever_they_appear() {
        for encoding in [0x01, 0x02] {
            assert_eq!(
                only_utf8(&component_lifting(encoding, false)),
                Err(EncodingError::NotUtf8)
            );
            assert_eq!(
                only_utf8(&component_lifting(encoding, true)),
                Err(EncodingError::NotUtf8),
                "nested"
            );
            assert_eq!(
                only_utf8(&component_lowering(encoding)),
                Err(EncodingError::NotUtf8),
                "lower"
            );
        }
    }

    #[test]
    fn utf8_explicit_or_by_default_is_accepted() {
        assert_eq!(only_utf8(&component_lifting(0x00, false)), Ok(()));
        assert_eq!(only_utf8(&component_lifting(0x00, true)), Ok(()));
        assert_eq!(only_utf8(&component_lowering(0x00)), Ok(()));
        // a component without canonical functions
        assert_eq!(only_utf8(&COMPONENT), Ok(()));
    }

    #[test]
    fn every_function_with_options_is_looked_at() {
        // the async and error-context functions carry string encodings as well
        let utf16 = || -> Box<[CanonicalOption]> { Box::new([CanonicalOption::UTF16]) };
        for function in [
            CanonicalFunction::TaskReturn {
                result: None,
                options: utf16(),
            },
            CanonicalFunction::StreamRead {
                ty: 0,
                options: utf16(),
            },
            CanonicalFunction::StreamWrite {
                ty: 0,
                options: utf16(),
            },
            CanonicalFunction::FutureRead {
                ty: 0,
                options: utf16(),
            },
            CanonicalFunction::FutureWrite {
                ty: 0,
                options: utf16(),
            },
            CanonicalFunction::ErrorContextNew { options: utf16() },
            CanonicalFunction::ErrorContextDebugMessage { options: utf16() },
        ] {
            assert_eq!(options(&function), [CanonicalOption::UTF16], "{function:?}");
        }
        assert!(options(&CanonicalFunction::TaskCancel).is_empty());
    }

    #[test]
    fn unreadable_bytes_are_refused() {
        assert_eq!(only_utf8(b""), Err(EncodingError::Unreadable));
        assert_eq!(only_utf8(b"not wasm"), Err(EncodingError::Unreadable));
        // a canonical section cut short
        let mut cut = component_lifting(0x01, false);
        cut.truncate(cut.len() - 3);
        assert_eq!(only_utf8(&cut), Err(EncodingError::Unreadable));
        // an unknown option byte
        assert_eq!(
            only_utf8(&component_lifting(0x7f, false)),
            Err(EncodingError::Unreadable)
        );
    }

    #[test]
    fn the_real_test_extensions_are_utf8() {
        let dir = std::env::var("BASTION_TEST_EXTENSIONS")
            .unwrap_or_else(|_| "../../target/test-extensions".to_owned());
        let harmless = std::fs::read(format!("{dir}/harmless.wasm")).unwrap();
        assert_eq!(only_utf8(&harmless), Ok(()));
        let reader = std::fs::read(format!("{dir}/reader.wasm")).unwrap();
        assert_eq!(only_utf8(&reader), Ok(()));
    }

    /// The `[[package]]` blocks of a `Cargo.lock`.
    fn packages(lock: &str) -> impl Iterator<Item = &str> {
        lock.split("[[package]]\n").skip(1)
    }

    /// The value of `key = "..."` in a package block.
    fn field<'a>(block: &'a str, key: &str) -> Option<&'a str> {
        block.lines().find_map(|line| {
            line.strip_prefix(key)?
                .strip_prefix(" = \"")?
                .strip_suffix('"')
        })
    }

    /// The entries of `dependencies = [...]` in a package block, as `name` or `name version`
    /// (a trailing source in parentheses is dropped).
    fn dependencies(block: &str) -> Vec<String> {
        block
            .lines()
            .skip_while(|line| *line != "dependencies = [")
            .skip(1)
            .take_while(|line| *line != "]")
            .map(|line| {
                let entry = line.trim().trim_end_matches(',').trim_matches('"');
                entry.split(' ').take(2).collect::<Vec<_>>().join(" ")
            })
            .collect()
    }

    /// The crates that must read with the one wasmparser: wasmtime translates and validates
    /// components there, Casemate reads the canonical options (`only_utf8`).
    const WASMPARSER_USERS: [&str; 2] = ["wasmtime-environ", "bastioncms-casemate"];

    /// Checks that the lockfile holds exactly one wasmparser and that wasmtime and Casemate
    /// both read with it; returns its version.
    fn single_wasmparser_of_wasmtime(lock: &str) -> Result<&str, String> {
        let versions: Vec<&str> = packages(lock)
            .filter(|block| field(block, "name") == Some("wasmparser"))
            .map(|block| field(block, "version").unwrap_or(""))
            .collect();
        let [version] = versions.as_slice() else {
            return Err(format!("wasmparser {} times: {versions:?}", versions.len()));
        };
        let pinned = format!("wasmparser {version}");
        for user in WASMPARSER_USERS {
            let blocks: Vec<&str> = packages(lock)
                .filter(|block| field(block, "name") == Some(user))
                .collect();
            let [block] = blocks.as_slice() else {
                return Err(format!("{user} {} times", blocks.len()));
            };
            let uses = dependencies(block)
                .iter()
                .any(|entry| entry == "wasmparser" || *entry == pinned);
            if !uses {
                return Err(format!("{user} does not use this wasmparser"));
            }
        }
        Ok(version)
    }

    /// A package block named `name` with the dependencies `deps`.
    fn package(name: &str, deps: &[&str]) -> String {
        let deps: String = deps
            .iter()
            .map(|dep| [" \"", dep, "\",\n"].concat())
            .collect();
        format!(
            "[[package]]\nname = \"{name}\"\nversion = \"1.0.0\"\ndependencies = [\n{deps}]\n\n"
        )
    }

    fn wasmparser(version: &str) -> String {
        format!("[[package]]\nname = \"wasmparser\"\nversion = \"{version}\"\n\n")
    }

    /// A lockfile with wasmtime-environ and Casemate using `environ` and `casemate` as their
    /// wasmparser entry, and wasmparser packages of `versions`.
    fn lock(environ: &str, casemate: &str, versions: &[&str]) -> String {
        let parsers: String = versions.iter().map(|v| wasmparser(v)).collect();
        format!(
            "version = 4\n\n{}{}{parsers}",
            package("wasmtime-environ", &["anyhow", environ]),
            package("bastioncms-casemate", &["wasmtime", casemate]),
        )
    }

    #[test]
    fn the_lockfile_check_accepts_one_wasmparser_used_by_wasmtime_and_casemate() {
        let ok = lock("wasmparser", "wasmparser", &["0.263.0"]);
        assert_eq!(single_wasmparser_of_wasmtime(&ok), Ok("0.263.0"));
        // cargo names version and source in the entry when the name alone is ambiguous
        let named = lock(
            "wasmparser 0.263.0",
            "wasmparser 0.263.0 (registry+https://github.com/rust-lang/crates.io-index)",
            &["0.263.0"],
        );
        assert_eq!(single_wasmparser_of_wasmtime(&named), Ok("0.263.0"));
    }

    #[test]
    fn the_lockfile_check_refuses_a_second_wasmparser() {
        // e.g. a new direct dependency that brings its own wasmparser
        let two = lock("wasmparser", "wasmparser", &["0.263.0", "0.240.0"]);
        assert!(single_wasmparser_of_wasmtime(&two).is_err());
    }

    #[test]
    fn the_lockfile_check_refuses_a_missing_wasmparser_or_user() {
        let none = lock("wasmparser", "wasmparser", &[]);
        assert!(single_wasmparser_of_wasmtime(&none).is_err());
        let ok = lock("wasmparser", "wasmparser", &["0.263.0"]);
        for user in WASMPARSER_USERS {
            let without = ok.replace(&format!("name = \"{user}\""), "name = \"other\"");
            assert!(single_wasmparser_of_wasmtime(&without).is_err(), "{user}");
        }
        assert!(single_wasmparser_of_wasmtime("").is_err());
    }

    #[test]
    fn the_lockfile_check_refuses_a_wasmparser_a_user_does_not_use() {
        // wasmtime or Casemate no longer reads with wasmparser, or with another version
        for (environ, casemate) in [
            ("anyhow", "wasmparser"),
            ("wasmparser", "anyhow"),
            ("wasmparser 0.240.0", "wasmparser"),
            ("wasmparser", "wasmparser 0.240.0"),
            // Casemate on a renamed fork (`package = ...`), wasmparser only for wasmtime
            ("wasmparser", "wasmparser-fork"),
            // a crate whose name only starts with wasmparser does not count
            ("wasmparser-extra", "wasmparser"),
        ] {
            let lock = lock(environ, casemate, &["0.263.0"]);
            assert!(
                single_wasmparser_of_wasmtime(&lock).is_err(),
                "{environ} / {casemate}"
            );
        }
    }

    #[test]
    fn casemate_reads_with_the_wasmparser_wasmtime_validates_with() {
        // P0-27: `only_utf8` reads the canonical options with its own wasmparser. Were
        // it another version than wasmtime's, the two could read the same bytes differently
        // (a parser differential) and a UTF-16 option could slip past the check.
        // The version is pinned on purpose: after a wasmtime update, first check that
        // `options` still covers every canonical function of the new wasmparser (no wildcard
        // there), then raise the number here.
        let lock = include_str!("../../../Cargo.lock");
        assert_eq!(single_wasmparser_of_wasmtime(lock), Ok("0.263.0"));
    }
}
