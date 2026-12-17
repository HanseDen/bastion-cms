//! Measures the cryptographic part of a signed snapshot (P0-20): SHA-256 of every page, a
//! manifest of path and hash per page, its hash, one Ed25519 signature over a small header,
//! and what Gatehouse would do when it takes the snapshot over (verify the header, hash the
//! manifest, hash every page once).
//!
//! The example lives in Casemate only because this crate already depends on `sha2` and
//! `ed25519-dalek`; it adds no dependency and uses no Casemate code. Pages are synthetic bytes
//! of the size measured by `bastioncms-render`'s `render_site` example (hashing cost depends
//! only on the number of bytes).
//!
//! ```text
//! cargo run --release -p bastioncms-casemate --example snapshot_crypto -- <pages> <bytes per page>
//! ```

use std::error::Error;
use std::io::Write;
use std::time::Instant;

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

/// Test-only key material for the measurement; not a secret.
const TEST_ONLY_SEED: [u8; 32] = [0x2c; 32];
/// Domain of the header signature in the draft (ADR draft 0015).
const DOMAIN: &[u8] = b"bastioncms-snapshot-header-v1\n";

fn ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

/// For printing only; saturates above `u32::MAX`.
fn float(n: usize) -> f64 {
    f64::from(u32::try_from(n).unwrap_or(u32::MAX))
}

/// Domain, installation, site, epoch, sequence, created, expires, manifest length, entries,
/// manifest hash, key id: fixed widths, big endian.
fn header(
    manifest_hash: &[u8; 32],
    manifest: &str,
    entries: usize,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut header = DOMAIN.to_vec();
    header.extend_from_slice(&[0x11; 16]); // installation id
    for field in [1_u64, 1, 42, 1_797_508_800, 1_797_509_100] {
        header.extend_from_slice(&field.to_be_bytes()); // site, epoch, sequence, created, expires
    }
    header.extend_from_slice(&u64::try_from(manifest.len())?.to_be_bytes());
    header.extend_from_slice(&u64::try_from(entries)?.to_be_bytes());
    header.extend_from_slice(manifest_hash);
    header.extend_from_slice(&[0x01; 8]); // key id
    Ok(header)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => byte.checked_sub(b'a').and_then(|v| v.checked_add(10)),
        _ => None,
    }
}

/// Strict parse into an index: lowercase hex only, byte-wise strictly ascending paths, one
/// entry per line, nothing else. `None` for any deviation.
fn parse(manifest: &str) -> Option<std::collections::BTreeMap<&str, ([u8; 32], u64)>> {
    let mut index = std::collections::BTreeMap::new();
    let mut previous: Option<&str> = None;
    for line in manifest.strip_suffix('\n')?.split('\n') {
        let mut parts = line.split(' ');
        let (path, hex, len) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() || !path.starts_with('/') || hex.len() != 64 {
            return None;
        }
        if previous.is_some_and(|previous| previous.as_bytes() >= path.as_bytes()) {
            return None;
        }
        let mut hash = [0_u8; 32];
        for (slot, pair) in hash.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
            let (high, low) = (hex_digit(*pair.first()?)?, hex_digit(*pair.get(1)?)?);
            *slot = high.checked_mul(16)?.checked_add(low)?;
        }
        index.insert(path, (hash, len.parse().ok()?));
        previous = Some(path);
    }
    Some(index)
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let pages: usize = args.next().map_or(Ok(1000), |n| n.parse())?;
    let size: usize = args.next().map_or(Ok(7028), |n| n.parse())?;
    let mut out = std::io::stdout().lock();

    // distinct bytes per page, so nothing is shared
    let bodies: Vec<Vec<u8>> = (0..pages)
        .map(|n| {
            let mut body = vec![b'x'; size];
            for (slot, byte) in body.iter_mut().zip(n.to_le_bytes()) {
                *slot = byte;
            }
            body
        })
        .collect();

    let start = Instant::now();
    let hashes: Vec<[u8; 32]> = bodies
        .iter()
        .map(|body| Sha256::digest(body).into())
        .collect();
    let hash_pages = ms(start);

    // Manifest in the grammar of the draft: `path SP 64 lowercase hex SP length LF`, paths
    // byte-wise strictly ascending (no duplicates).
    let start = Instant::now();
    let mut entries: Vec<(String, [u8; 32], usize)> = hashes
        .iter()
        .enumerate()
        .map(|(n, hash)| {
            let section = n.checked_rem(10).unwrap_or(0);
            (format!("/bereich-{section}/seite-{n}"), *hash, size)
        })
        .collect();
    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut manifest = String::new();
    for (path, hash, len) in &entries {
        manifest.push_str(path);
        manifest.push(' ');
        for byte in hash {
            std::fmt::Write::write_fmt(&mut manifest, format_args!("{byte:02x}"))?;
        }
        std::fmt::Write::write_fmt(&mut manifest, format_args!(" {len}\n"))?;
    }
    let manifest_hash: [u8; 32] = Sha256::digest(manifest.as_bytes()).into();
    let build_manifest = ms(start);

    // Fixed binary header of the draft; every field signed, nothing after it.
    let signer = SigningKey::from_bytes(&TEST_ONLY_SEED);
    let start = Instant::now();
    let header = header(&manifest_hash, &manifest, entries.len())?;
    let signature = signer.sign(&header);
    let sign = ms(start);
    drop(entries);

    // Gatehouse: verify the header, then the manifest against it (hash, strict parse, index),
    // then every page
    let key = signer.verifying_key();
    let start = Instant::now();
    key.verify_strict(&header, &signature)?;
    let verify_header = ms(start);
    let start = Instant::now();
    let again: [u8; 32] = Sha256::digest(manifest.as_bytes()).into();
    let index = (again == manifest_hash).then(|| parse(&manifest)).flatten();
    let check_manifest = ms(start);
    // lower bound of the index without the B-tree's own overhead: key and value per entry
    let entry =
        core::mem::size_of::<&str>().saturating_add(core::mem::size_of::<([u8; 32], u64)>());
    let index_bytes = index
        .as_ref()
        .map_or(0, |index| index.len().saturating_mul(entry));
    let start = Instant::now();
    let pages_ok = bodies
        .iter()
        .zip(&hashes)
        .all(|(body, hash)| <[u8; 32]>::from(Sha256::digest(body)) == *hash);
    let check_pages = ms(start);

    writeln!(
        out,
        "{pages:>6} pages of {size} B: hash pages {hash_pages:>8.1} ms, manifest {:>5.1} MiB \
         in {build_manifest:>6.1} ms, sign {sign:>5.2} ms | take over: verify header \
         {verify_header:>5.2} ms, manifest (hash, parse, index) {check_manifest:>6.1} ms, \
         index at least {:.1} MiB besides the text, pages {check_pages:>8.1} ms (all valid: {})",
        float(manifest.len()) / 1_048_576.0,
        float(index_bytes) / 1_048_576.0,
        index.as_ref().is_some_and(|index| index.len() == pages) && pages_ok,
    )?;
    Ok(())
}
