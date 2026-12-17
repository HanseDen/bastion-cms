//! Identity, signature and hash of an extension component.

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::capabilities::Capabilities;
use crate::inputs::Inputs;

/// Prefix of every signed message. Binds signatures to this purpose and format version, so a
/// signature made for anything else never verifies here. Version 1 included the
/// capabilities (review P0-09, N1); version 2 adds the declared inputs (ADR 0014, Nr. 4).
pub const SIGNING_DOMAIN: &[u8] = b"bastioncms-extension-component-v2\n";

/// Longest extension or key identifier.
pub const MAX_ID_LEN: usize = 64;

/// Why an identifier was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdError {
    /// Empty, longer than [`MAX_ID_LEN`], or with characters outside `[a-z0-9-]`, or starting
    /// or ending with `-`.
    Invalid,
}

impl core::fmt::Display for IdError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid identifier")
    }
}

impl core::error::Error for IdError {}

pub(crate) fn check_id(raw: &str) -> Result<(), IdError> {
    let valid = !raw.is_empty()
        && raw.len() <= MAX_ID_LEN
        && raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !raw.starts_with('-')
        && !raw.ends_with('-');
    if valid { Ok(()) } else { Err(IdError::Invalid) }
}

/// Name of an extension: `[a-z0-9-]`, 1 to 64 characters, no leading or trailing `-`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExtensionId(String);

impl ExtensionId {
    /// Checks and wraps an extension name.
    ///
    /// # Errors
    ///
    /// [`IdError::Invalid`] if the name does not follow the rules above.
    pub fn new(raw: &str) -> Result<Self, IdError> {
        check_id(raw).map(|()| Self(raw.to_owned()))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Name of a publisher key, same rules as [`ExtensionId`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId(String);

impl KeyId {
    /// Checks and wraps a key name.
    ///
    /// # Errors
    ///
    /// [`IdError::Invalid`] if the name does not follow the rules of [`ExtensionId`].
    pub fn new(raw: &str) -> Result<Self, IdError> {
        check_id(raw).map(|()| Self(raw.to_owned()))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why a publisher key was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyError {
    /// The bytes are not a valid Ed25519 public key.
    Malformed,
    /// The key has small order; signatures under it prove nothing.
    Weak,
}

impl core::fmt::Display for KeyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid publisher key")
    }
}

impl core::error::Error for KeyError {}

/// A public key whose signatures the host trusts.
///
/// # Security
///
/// Only keys from the deployment configuration belong here. Malformed and weak keys are
/// refused when the key is created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublisherKey {
    id: KeyId,
    key: VerifyingKey,
}

impl PublisherKey {
    /// Wraps the 32 bytes of an Ed25519 public key.
    ///
    /// # Errors
    ///
    /// [`KeyError::Malformed`] or [`KeyError::Weak`].
    pub fn from_bytes(id: KeyId, bytes: &[u8; 32]) -> Result<Self, KeyError> {
        let key = VerifyingKey::from_bytes(bytes).map_err(|_| KeyError::Malformed)?;
        if key.is_weak() {
            return Err(KeyError::Weak);
        }
        Ok(Self { id, key })
    }

    /// The key's name.
    #[must_use]
    pub const fn id(&self) -> &KeyId {
        &self.id
    }

    /// Verifies the manifest's signature over its signing message (strict verification: no
    /// malleable or small-order signatures).
    pub(crate) fn verifies(&self, manifest: &ExtensionManifest) -> bool {
        let signature = Signature::from_bytes(&manifest.signature);
        let message = signing_message(
            &manifest.id,
            &manifest.sha256,
            &manifest.capabilities,
            &manifest.inputs,
        );
        self.key.verify_strict(&message, &signature).is_ok()
    }
}

/// What the publisher signs: [`SIGNING_DOMAIN`], the extension name, a newline, the SHA-256
/// of the component (32 bytes), a newline, the canonical form of the capabilities (two lines)
/// and the canonical form of the declared inputs (one line, also when empty).
///
/// # Security
///
/// The name cannot contain a newline, the hash has a fixed length, and capability and input
/// names come from closed lists without newlines or commas, so no two different manifests
/// share a message. Capabilities and inputs are signed, so a manifest cannot claim more
/// rights or see more than the publisher granted.
#[must_use]
pub fn signing_message(
    id: &ExtensionId,
    sha256: &[u8; 32],
    capabilities: &Capabilities,
    inputs: &Inputs,
) -> Vec<u8> {
    let mut message = Vec::new();
    message.extend_from_slice(SIGNING_DOMAIN);
    message.extend_from_slice(id.as_str().as_bytes());
    message.push(b'\n');
    message.extend_from_slice(sha256);
    message.push(b'\n');
    message.extend_from_slice(capabilities.canonical().as_bytes());
    message.extend_from_slice(inputs.canonical().as_bytes());
    message
}

/// SHA-256 of component bytes.
#[must_use]
pub fn component_sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Everything the host needs to accept a component: who it is, what it must hash to, what it
/// may do, and who signed that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionManifest {
    /// Name of the extension.
    pub id: ExtensionId,
    /// Expected SHA-256 of the component bytes.
    pub sha256: [u8; 32],
    /// What the extension may do at most (signed).
    pub capabilities: Capabilities,
    /// What the extension sees of a save (signed, ADR 0014).
    pub inputs: Inputs,
    /// Key that made the signature.
    pub key: KeyId,
    /// Ed25519 signature over [`signing_message`].
    pub signature: [u8; 64],
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capabilities::{ContentKind, PatchField};
    use crate::inputs::InputField;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn ids_follow_the_rules() {
        for good in ["a", "seo-helper", "x1", &"a".repeat(MAX_ID_LEN)] {
            assert!(ExtensionId::new(good).is_ok(), "{good}");
            assert!(KeyId::new(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "-a",
            "a-",
            "A",
            "a_b",
            "a b",
            "a/b",
            "../x",
            "ä",
            "a\n",
            &"a".repeat(MAX_ID_LEN + 1),
        ] {
            assert_eq!(ExtensionId::new(bad), Err(IdError::Invalid), "{bad:?}");
            assert_eq!(KeyId::new(bad), Err(IdError::Invalid), "{bad:?}");
        }
        assert_eq!(ExtensionId::new("seo").unwrap().as_str(), "seo");
        assert_eq!(KeyId::new("k1").unwrap().as_str(), "k1");
    }

    #[test]
    fn malformed_and_weak_keys_are_refused() {
        let id = KeyId::new("k").unwrap();
        // the identity point has small order
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert_eq!(
            PublisherKey::from_bytes(id.clone(), &identity),
            Err(KeyError::Weak)
        );
        // not a point on the curve (y = 2 has no valid x)
        let mut not_a_point = [0u8; 32];
        not_a_point[0] = 2;
        assert_eq!(
            PublisherKey::from_bytes(id, &not_a_point),
            Err(KeyError::Malformed)
        );
    }

    fn manifest(
        id: &str,
        component: &[u8],
        caps: Capabilities,
        signer: &SigningKey,
    ) -> ExtensionManifest {
        let id = ExtensionId::new(id).unwrap();
        let sha256 = component_sha256(component);
        let signature = signer
            .sign(&signing_message(&id, &sha256, &caps, &inputs()))
            .to_bytes();
        ExtensionManifest {
            id,
            sha256,
            capabilities: caps,
            inputs: inputs(),
            key: KeyId::new("test").unwrap(),
            signature,
        }
    }

    fn inputs() -> Inputs {
        Inputs::none().with(InputField::NewTitle)
    }

    #[test]
    fn signature_binds_name_hash_capabilities_and_domain() {
        // test-only key material, never used outside tests
        let signer = SigningKey::from_bytes(&[0x42; 32]);
        let key = PublisherKey::from_bytes(
            KeyId::new("test").unwrap(),
            &signer.verifying_key().to_bytes(),
        )
        .unwrap();
        assert_eq!(key.id().as_str(), "test");
        let caps = Capabilities::none().allow_write(PatchField::Slug);
        let good = manifest("seo", b"component", caps.clone(), &signer);
        assert!(key.verifies(&good));

        let mut other = good.clone();
        other.id = ExtensionId::new("seo2").unwrap();
        assert!(!key.verifies(&other), "name is bound");
        let mut other = good.clone();
        other.sha256 = component_sha256(b"other");
        assert!(!key.verifies(&other), "hash is bound");
        let mut other = good.clone();
        other.capabilities = caps.clone().allow_write(PatchField::Title);
        assert!(
            !key.verifies(&other),
            "capabilities are bound (more rights)"
        );
        let mut other = good.clone();
        other.capabilities = Capabilities::none();
        assert!(
            !key.verifies(&other),
            "capabilities are bound (fewer rights)"
        );
        let mut other = good.clone();
        other.capabilities = caps.allow_read(ContentKind::new("page").unwrap());
        assert!(!key.verifies(&other), "read capabilities are bound");

        // a signature over the bare hash (without domain and name) is refused
        let mut bare = good.clone();
        bare.signature = signer.sign(&good.sha256).to_bytes();
        assert!(!key.verifies(&bare), "domain is bound");
        // a signature in the old format (v0, without capabilities) is refused
        let mut v0 = b"bastioncms-extension-component-v0\n".to_vec();
        v0.extend_from_slice(b"seo\n");
        v0.extend_from_slice(&good.sha256);
        let mut old = good.clone();
        old.signature = signer.sign(&v0).to_bytes();
        assert!(!key.verifies(&old), "old format is refused");
        // a signature in format v1 (without declared inputs) is refused (ADR 0014, Nr. 4)
        let mut v1 = b"bastioncms-extension-component-v1\n".to_vec();
        v1.extend_from_slice(b"seo\n");
        v1.extend_from_slice(&good.sha256);
        v1.push(b'\n');
        v1.extend_from_slice(good.capabilities.canonical().as_bytes());
        let mut old = good.clone();
        old.signature = signer.sign(&v1).to_bytes();
        assert!(!key.verifies(&old), "format v1 is refused");
        // the declared inputs are bound: more, fewer, other
        for changed in [
            inputs().with(InputField::StoredTitle),
            Inputs::none(),
            Inputs::none().with(InputField::NewSlug),
        ] {
            let mut other = good.clone();
            other.inputs = changed;
            assert!(
                !key.verifies(&other),
                "inputs are bound: {:?}",
                other.inputs
            );
        }
        let mut flipped = good;
        flipped.signature[0] ^= 1;
        assert!(!key.verifies(&flipped));
    }

    #[test]
    fn signing_message_separates_name_and_hash() {
        // "ab" + hash and "a" + "b..." must not collide: the newline separates them
        let id = ExtensionId::new("ab").unwrap();
        let caps = Capabilities::none();
        let message = signing_message(&id, &[7; 32], &caps, &Inputs::none());
        assert!(message.starts_with(SIGNING_DOMAIN));
        assert!(message.ends_with(b"content.write=\ninputs=\n"));
        assert_eq!(
            message.len(),
            SIGNING_DOMAIN.len() + 2 + 1 + 32 + 1 + caps.canonical().len() + "inputs=\n".len()
        );
        assert_eq!(component_sha256(b"").len(), 32);
    }
}
