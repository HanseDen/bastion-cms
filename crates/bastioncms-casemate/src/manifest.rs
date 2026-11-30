//! Identity, signature and hash of an extension component.

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// Prefix of every signed message. Binds signatures to this purpose and format version, so a
/// signature made for anything else never verifies here.
pub const SIGNING_DOMAIN: &[u8] = b"bastioncms-extension-component-v0\n";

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

fn check_id(raw: &str) -> Result<(), IdError> {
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

    /// Verifies `signature` over the signing message of `id` and `sha256` (strict
    /// verification: no malleable or small-order signatures).
    pub(crate) fn verifies(
        &self,
        id: &ExtensionId,
        sha256: &[u8; 32],
        signature: &[u8; 64],
    ) -> bool {
        let signature = Signature::from_bytes(signature);
        self.key
            .verify_strict(&signing_message(id, sha256), &signature)
            .is_ok()
    }
}

/// What the publisher signs: [`SIGNING_DOMAIN`], the extension name, a newline and the
/// SHA-256 of the component.
#[must_use]
pub fn signing_message(id: &ExtensionId, sha256: &[u8; 32]) -> Vec<u8> {
    let mut message = Vec::new();
    message.extend_from_slice(SIGNING_DOMAIN);
    message.extend_from_slice(id.as_str().as_bytes());
    message.push(b'\n');
    message.extend_from_slice(sha256);
    message
}

/// SHA-256 of component bytes.
#[must_use]
pub fn component_sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Everything the host needs to accept a component: who it is, what it must hash to, and
/// who signed that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionManifest {
    /// Name of the extension.
    pub id: ExtensionId,
    /// Expected SHA-256 of the component bytes.
    pub sha256: [u8; 32],
    /// Key that made the signature.
    pub key: KeyId,
    /// Ed25519 signature over [`signing_message`].
    pub signature: [u8; 64],
}

#[cfg(test)]
mod tests {
    use super::*;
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

    #[test]
    fn signature_binds_name_hash_and_domain() {
        // test-only key material, never used outside tests
        let signer = SigningKey::from_bytes(&[0x42; 32]);
        let key = PublisherKey::from_bytes(
            KeyId::new("test").unwrap(),
            &signer.verifying_key().to_bytes(),
        )
        .unwrap();
        assert_eq!(key.id().as_str(), "test");
        let id = ExtensionId::new("seo").unwrap();
        let hash = component_sha256(b"component");
        let good = signer.sign(&signing_message(&id, &hash)).to_bytes();
        assert!(key.verifies(&id, &hash, &good));

        let other_id = ExtensionId::new("seo2").unwrap();
        assert!(!key.verifies(&other_id, &hash, &good), "name is bound");
        let other_hash = component_sha256(b"other");
        assert!(!key.verifies(&id, &other_hash, &good), "hash is bound");
        // a signature over the bare hash (without domain and name) is refused
        let bare = signer.sign(&hash).to_bytes();
        assert!(!key.verifies(&id, &hash, &bare), "domain is bound");
        let mut flipped = good;
        flipped[0] ^= 1;
        assert!(!key.verifies(&id, &hash, &flipped));
    }

    #[test]
    fn signing_message_separates_name_and_hash() {
        // "ab" + hash and "a" + "b..." must not collide: the newline separates them
        let id = ExtensionId::new("ab").unwrap();
        let message = signing_message(&id, &[7; 32]);
        assert!(message.starts_with(SIGNING_DOMAIN));
        assert_eq!(message.len(), SIGNING_DOMAIN.len() + 2 + 1 + 32);
        assert_eq!(component_sha256(b"").len(), 32);
    }
}
