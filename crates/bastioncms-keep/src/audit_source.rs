//! Where a change came from, for the audit (review P0-10, L3): shared by both stores.

use crate::StoreError;

/// Most sources one audit entry records.
pub const MAX_AUDIT_SOURCES: usize = 64;
/// Longest part of an [`AuditSource`].
const MAX_SOURCE_PART: usize = 64;

/// Where a change came from, for the audit: `<extension>:<field>` (review P0-10, L3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditSource(String);

impl AuditSource {
    /// Both parts must be 1 to 64 characters of `[a-z0-9-]`, so the entry is unambiguous and
    /// cannot carry markup or control characters into an audit view.
    #[must_use]
    pub fn new(extension: &str, field: &str) -> Option<Self> {
        let part_ok = |part: &str| {
            !part.is_empty()
                && part.len() <= MAX_SOURCE_PART
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        (part_ok(extension) && part_ok(field)).then(|| Self(format!("{extension}:{field}")))
    }

    /// The source of changes made through the setup CLI (Mason): `mason-cli`. It has no `:`,
    /// so [`AuditSource::new`] can never produce it and no extension can pose as the CLI.
    #[must_use]
    pub fn cli() -> Self {
        Self("mason-cli".to_owned())
    }

    /// The source as stored.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The audit form of `sources`, at most [`MAX_AUDIT_SOURCES`].
pub(crate) fn source_names(sources: &[AuditSource]) -> Result<Vec<String>, StoreError> {
    if sources.len() > MAX_AUDIT_SOURCES {
        return Err(StoreError::TooManySources);
    }
    Ok(sources.iter().map(|s| s.as_str().to_owned()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_extension_can_pose_as_the_cli() {
        // Re-review P0-13: `new` always yields `<extension>:<field>`; the CLI source has no
        // `:`, so no extension name and field can produce it.
        let cli = AuditSource::cli();
        assert!(!cli.as_str().contains(':'));
        assert_ne!(AuditSource::new("mason", "cli"), Some(cli.clone()));
        for (extension, field) in [("mason", "cli"), ("mason-cli", "x"), ("m", "ason-cli")] {
            let source = AuditSource::new(extension, field).unwrap();
            assert_ne!(source.as_str(), cli.as_str());
            assert!(source.as_str().contains(':'));
        }
    }

    #[test]
    fn audit_sources_are_restricted() {
        assert_eq!(
            AuditSource::new("seo-helper", "teaser").unwrap().as_str(),
            "seo-helper:teaser"
        );
        let long = "a".repeat(MAX_SOURCE_PART + 1);
        for (extension, field) in [
            ("", "teaser"),
            ("seo", ""),
            ("Seo", "teaser"),
            ("seo:x", "teaser"),
            ("seo", "tea ser"),
            ("seo", "<b>"),
            ("seo", "x\n"),
            (long.as_str(), "teaser"),
            ("seo", long.as_str()),
        ] {
            assert_eq!(
                AuditSource::new(extension, field),
                None,
                "{extension:?} {field:?}"
            );
        }
    }
}
