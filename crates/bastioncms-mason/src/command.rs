//! The command line, parsed into a command before anything is read or connected.

use bastioncms_domain::{PageId, PrincipalId, SiteId};
use bastioncms_keep::Revision;

use crate::MasonError;

/// One CLI command with checked arguments. File names are not opened yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Command<'a> {
    /// Apply the migrations (role with DDL rights).
    Migrate { url_file: &'a str },
    /// Create a site with its root page (role `bastion_setup`).
    CreateSite {
        url_file: &'a str,
        operator: PrincipalId,
        site: SiteId,
        root: PageId,
    },
    /// Create an empty page below `parent` (role `bastion_backend`).
    CreatePage {
        url_file: &'a str,
        service: PrincipalId,
        site: SiteId,
        parent: PageId,
        page: PageId,
    },
    /// Save a page from a JSON file (role `bastion_backend`).
    SavePage {
        url_file: &'a str,
        service: PrincipalId,
        site: SiteId,
        page: PageId,
        expected: Option<Revision>,
        input_file: &'a str,
    },
}

impl<'a> Command<'a> {
    /// Parses `args` (without the program name).
    ///
    /// # Errors
    ///
    /// [`MasonError::Usage`] for an unknown command, a wrong number of arguments, a number
    /// that does not parse, or a principal outside the reserved service range.
    pub(crate) fn parse(args: &[&'a str]) -> Result<Self, MasonError> {
        match *args {
            ["migrate", url_file] => Ok(Self::Migrate { url_file }),
            ["create-site", url_file, operator, site, root] => Ok(Self::CreateSite {
                url_file,
                operator: service(operator)?,
                site: SiteId::new(id(site)?),
                root: PageId::new(id(root)?),
            }),
            ["create-page", url_file, principal, site, parent, page] => Ok(Self::CreatePage {
                url_file,
                service: service(principal)?,
                site: SiteId::new(id(site)?),
                parent: PageId::new(id(parent)?),
                page: PageId::new(id(page)?),
            }),
            [
                "save-page",
                url_file,
                principal,
                site,
                page,
                expected,
                input_file,
            ] => Ok(Self::SavePage {
                url_file,
                service: service(principal)?,
                site: SiteId::new(id(site)?),
                page: PageId::new(id(page)?),
                expected: match expected {
                    "new" => None,
                    raw => Some(Revision::from_stored(id(raw)?)),
                },
                input_file,
            }),
            _ => Err(MasonError::Usage),
        }
    }
}

/// A service or operator principal: only from the reserved range, so the audit can tell a
/// CLI action from a user's (review P0-13, M1).
fn service(raw: &str) -> Result<PrincipalId, MasonError> {
    let principal = PrincipalId::new(id(raw)?);
    if principal.is_service() {
        Ok(principal)
    } else {
        Err(MasonError::Usage)
    }
}

fn id(raw: &str) -> Result<u64, MasonError> {
    raw.parse().map_err(|_| MasonError::Usage)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVICE: u64 = PrincipalId::FIRST_SERVICE;

    #[test]
    fn arguments_are_parsed_into_checked_commands() {
        let service = SERVICE.to_string();
        let user = (SERVICE - 1).to_string();
        assert_eq!(
            Command::parse(&["create-site", "f", &service, "2", "1"]),
            Ok(Command::CreateSite {
                url_file: "f",
                operator: PrincipalId::new(SERVICE),
                site: SiteId::new(2),
                root: PageId::new(1),
            })
        );
        assert_eq!(
            Command::parse(&["save-page", "f", &service, "1", "2", "7", "in.json"]),
            Ok(Command::SavePage {
                url_file: "f",
                service: PrincipalId::new(SERVICE),
                site: SiteId::new(1),
                page: PageId::new(2),
                expected: Some(Revision::from_stored(7)),
                input_file: "in.json",
            })
        );
        for args in [
            &[][..],
            &["migrate", "f", "extra"],
            &["create-site", "f", &service, "-1", "1"],
            &["create-site", "f", &user, "1", "1"],
            &["create-page", "f", &service, "1", "1", "x"],
            &["save-page", "f", &service, "1", "2", "old", "in.json"],
            &["MIGRATE", "f"],
        ] {
            assert_eq!(Command::parse(args), Err(MasonError::Usage), "{args:?}");
        }
    }
}
