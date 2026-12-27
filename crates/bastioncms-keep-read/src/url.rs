//! Database URLs: only a fixed set of parameters (ADR 0012, TLS review H4).
//!
//! # Security
//!
//! sqlx accepts many URL parameters (`sslmode`, `options`, `statement-cache-capacity`, ...) and
//! logs every unknown one together with its value, so a mistyped `pasword=…` lands in the log
//! in plain text. The URL is therefore checked before sqlx sees it: only `host`, `port`,
//! `dbname`, `user` and `password` are allowed, each at most once, and no fragment. Anything
//! else refuses the start (fail closed, I5). TLS is set only through the CA file, never through
//! the URL; `options` could otherwise set session settings such as `bastion.site`.
//!
//! sqlx also reads `PG*` environment variables while parsing (`PGHOSTADDR` is used before the
//! host and would bypass [`crate::check_local`]; `PGSSLMODE`, `PGOPTIONS`, ...) and, for a URL
//! without password, `~/.pgpass` (logging a malformed line with its password). Configuration
//! comes only from Secret files: any of these variables refuses the start, and the URL must
//! carry the password (review P0-28, M1).

use sqlx::postgres::PgConnectOptions;

use crate::ConfigError;

/// URL parameters a database URL may carry (allowlist, I5). `host` is needed for Unix sockets.
const URL_PARAMETERS: [&str; 5] = ["host", "port", "dbname", "user", "password"];

/// Environment variables sqlx 0.9 reads while parsing a URL (checked against its source; the
/// lockfile test in `tls.rs` pins the version).
const PG_VARIABLES: [&str; 13] = [
    "PGHOST",
    "PGHOSTADDR",
    "PGPORT",
    "PGUSER",
    "PGPASSWORD",
    "PGPASSFILE",
    "PGDATABASE",
    "PGSSLMODE",
    "PGSSLROOTCERT",
    "PGSSLCERT",
    "PGSSLKEY",
    "PGAPPNAME",
    "PGOPTIONS",
];

/// Parses a database URL that carries only allowed parameters.
///
/// # Errors
///
/// [`ConfigError::Environment`] if a `PG*` variable sqlx reads is set (also empty).
/// [`ConfigError::Url`] for a URL with a space or control character, without password, a
/// scheme other than `postgres` or
/// `postgresql`, a fragment, a parameter outside `host`, `port`, `dbname`, `user`,
/// `password` (also percent-encoded names), a parameter given twice, or a URL sqlx refuses.
/// The URL itself is never part of the error.
///
/// # Security
///
/// The check runs before sqlx parses the URL, so sqlx never logs a parameter value.
pub fn parse_url(url: &str) -> Result<PgConnectOptions, ConfigError> {
    parse_url_with(url, crate::tls::variable)
}

/// [`parse_url`] with the environment as a parameter (the seam for tests).
pub(crate) fn parse_url_with(
    url: &str,
    variable: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PgConnectOptions, ConfigError> {
    if PG_VARIABLES.iter().any(|name| variable(name).is_some()) {
        return Err(ConfigError::Environment);
    }
    // The URL parser drops tabs and line breaks anywhere and trims spaces and control
    // characters: `u:\t@host` would look like a password here and be none for sqlx, which then
    // reads ~/.pgpass (re-review P0-28, N1). Passwords with such characters are percent-encoded.
    if url.chars().any(|c| c.is_ascii_control() || c == ' ') {
        return Err(ConfigError::Url);
    }
    // sqlx does not check the scheme (`mysql://…` parses as PostgreSQL)
    let rest = url
        .strip_prefix("postgres://")
        .or_else(|| url.strip_prefix("postgresql://"))
        .ok_or(ConfigError::Url)?;
    if url.contains('#') || !has_password(rest) {
        return Err(ConfigError::Url);
    }
    if let Some((_, query)) = url.split_once('?') {
        let mut seen: Vec<&str> = Vec::new();
        for pair in query.split('&') {
            let name = pair.split_once('=').map_or(pair, |(name, _)| name);
            if !URL_PARAMETERS.contains(&name) || seen.contains(&name) {
                return Err(ConfigError::Url);
            }
            seen.push(name);
        }
    }
    url.parse().map_err(|_| ConfigError::Url)
}

/// Whether the URL (after the scheme) names a non-empty password, in the user information or
/// as `password=` parameter; without one sqlx would look into `~/.pgpass`.
fn has_password(rest: &str) -> bool {
    let (authority, query) = match rest.split_once('?') {
        Some((before, query)) => (before.split('/').next().unwrap_or(""), query),
        None => (rest.split('/').next().unwrap_or(""), ""),
    };
    let in_userinfo = authority
        .rsplit_once('@')
        .and_then(|(userinfo, _)| userinfo.split_once(':'))
        .is_some_and(|(_, password)| !password.is_empty());
    let in_query = query
        .split('&')
        .filter_map(|pair| pair.strip_prefix("password="))
        .any(|password| !password.is_empty());
    in_userinfo || in_query
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_urls_and_the_allowed_parameters_are_accepted() {
        for url in [
            "postgres://user:secret@127.0.0.1:5432/bastion",
            "postgresql://user:secret@localhost/bastion",
            "postgres:///bastion?host=/run/postgresql&user=u&password=p",
            "postgres://db.example/?dbname=bastion&user=u&password=p&port=5433",
            "postgres://u:p%23q%3Fr@127.0.0.1/bastion",
        ] {
            assert!(clean(url).is_ok(), "{url}");
        }
        let options =
            clean("postgres:///bastion?host=/run/postgresql&port=6000&user=u&password=p").unwrap();
        assert_eq!(options.get_port(), 6000);
    }

    /// Parses as if no `PG*` variable were set (the developer's shell may have some).
    fn clean(url: &str) -> Result<PgConnectOptions, ConfigError> {
        parse_url_with(url, |_| None)
    }

    #[test]
    fn pg_variables_refuse_the_start() {
        // review P0-28, M1: a local URL plus PGHOSTADDR would connect elsewhere in plain text
        let url = "postgres://u:p@127.0.0.1/db";
        for name in PG_VARIABLES {
            for value in ["10.0.0.5", ""] {
                let set = |asked: &str| (asked == name).then(|| value.into());
                assert_eq!(
                    parse_url_with(url, set).err(),
                    Some(ConfigError::Environment),
                    "{name}={value}"
                );
            }
        }
        // other variables do not matter
        let unrelated = |asked: &str| (asked == "PATH").then(|| "/bin".into());
        assert!(parse_url_with(url, unrelated).is_ok());
    }

    #[test]
    fn a_url_without_password_is_refused() {
        // without one sqlx reads ~/.pgpass (and logs malformed lines with their password)
        for url in [
            "postgres://u@127.0.0.1/db",
            "postgres://u:@127.0.0.1/db",
            "postgres://127.0.0.1/db",
            "postgres:///db?host=/run/postgresql",
            "postgres://u@127.0.0.1/db?password=",
            "postgres://u@127.0.0.1/db/:x@y",
            // the URL parser drops these, the password would be gone (re-review P0-28, N1)
            "postgres://u:\t@127.0.0.1/db",
            "postgres://u:\n@127.0.0.1/db",
            "postgres://u:\r\n@127.0.0.1/db",
            "postgres://u:p\t@127.0.0.1/db",
            " postgres://u:p@127.0.0.1/db",
            "postgres://u:p@127.0.0.1/db ",
            "postgres://u:p q@127.0.0.1/db",
            "postgres://u:p@127.0.0.1/db\0",
        ] {
            assert_eq!(clean(url).err(), Some(ConfigError::Url), "{url}");
        }
    }

    #[test]
    fn every_other_parameter_is_refused() {
        for url in [
            // TLS and session settings only through the CA file and the pinned options
            "postgres://u:p@127.0.0.1/db?sslmode=disable",
            "postgres://u:p@127.0.0.1/db?sslrootcert=/etc/ssl/ca.pem",
            "postgres://u:p@127.0.0.1/db?options=-c%20bastion.site%3D7",
            "postgres://u:p@127.0.0.1/db?application_name=x",
            "postgres://u:p@127.0.0.1/db?statement-cache-capacity=0",
            // `hostaddr` is used before the host: a bypass of check_local
            "postgres://u:p@127.0.0.1/db?hostaddr=10.0.0.5",
            // the case that leaked: a mistyped password parameter
            "postgres://u:p@127.0.0.1/db?pasword=geheim",
            // spellings sqlx would decode to an allowed or known name
            "postgres://u:p@127.0.0.1/db?ss%6Cmode=disable",
            "postgres://u:p@127.0.0.1/db?Host=/tmp",
            "postgres://u:p@127.0.0.1/db?host+=/tmp",
            // twice, empty, fragment
            "postgres://u:p@127.0.0.1/db?host=/a&host=/b",
            "postgres://u:p@127.0.0.1/db?",
            "postgres://u:p@127.0.0.1/db?host=/a&",
            "postgres://u:p@127.0.0.1/db#sslmode=disable",
            // not a database URL at all
            "mysql://u:p@127.0.0.1/db",
            "POSTGRES://u:p@127.0.0.1/db",
            "u:p@127.0.0.1/db",
            "",
        ] {
            assert_eq!(clean(url).err(), Some(ConfigError::Url), "{url}");
        }
    }

    #[test]
    fn the_error_never_contains_the_url() {
        let refused = clean("postgres://u:topsecret@127.0.0.1/db?pasword=geheim")
            .err()
            .unwrap();
        let shown = format!("{refused} {refused:?}");
        assert!(
            !shown.contains("topsecret") && !shown.contains("geheim"),
            "{shown}"
        );
    }
}
