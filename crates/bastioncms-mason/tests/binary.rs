//! Runs the CLI binary itself; the commands are covered by the library tests.

#[cfg(test)]
mod binary {
    use std::process::Command;

    const BINARY: &str = env!("CARGO_BIN_EXE_bastioncms-mason");

    #[test]
    fn usage_errors_fail_and_print_nothing() {
        for args in [
            &[][..],
            &["frobnicate"],
            &["migrate", "/nonexistent-bastion-url"],
        ] {
            let output = Command::new(BINARY).args(args).output().unwrap();
            assert!(!output.status.success(), "{args:?}");
            assert!(output.stdout.is_empty(), "{args:?}");
        }
    }

    #[test]
    fn arguments_that_are_not_utf8_are_refused_without_a_panic() {
        // second re-review P0-13: `std::env::args` would panic here
        use std::os::unix::ffi::OsStrExt;
        let output = Command::new(BINARY)
            .arg("migrate")
            .arg(std::ffi::OsStr::from_bytes(b"/tmp/\xff"))
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("arguments must be UTF-8"), "{stderr}");
        assert!(!stderr.contains("panicked"), "{stderr}");
    }

    #[test]
    fn an_unreachable_database_fails_without_output() {
        let dir = std::env::temp_dir().join(format!("bastion-mason-bin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let url = dir.join("url");
        std::fs::write(&url, "postgres://u:p@127.0.0.1:1/db").unwrap();
        let output = Command::new(BINARY)
            .args(["create-site", url.to_str().unwrap(), "1", "1", "1"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        drop(std::fs::remove_dir_all(&dir));
    }
}

#[cfg(test)]
mod success {
    use std::process::Command;

    const BINARY: &str = env!("CARGO_BIN_EXE_bastioncms-mason");

    /// Writes a file that holds a password: created with 0600, never readable by others for a
    /// moment (review P0-13, H7 and second re-review).
    fn write_secret(path: &std::path::Path, text: &str) {
        use std::os::unix::fs::OpenOptionsExt;
        drop(std::fs::remove_file(path));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        std::io::Write::write_all(&mut file, text.as_bytes()).unwrap();
    }

    #[test]
    fn a_successful_command_prints_one_line() {
        let url = std::env::var("DATABASE_URL")
            .expect("DATABASE_URL missing; start the test database with scripts/test-db.sh");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let database = format!("bastion_mason_bin_{}", std::process::id());
        runtime.block_on(async {
            use sqlx::Connection;
            let mut conn = sqlx::PgConnection::connect(&url).await.unwrap();
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {database}")))
                .execute(&mut conn)
                .await
                .unwrap();
            // other test binaries may have given the roles login rights
            sqlx::raw_sql(
                "ALTER ROLE bastion_migrate NOLOGIN; ALTER ROLE bastion_backend NOLOGIN; \
                 ALTER ROLE bastion_delivery NOLOGIN; DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bastion_setup') THEN ALTER ROLE bastion_setup NOLOGIN; END IF; END $$",
            )
            .execute(&mut conn)
            .await
            .unwrap();
        });
        let (base, _) = url.rsplit_once('/').unwrap();
        let dir = std::env::temp_dir().join(format!("bastion-mason-ok-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("url");
        write_secret(&file, &format!("{base}/{database}"));
        let output = Command::new(BINARY)
            .args(["migrate", file.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            "migrations applied\n"
        );
        drop(std::fs::remove_dir_all(&dir));
    }
}
