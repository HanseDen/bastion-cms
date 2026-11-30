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
                 ALTER ROLE bastion_delivery NOLOGIN",
            )
            .execute(&mut conn)
            .await
            .unwrap();
        });
        let (base, _) = url.rsplit_once('/').unwrap();
        let dir = std::env::temp_dir().join(format!("bastion-mason-ok-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("url");
        std::fs::write(&file, format!("{base}/{database}")).unwrap();
        std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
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
