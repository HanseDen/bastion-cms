//! Starts the delivery binary itself: refuses to start without valid configuration and stops
//! cleanly on SIGTERM.

#[cfg(test)]
mod binary {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const BINARY: &str = env!("CARGO_BIN_EXE_bastioncms-gatehouse");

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
    fn refuses_to_start_without_valid_configuration() {
        let status = Command::new(BINARY)
            .env_remove("BASTION_CONFIG")
            .stderr(Stdio::null())
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(!status.success());
        let status = Command::new(BINARY)
            .arg("/nonexistent-bastion-config")
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(!status.success());
        // valid configuration, but the theme is missing
        let dir = std::env::temp_dir().join(format!("bastion-bin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("config.json");
        std::fs::write(
            &config,
            r#"{"listen": "127.0.0.1:0", "health_listen": "127.0.0.1:0", "database_url_file": "/nonexistent",
                "theme_dir": "/nonexistent-theme", "hosts": {"example.local": 1}}"#,
        )
        .unwrap();
        let status = Command::new(BINARY)
            .env("BASTION_CONFIG", &config)
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(!status.success());
        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn stops_cleanly_on_sigterm() {
        let url = std::env::var("DATABASE_URL")
            .expect("DATABASE_URL missing; start the test database with scripts/test-db.sh");
        let dir = std::env::temp_dir().join(format!("bastion-bin-term-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("theme")).unwrap();
        std::fs::write(dir.join("theme/page.html"), "<p>{{ title }}</p>").unwrap();
        write_secret(&dir.join("db"), &url);
        let config = dir.join("config.json");
        std::fs::write(
            &config,
            format!(
                r#"{{"listen": "127.0.0.1:0", "health_listen": "127.0.0.1:0", "database_url_file": "{}",
                    "theme_dir": "{}", "hosts": {{"example.local": 1}}}}"#,
                dir.join("db").display(),
                dir.join("theme").display()
            ),
        )
        .unwrap();
        let mut child = Command::new(BINARY)
            .arg(&config)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        // give it time to connect and bind, then ask it to stop
        std::thread::sleep(Duration::from_millis(1500));
        assert!(child.try_wait().unwrap().is_none(), "still serving");
        let killed = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status()
            .unwrap();
        assert!(killed.success());
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "did not stop");
            std::thread::sleep(Duration::from_millis(50));
        };
        assert!(status.success(), "{status:?}");
        drop(std::fs::remove_dir_all(&dir));
    }
}
