//! Rebuilds Keep when a migration is added or changed: `sqlx::migrate!` embeds the files at
//! compile time, and without this a new file would leave binaries with the old set (found
//! with the Mason image in P0-16). No dependencies, no generated code.

fn main() {
    println!("cargo:rerun-if-changed=migrations");
}
