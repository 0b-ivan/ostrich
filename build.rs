//! Legt den kurzen Commit-Hash als Build-Konstante ab: aus GIT_SHA (Docker, CI) oder aus git.
use std::process::Command;

fn main() {
    let sha = std::env::var("GIT_SHA")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            Command::new("git")
                .args(["rev-parse", "HEAD"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        })
        .map(|s| s.trim().chars().take(7).collect::<String>())
        .unwrap_or_else(|| "unbekannt".into());
    println!("cargo:rustc-env=OSTRICH_COMMIT={sha}");
    println!("cargo:rerun-if-env-changed=GIT_SHA");
    println!("cargo:rerun-if-changed=.git/HEAD");
}
