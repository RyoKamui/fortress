use std::env;

fn main() {
    // Build scripts run on the host, so `#[cfg(windows)]` would skip this when
    // cross-compiling; check the actual compilation target instead.
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-changed=assets/Fortress.ico");
        winresource::WindowsResource::new()
            .set_icon("assets/Fortress.ico")
            .compile()
            .expect("failed to embed the Windows application icon");
    }

    println!("cargo:rerun-if-env-changed=CARGO_ENCODED_RUSTFLAGS");
    println!("cargo:rerun-if-env-changed=FORTRESS_ALLOW_UNSANITIZED_RELEASE");

    if env::var("PROFILE").as_deref() != Ok("release") {
        return;
    }

    if env::var_os("FORTRESS_ALLOW_UNSANITIZED_RELEASE").is_some() {
        return;
    }

    let flags = env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    let has_remap = flags.contains("--remap-path-prefix=");
    let has_scope = flags.contains("--remap-path-scope=all");

    if !has_remap || !has_scope {
        panic!(
            "release builds must use path-remap rustflags to avoid embedding local filesystem paths; use scripts/build-release.sh or scripts/cargo-sanitized.sh build --release --locked"
        );
    }
}
