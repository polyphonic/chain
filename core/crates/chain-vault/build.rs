use std::process::Command;

fn main() {
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap();
    if os != "macos" && os != "ios" {
        return;
    }
    println!("cargo:rerun-if-changed=native/coordinate.m");
    println!("cargo:rerun-if-changed=native/account.m");
    println!("cargo:rerun-if-changed=native/history.m");
    println!("cargo:rerun-if-changed=native/QuickUnlock.swift");
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86_64") => "x86_64",
        _ => panic!("Unsupported macOS architecture"),
    };
    let target = std::env::var("TARGET").unwrap();
    let (platform, deployment) = if os == "macos" {
        ("macosx", format!("{arch}-apple-macosx11.0"))
    } else if target.ends_with("-sim") || arch == "x86_64" {
        ("iphonesimulator", format!("{arch}-apple-ios17.0-simulator"))
    } else {
        ("iphoneos", format!("{arch}-apple-ios17.0"))
    };
    let sdk = Command::new("xcrun")
        .args(["--sdk", platform, "--show-sdk-path"])
        .output()
        .expect("macOS SDK");
    assert!(sdk.status.success(), "macOS SDK lookup failed");
    let sdk = std::str::from_utf8(&sdk.stdout).unwrap().trim();
    let compiler = Command::new("xcrun")
        .args(["--sdk", platform, "--find", "swiftc"])
        .output()
        .expect("Swift compiler path");
    assert!(compiler.status.success());
    let compiler = std::path::Path::new(std::str::from_utf8(&compiler.stdout).unwrap().trim());
    let runtime = compiler
        .parent()
        .unwrap()
        .join("../lib/swift")
        .join(platform);
    println!("cargo:rustc-link-search=native={}", runtime.display());
    let object = out.join("QuickUnlock.o");
    let status = Command::new("xcrun")
        .args([
            "--sdk",
            platform,
            "swiftc",
            "-sdk",
            sdk,
            "-parse-as-library",
            "-module-name",
            "ChainVaultApple",
            "-target",
            &deployment,
            "-module-cache-path",
            out.join("swift-module-cache").to_str().unwrap(),
            "-O",
            "-emit-object",
            "native/QuickUnlock.swift",
            "-o",
        ])
        .arg(&object)
        .status()
        .expect("Swift compiler");
    assert!(
        status.success(),
        "Could not build the Secure Enclave adapter"
    );
    let mut native = cc::Build::new();
    if os == "macos" {
        native
            .file("native/coordinate.m")
            .file("native/account.m")
            .flag("-mmacosx-version-min=11.0");
    }
    native
        .file("native/history.m")
        .object(object)
        .flag("-fobjc-arc")
        .flag("-fblocks")
        .compile("chain_vault_apple");
    println!("cargo:rustc-link-search=native={sdk}/usr/lib/swift");
    println!("cargo:rustc-link-search=native=/usr/lib/swift");
    for framework in ["Foundation", "CryptoKit", "Security", "LocalAuthentication"] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
}
