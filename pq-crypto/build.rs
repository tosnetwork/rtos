// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later
use std::{env, path::PathBuf};

fn main() {
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest directory"));
    let native = root.join("native");
    let backend = native.join("mldsa-native/mldsa");
    println!("cargo:rerun-if-changed=native");
    for parameter_set in [44, 65, 87] {
        let config = format!("\"mldsa{parameter_set}-config.h\"");
        cc::Build::new()
            .std("c90")
            .include(&native)
            .include(&backend)
            .define("MLD_CONFIG_FILE", Some(config.as_str()))
            .file(backend.join("mldsa_native.c"))
            .file(native.join("abi_check.c"))
            .compile(&format!("rtos_mldsa{parameter_set}_verify"));
    }
    let falcon = native.join("falcon-reference");
    cc::Build::new()
        .std("c99")
        .include(&native)
        .include(&falcon)
        .define("FALCON_FPEMU", "1")
        .define("FALCON_FPNATIVE", "0")
        .define("FALCON_AVX2", "0")
        .define("FALCON_FMA", "0")
        .define("FALCON_PREFIX", "rtos_falcon_inner")
        .file(native.join("falcon512-native.c"))
        .files(["codec.c", "common.c", "shake.c", "vrfy.c"].map(|f| falcon.join(f)))
        .compile("rtos_falcon512_verify");
    // The verifier is linked before the libraries it calls.
    cc::Build::new()
        .std("c99")
        .include(&native)
        .include(native.join("slhdsa-c"))
        .file(native.join("slhdsa128s-native.c"))
        .compile("rtos_slhdsa128s_verify");
    // SLH-DSA spends nearly all of its time in SHA-256 compressions. As the reference
    // node does, x86-64 and little-endian aarch64 Linux reach the vendored hardware
    // transform (native/bitcoin-sha256, compiled unchanged with only its own instruction-set
    // flags) after a run-time CPU probe; everything else keeps the portable compression.
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let endian = env::var("CARGO_CFG_TARGET_ENDIAN").unwrap_or_default();
    let transform = native.join("bitcoin-sha256");
    let hardware = match (arch.as_str(), os.as_str(), endian.as_str()) {
        ("x86_64", _, _) => Some((
            "sha256_x86_shani.cpp",
            &["ENABLE_SSE41", "ENABLE_X86_SHANI"][..],
            &["-msse4.1", "-msse4", "-msha"][..],
            "slhdsa-sha256-shani.cpp",
        )),
        ("aarch64", "linux", "little") => Some((
            "sha256_arm_shani.cpp",
            &["ENABLE_ARM_SHANI"][..],
            &["-march=armv8-a+crypto"][..],
            "slhdsa-sha256-armv8.cpp",
        )),
        _ => None,
    };
    if let Some((source, defines, flags, adapter)) = hardware {
        let mut build = cc::Build::new();
        build.cpp(true).std("c++17").include(&transform).file(transform.join(source));
        for define in defines {
            build.define(define, None);
        }
        for flag in flags {
            build.flag(flag);
        }
        cc::Build::new()
            .cpp(true)
            .std("c++17")
            .include(&native)
            .file(native.join(adapter))
            .compile("rtos_slhdsa_sha256_adapter");
        build.compile("rtos_slhdsa_sha256_transform");
    }
}
