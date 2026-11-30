// SPDX-License-Identifier: AGPL-3.0-or-later
//! Compile the eBPF object with clang when the "ebpf" feature is on.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=ebpf/netnice.bpf.c");
    println!("cargo:rerun-if-env-changed=CLANG");
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    if std::env::var_os("CARGO_FEATURE_EBPF").is_none() {
        return;
    }
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    let root = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets it"));
    let src = root.join("ebpf");
    let clang = std::env::var("CLANG").unwrap_or_else(|_| "clang".into());
    // Map the source path to a fixed name, so that the object does not depend on the build path.
    let status = Command::new(&clang)
        .args(["-O2", "-g", "-target", "bpf", "-Wall", "-Werror"])
        .arg(format!("-ffile-prefix-map={}=netnice", root.display()))
        .current_dir(&root)
        .arg("-c")
        .arg(src.join("netnice.bpf.c"))
        .arg("-o")
        .arg(out.join("netnice.bpf.o"))
        .status();
    match status {
        Ok(s) if s.success() => {}
        Ok(s) => panic!("{clang} failed with {s} while compiling ebpf/netnice.bpf.c"),
        Err(e) => panic!(
            "cannot run {clang} ({e}). Install clang, set CLANG=/path/to/clang, \
             or build without eBPF support: cargo build --no-default-features"
        ),
    }
}
