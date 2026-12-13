//! Generates a pb crate's Rust bindings from `contracts/` in its build script.
//!
//! `contracts/sondera` is the only first-party proto tree; the `google/api`
//! annotations and `google/rpc/status.proto` it imports are vendored in
//! `third-party/proto`. [`protox`] compiles them in pure Rust, so no builder
//! needs `protoc`, and `tonic_prost_build` writes `<package>.rs` files into
//! `OUT_DIR` for the crate to `include!`. Each crate generates only the
//! packages it owns; the rest of its closure is there so imports resolve.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use prost::Message as _;

/// One crate's bindings.
#[derive(Default)]
pub struct Closure<'a> {
    /// `contracts/` subdirectories whose `.proto` files the closure compiles,
    /// e.g. `"sondera/trajectory/"`.
    pub prefixes: &'a [&'a str],
    /// Vendored files under `third-party/proto` the closure also compiles,
    /// e.g. `"google/rpc/status.proto"`.
    pub vendored: &'a [&'a str],
    /// Messages whose `Debug` the crate writes by hand (credentials).
    pub skip_debug: &'a [&'a str],
    /// `(proto path, attribute)` pairs added to generated types.
    pub type_attributes: &'a [(&'a str, &'a str)],
    /// Also write the closure's `FileDescriptorSet` to
    /// `OUT_DIR/descriptor.bin`, for a crate that serves it.
    pub descriptor: bool,
}

/// Run from a pb crate's `build.rs`; `repo_root` is relative to that crate's
/// `CARGO_MANIFEST_DIR`.
pub fn generate(repo_root: &str, closure: &Closure) -> Result<(), Box<dyn Error>> {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let root = manifest.join(repo_root);
    let contracts = root.join("contracts");
    let vendored = root.join("third-party/proto");
    println!(
        "cargo:rerun-if-changed={}",
        contracts.join("sondera").display()
    );
    println!("cargo:rerun-if-changed={}", vendored.display());

    let mut files = Vec::new();
    for prefix in closure.prefixes {
        collect(&contracts, &contracts.join(prefix), &mut files)?;
    }
    files.extend(closure.vendored.iter().map(|file| (*file).to_owned()));
    files.sort();

    let mut set = protox::Compiler::new([&contracts, &vendored])?
        .include_imports(true)
        .include_source_info(true)
        .open_files(&files)?
        .file_descriptor_set();
    // Generation order follows the descriptor order; sorting by name keeps
    // the output independent of how the files were discovered.
    set.file.sort_by(|a, b| a.name().cmp(b.name()));

    let out = PathBuf::from(std::env::var("OUT_DIR")?);
    if closure.descriptor {
        fs::write(out.join("descriptor.bin"), set.encode_to_vec())?;
    }
    let mut builder = tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        .skip_debug(closure.skip_debug)
        .out_dir(&out);
    for (path, attribute) in closure.type_attributes {
        builder = builder.type_attribute(path, attribute);
    }
    builder.compile_fds(set)?;
    Ok(())
}

/// Every `.proto` under `dir`, as a path relative to `base`.
fn collect(base: &Path, dir: &Path, files: &mut Vec<String>) -> Result<(), Box<dyn Error>> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect(base, &path, files)?;
        } else if path
            .extension()
            .is_some_and(|extension| extension == "proto")
        {
            let relative = path
                .strip_prefix(base)?
                .to_string_lossy()
                .replace('\\', "/");
            files.push(relative);
        }
    }
    Ok(())
}
