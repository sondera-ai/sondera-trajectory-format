//! Fixture helpers shared by the test binaries.

use sondera_trajectory_normalize::RecordContext;
use sondera_trajectory_transcript::Timestamp;
use std::path::{Path, PathBuf};

pub(crate) fn ctx() -> RecordContext {
    RecordContext {
        organization: "org-test".to_owned(),
        clock: "2026-11-17T00:00:00Z".parse::<Timestamp>().unwrap(),
    }
}

pub(crate) fn fixtures(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// Fixture files under `dir`, by path relative to it, documentation aside.
pub(crate) fn files(dir: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        for entry in std::fs::read_dir(&next).unwrap_or_else(|e| panic!("{}: {e}", next.display()))
        {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e != "md") {
                let name = path
                    .strip_prefix(dir)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                out.push((name, path));
            }
        }
    }
    out.sort();
    out
}
