//! A bundle: the files an evaluation's solves ran on, so each can be solved
//! again by the zetesis command line.
//!
//! [`BundleWriter`] is a [`SolveSink`]. In its directory it writes one file
//! per program part (`parts/NN-<name>.lp`), `set.lp` including every part in
//! order, `set-plain.lp` including those of the plain program, one instance
//! per solve (`solves/NNN.lp`, with its seeds when stepped) and `index.json`
//! ([`BundleIndex`]). From the bundle directory,
//!
//! ```text
//! zetesis solve set.lp solves/000.lp --all --json
//! ```
//!
//! solves an instance again; the union and the intersection of its answer
//! sets are the brave and cautious sets the index records.

use crate::FactSet;
use crate::engine::{
    DeferCause, ProgramPart, RouteCounts, SolveOutcome, SolvePath, SolveRecord, SolveSink,
    VERDICT_PREDICATES, predicate_name,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const SET: &str = "set.lp";
pub const PLAIN_SET: &str = "set-plain.lp";
pub const INDEX: &str = "index.json";
const PARTS: &str = "parts";
const SOLVES: &str = "solves";

/// What `index.json` holds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleIndex {
    /// The solver the evaluation ran on, as the writer was told.
    pub solver: String,
    /// The part files, in composition order, relative to the bundle.
    pub parts: Vec<String>,
    pub solves: Vec<BundleSolve>,
}

/// One solve: its files, what it decided and what the engine read back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleSolve {
    /// The instance file, relative to the bundle.
    pub instance: String,
    /// The program file the solve ran, [`SET`] or [`PLAIN_SET`]. Both have
    /// the same answer sets on an instance the plain program runs.
    pub program: String,
    pub events: Vec<String>,
    pub stepped: bool,
    pub path: SolvePath,
    pub routes: RouteCounts,
    /// Why the solve decided nothing; `None` when it gave answer sets.
    pub failed: Option<DeferCause>,
    /// The verdict atoms ([`VERDICT_PREDICATES`]) in some answer set.
    pub brave: Vec<String>,
    /// The verdict atoms of `cautious_predicates` in every answer set.
    pub cautious: Vec<String>,
    /// The verdict predicates `cautious` is complete for: all of them,
    /// except on a refined choice solve.
    pub cautious_predicates: Vec<String>,
}

/// Writes a bundle into one directory. Write failures are kept and
/// reported by [`Self::finish`].
#[derive(Debug)]
pub struct BundleWriter {
    dir: PathBuf,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    index: BundleIndex,
    error: Option<io::Error>,
}

impl BundleWriter {
    /// A writer into `dir`, recording `solver` as what the solves ran on.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>, solver: impl Into<String>) -> Self {
        Self {
            dir: dir.into(),
            state: Mutex::new(State {
                index: BundleIndex {
                    solver: solver.into(),
                    ..BundleIndex::default()
                },
                error: None,
            }),
        }
    }

    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Writes `index.json`.
    ///
    /// # Errors
    ///
    /// The first error any write of the bundle met.
    pub fn finish(&self) -> io::Result<()> {
        let mut state = self.lock();
        if let Some(error) = state.error.take() {
            return Err(error);
        }
        let json = serde_json::to_vec_pretty(&state.index).map_err(io::Error::other)?;
        std::fs::write(self.dir.join(INDEX), json)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write_program(&self, parts: &[ProgramPart<'_>]) -> io::Result<Vec<String>> {
        for stale in [PARTS, SOLVES] {
            let stale = self.dir.join(stale);
            if stale.exists() {
                std::fs::remove_dir_all(&stale)?;
            }
        }
        std::fs::create_dir_all(self.dir.join(PARTS))?;
        std::fs::create_dir_all(self.dir.join(SOLVES))?;
        let (mut set, mut plain) = (String::new(), String::new());
        let mut files = Vec::with_capacity(parts.len());
        for (i, part) in parts.iter().enumerate() {
            let file = format!("{PARTS}/{i:02}-{}.lp", file_name(part.name));
            std::fs::write(self.dir.join(&file), format!("{}\n", part.text))?;
            let include = format!("#include \"{file}\".\n");
            set.push_str(&include);
            if part.plain {
                plain.push_str(&include);
            }
            files.push(file);
        }
        std::fs::write(self.dir.join(SET), set)?;
        std::fs::write(self.dir.join(PLAIN_SET), plain)?;
        Ok(files)
    }

    fn write_solve(&self, number: usize, solve: &SolveRecord<'_>) -> io::Result<BundleSolve> {
        let instance = format!("{SOLVES}/{number:03}.lp");
        let facts = FactSet::new(solve.facts.to_vec()).render();
        std::fs::write(self.dir.join(&instance), format!("{facts}\n"))?;
        let all: Vec<&str> = VERDICT_PREDICATES.to_vec();
        let (failed, brave, cautious, cautious_predicates) = match solve.outcome {
            SolveOutcome::Sets {
                brave,
                cautious,
                cautious_predicates,
            } => {
                let complete: Vec<&str> = match cautious_predicates {
                    Some(read) => all.iter().copied().filter(|p| read.contains(p)).collect(),
                    None => all.clone(),
                };
                (
                    None,
                    atoms_of(brave, &all),
                    atoms_of(cautious, &complete),
                    complete,
                )
            }
            SolveOutcome::Failed(cause) => (Some(cause), Vec::new(), Vec::new(), Vec::new()),
        };
        Ok(BundleSolve {
            instance,
            program: if solve.plain { PLAIN_SET } else { SET }.to_owned(),
            events: solve.events.iter().map(|e| e.symbol.clone()).collect(),
            stepped: solve.stepped,
            path: solve.path,
            routes: solve.routes,
            failed,
            brave,
            cautious,
            cautious_predicates: cautious_predicates.into_iter().map(str::to_owned).collect(),
        })
    }
}

impl SolveSink for BundleWriter {
    fn program(&self, parts: &[ProgramPart<'_>]) {
        let written = self.write_program(parts);
        let mut state = self.lock();
        match written {
            Ok(files) => state.index.parts = files,
            Err(error) => {
                state.error.get_or_insert(error);
            }
        }
    }

    fn solve(&self, solve: &SolveRecord<'_>) {
        let mut state = self.lock();
        let number = state.index.solves.len();
        match self.write_solve(number, solve) {
            Ok(entry) => state.index.solves.push(entry),
            Err(error) => {
                state.error.get_or_insert(error);
            }
        }
    }
}

/// `atoms` whose predicate is one of `predicates`, in order.
fn atoms_of(atoms: &BTreeSet<String>, predicates: &[&str]) -> Vec<String> {
    atoms
        .iter()
        .filter(|atom| predicates.contains(&predicate_name(atom)))
        .cloned()
        .collect()
}

/// `name` with every character but ASCII letters, digits, `-` and `_` made
/// `-`.
#[must_use]
pub fn file_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect()
}
