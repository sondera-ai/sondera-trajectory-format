//! The recorded form of a shell-command observation and the projection that
//! rebuilds every shell view from it.
//!
//! [`crate::parse::record_shell_command_until`] derives every value a parser
//! rule produces and stores it in a [`ShellRecord`]. [`project`] turns a record
//! back into the Cedar views. Replay decodes a stored record with current code
//! and re-runs the current projection, so the projection is frozen: it may only
//! attach `program:` prefixes, split recorded normalized values on `/` into
//! path components, and union and sort. Anything that needs a parser rule
//! (path normalization, release-name aliasing, flag recognition, short-cluster
//! splitting) happens at record time and its result is recorded.
//!
//! The serde forms below are a stored format, pinned by the checked-in fixture
//! for the current output version. Decoding checks structure only (no content
//! invariants, which would reject records written under looser rules), and
//! unknown fields are tolerated so a record type can grow.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::facts::{
    ShellConnectFacts, ShellDestinationFacts, ShellEgressFacts, ShellTransferFacts,
};
use crate::network::NetworkContext;
use crate::parse::{ShellAnalysis, ShellParse};

/// One shell command's recorded observation.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellRecord {
    /// Complete parse: no syntax errors, no truncated walk, no capped re-parse.
    pub ok: bool,
    pub has_dynamic_command: bool,
    pub has_command_substitution: bool,
    pub has_pipeline: bool,
    pub has_redirection: bool,
    /// Every resolved invocation, in source order, with identical entries kept
    /// once. Each entry is one program position the parser filed, so the set of
    /// programs is exactly the entries' names and aliases.
    pub invocations: Vec<InvocationRecord>,
    pub egress: ShellEgressFacts,
    pub transfer: ShellTransferFacts,
    pub connect: ShellConnectFacts,
    pub destination: ShellDestinationFacts,
    /// The top-level script's simple commands, in source order with
    /// identical entries kept once: each command's words and redirections.
    /// Only a complete parse lists them, and only the top-level script: a
    /// `bash -c` or `eval` script and a command substitution are not
    /// listed. Absent: the script has none, the parse is not complete, or
    /// [`Self::commands_unread`] says why they were not listed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<CommandRecord>,
    /// Why a complete parse did not list [`Self::commands`]. Absent: it
    /// listed every one, or the parse is not complete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commands_unread: Option<CommandsUnread>,
}

/// One simple command of the top-level script. Its words are the command
/// word and its arguments after quote removal, in source order; a leading
/// or declared assignment is a word `NAME=value` or `NAME+=value`; a
/// declaration's keyword (`export`, `declare`, `local`, `readonly`,
/// `typeset`, `unset`) is its first word; a test (`[ ... ]`, `[[ ... ]]`)
/// is the single word of its opening bracket.
#[derive(Debug, Default, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CommandRecord {
    /// Absent: none (a redirection alone, such as `> out`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub words: Vec<String>,
    /// The command's redirections in source order, including those a
    /// statement applies around it (`cmd > out`). Absent: none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirects: Vec<RedirectRecord>,
}

/// One redirection of a simple command.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RedirectRecord {
    /// The operator as written: `>`, `>>`, `>|`, `&>`, `&>>`, `<`, `>&`,
    /// `<&`, `>&-`, `<&-`, `<<`, `<<-` or `<<<` (`tree-sitter-bash` 0.25.1
    /// has no `<>` token, so `<>` parses as incomplete).
    pub operator: String,
    /// The target after quote removal: a path, or a file descriptor for
    /// `>&` and `<&`. Absent: the operator takes none (a here-document,
    /// here-string or descriptor close).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
}

/// Why a complete parse did not list its simple commands: the first of
/// these the walk met.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandsUnread {
    /// The script holds a compound statement: a subshell, a group, a loop,
    /// a conditional, a `case`, a function definition or another.
    Compound,
    /// A word, assignment, redirection target or here-document holds an
    /// expansion (`$VAR`, `${...}`, `$(...)`, backticks, arithmetic or
    /// process substitution), whose value the parse does not know.
    Expansion,
    /// The commands would take more than the record's budget for them.
    OverBudget,
}

/// One resolved program position and the literal tokens filed under it. A
/// wrapper (`sudo`, `timeout`, ...) is its own entry carrying its own tokens;
/// the program it runs is a separate entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct InvocationRecord {
    /// Lowercased basename without `.exe`.
    pub program: String,
    /// The program a release-asset name runs (`cloudflared-linux-amd64` runs
    /// `cloudflared`). Every fact of this entry is also filed under it.
    /// Absent: the name is not a recognized release-asset name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// Option flags and literal positionals in source order, interleaved as
    /// they appear. Absent: none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tokens: Vec<TokenRecord>,
}

/// One filed token, classified at record time.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TokenRecord {
    #[serde(rename = "flag")]
    Flag(FlagRecord),
    #[serde(rename = "arg")]
    Arg(ArgRecord),
}

/// One option flag as filed.
///
/// An absent `normalized` means the normalized form equals `token`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FlagRecord {
    /// The flag after quote removal; a long flag's `=value` is already
    /// stripped (`--output=f` records `--output`).
    pub token: String,
    /// Case/separator-folded form; for a long flag, `--` plus the folded name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized: Option<String>,
    /// Whether the flag also counts as each letter of its leading letter run
    /// (`-rf` also files `-r` and `-f`, `-O2` also files `-O`). A short flag
    /// whose body after `-` has two or more characters and starts with an ASCII
    /// letter is split. A split files `-` plus each character of the leading
    /// ASCII letter run of `token`'s body, and the normalized view files `-`
    /// plus each of those characters ASCII-lowercased. Absent: not split.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub split: bool,
}

/// One literal positional argument as filed.
///
/// An absent `normalized` means the normalized text equals `text`;
/// an absent `raw_windows_normalized` means the argument has no raw Windows
/// path spelling whose normalized form differs from the normalized text.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ArgRecord {
    /// The argument after shell quote removal.
    pub text: String,
    /// Case/separator-folded form of `text`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized: Option<String>,
    /// Folded form of the argument's unescaped source when that source reads
    /// as a Windows path (`C:\Users\x` loses its backslashes to quote removal).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_windows_normalized: Option<String>,
}

/// Rebuild every shell view from a record. The family and destination records
/// are their own views; `network` is derived from the family records.
pub fn project(record: &ShellRecord) -> ShellAnalysis {
    ShellAnalysis {
        parse: project_parse(record),
        egress: record.egress.clone(),
        transfer: record.transfer.clone(),
        connect: record.connect.clone(),
        network: project_network(record),
        destination: record.destination.clone(),
    }
}

fn project_network(record: &ShellRecord) -> NetworkContext {
    crate::network::project(&record.egress, &record.transfer, &record.connect)
}

fn project_parse(record: &ShellRecord) -> ShellParse {
    let mut parse = ShellParse {
        ok: record.ok,
        has_dynamic_command: record.has_dynamic_command,
        has_command_substitution: record.has_command_substitution,
        has_pipeline: record.has_pipeline,
        has_redirection: record.has_redirection,
        ..ShellParse::default()
    };
    for invocation in &record.invocations {
        let names = std::iter::once(invocation.program.as_str()).chain(invocation.alias.as_deref());
        for name in names {
            parse.programs.insert(name.to_string());
            for token in &invocation.tokens {
                match token {
                    TokenRecord::Flag(flag) => {
                        let normalized = flag.normalized.as_deref().unwrap_or(&flag.token);
                        file_flag(name, &flag.token, normalized, &mut parse);
                        if flag.split {
                            let body = flag.token.strip_prefix('-').unwrap_or(&flag.token);
                            for letter in body.chars().take_while(char::is_ascii_alphabetic) {
                                parse
                                    .program_flags
                                    .insert(scoped(name, &format!("-{letter}")));
                                parse.program_flags_normalized.insert(scoped(
                                    name,
                                    &format!("-{}", letter.to_ascii_lowercase()),
                                ));
                            }
                        }
                    }
                    TokenRecord::Arg(arg) => {
                        parse.program_args.insert(scoped(name, &arg.text));
                        let normalized = arg.normalized.as_deref().unwrap_or(&arg.text);
                        file_normalized_arg(name, normalized, &mut parse);
                        if let Some(raw) = &arg.raw_windows_normalized {
                            file_normalized_arg(name, raw, &mut parse);
                        }
                    }
                }
            }
        }
    }
    parse
}

fn file_flag(name: &str, token: &str, normalized: &str, parse: &mut ShellParse) {
    parse.program_flags.insert(scoped(name, token));
    parse
        .program_flags_normalized
        .insert(scoped(name, normalized));
}

fn file_normalized_arg(name: &str, normalized: &str, parse: &mut ShellParse) {
    parse
        .program_args_normalized
        .insert(scoped(name, normalized));
    insert_components(
        &mut parse.program_arg_path_components_normalized,
        name,
        normalized,
    );
}

fn insert_components(set: &mut BTreeSet<String>, name: &str, normalized: &str) {
    for component in normalized.split('/').filter(|c| !c.is_empty()) {
        set.insert(scoped(name, component));
    }
}

fn scoped(name: &str, value: &str) -> String {
    format!("{name}:{value}")
}

#[cfg(test)]
mod tests {
    use super::TokenRecord;
    use crate::parse::record_shell_command;

    /// Each invocation's tokens as `flag:` / `arg:` labels in recorded order.
    fn token_order(command: &str) -> Vec<Vec<String>> {
        record_shell_command(command)
            .invocations
            .iter()
            .map(|invocation| {
                invocation
                    .tokens
                    .iter()
                    .map(|token| match token {
                        TokenRecord::Flag(flag) => format!("flag:{}", flag.token),
                        TokenRecord::Arg(arg) => format!("arg:{}", arg.text),
                    })
                    .collect()
            })
            .collect()
    }

    #[test]
    fn tokens_keep_argv_order_across_wrappers_and_the_terminator() {
        assert_eq!(
            token_order("timeout -s KILL 5 ssh -p 22 host -L 1:a:2 -- -x"),
            [
                vec!["flag:-s", "arg:5"],
                vec![
                    "flag:-p",
                    "arg:22",
                    "arg:host",
                    "flag:-L",
                    "arg:1:a:2",
                    "arg:-x"
                ],
            ]
        );
    }

    #[test]
    fn invocations_differing_only_in_order_are_both_kept() {
        assert_eq!(
            token_order("ls -l a; ls a -l; ls -l a"),
            [vec!["flag:-l", "arg:a"], vec!["arg:a", "flag:-l"]]
        );
    }
}
