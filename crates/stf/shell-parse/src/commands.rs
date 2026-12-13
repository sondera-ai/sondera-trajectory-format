//! The top-level script's simple commands, read from the same tree the rest
//! of the record comes from, so a consumer (the shell tool tables in
//! `sondera-shell-effect`) reads them without parsing the command again.
//!
//! Only flat statements are listed: lists, pipelines, negations, redirected
//! statements, simple commands, declarations, bare assignments and tests.
//! A compound statement (a subshell, a group, a loop, a conditional, a
//! `case`, a function definition) or an expansion anywhere leaves the
//! commands unlisted, with the reason ([`CommandsUnread`]); what a consumer
//! makes of that is its own decision.

use tree_sitter::Node;

use crate::parse::{MAX_TREE_DEPTH, distinct_in_order, literal_text};
use crate::record::{CommandRecord, CommandsUnread, RedirectRecord};

/// The most bytes the listed commands may take as JSON. A script past it
/// lists none ([`CommandsUnread::OverBudget`]), which keeps a Shell record
/// within the stored-result limit at the parser's input cap.
const COMMANDS_BUDGET_BYTES: usize = 64 * 1024;

/// Node kinds that are expansions (or locale-translated strings `$"..."`).
const EXPANSIONS: &[&str] = &[
    "simple_expansion",
    "expansion",
    "command_substitution",
    "process_substitution",
    "arithmetic_expansion",
    "translated_string",
];

/// The simple commands of the script whose complete parse is rooted at
/// `root`, or why they are not listed.
pub(crate) fn read(root: Node, src: &[u8]) -> (Vec<CommandRecord>, Option<CommandsUnread>) {
    let mut reader = Reader {
        src,
        commands: Vec::new(),
        unread: None,
    };
    reader.statement(root, 0);
    if let Some(unread) = reader.unread {
        return (Vec::new(), Some(unread));
    }
    let commands = distinct_in_order(reader.commands);
    if !within_budget(&commands) {
        return (Vec::new(), Some(CommandsUnread::OverBudget));
    }
    (commands, None)
}

/// Whether `commands` serialize within [`COMMANDS_BUDGET_BYTES`], counted
/// as they serialize and stopped at the budget, without building the JSON.
fn within_budget(commands: &[CommandRecord]) -> bool {
    struct Counter(usize);
    impl std::io::Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            if self.0 > COMMANDS_BUDGET_BYTES {
                return Err(std::io::ErrorKind::FileTooLarge.into());
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(Counter(0), commands).is_ok()
}

/// Whether `node` is a double-quoted `string` or a `concatenation` starting
/// with one, as in `$"..."` / `$"..."foo`.
fn starts_with_string(node: Node<'_>) -> bool {
    node.kind() == "string"
        || (node.kind() == "concatenation"
            && node.child(0).is_some_and(|first| first.kind() == "string"))
}

/// A node's children with the field each fills, named and unnamed alike.
fn children(node: Node<'_>) -> impl Iterator<Item = (Option<&'static str>, Node<'_>)> {
    (0..node.child_count()).filter_map(move |i| {
        let field = u32::try_from(i)
            .ok()
            .and_then(|i| node.field_name_for_child(i));
        node.child(i).map(|child| (field, child))
    })
}

struct Reader<'a> {
    src: &'a [u8],
    commands: Vec<CommandRecord>,
    /// The first reason met not to list the commands; the walk stops there.
    unread: Option<CommandsUnread>,
}

impl Reader<'_> {
    /// Read one statement `depth` levels below the root. A complete parse
    /// is never deeper than [`MAX_TREE_DEPTH`]; past it, nothing is listed.
    fn statement(&mut self, node: Node, depth: usize) {
        if self.unread.is_some() {
            return;
        }
        if depth > MAX_TREE_DEPTH {
            self.unread = Some(CommandsUnread::Compound);
            return;
        }
        match node.kind() {
            "program" | "list" | "pipeline" | "negated_command" => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    self.statement(child, depth + 1);
                }
            }
            "redirected_statement" => self.redirected(node, depth),
            "variable_assignment" => {
                let word = self.assignment(node);
                self.push(vec![word]);
            }
            "variable_assignments" => {
                let mut cursor = node.walk();
                let words = node
                    .named_children(&mut cursor)
                    .map(|child| self.assignment(child))
                    .collect();
                self.push(words);
            }
            "command" | "declaration_command" | "unset_command" | "test_command" => {
                let command = self.command(node);
                self.commands.push(command);
            }
            "comment" => {}
            _ => self.unread = Some(CommandsUnread::Compound),
        }
    }

    /// A command of `words` and no redirection; a word that is not literal
    /// leaves the commands unlisted.
    fn push(&mut self, words: Vec<Option<String>>) {
        match words.into_iter().collect::<Option<Vec<_>>>() {
            Some(words) => self.commands.push(CommandRecord {
                words,
                redirects: Vec::new(),
            }),
            None => self.unread = Some(CommandsUnread::Expansion),
        }
    }

    /// A statement with redirections around it: its body's commands, the
    /// last of which takes the redirections. A redirection with no body
    /// (`> out`) is a command of its own.
    fn redirected(&mut self, node: Node, depth: usize) {
        let before = self.commands.len();
        let mut redirects = Vec::new();
        let mut words = Vec::new();
        for (field, child) in children(node) {
            match field {
                Some("body") => self.statement(child, depth + 1),
                _ if child.kind().ends_with("_redirect") => {
                    self.redirect(child, &mut words, &mut redirects);
                }
                _ if !child.is_named() || child.kind() == "comment" => {}
                _ => self.unread = Some(CommandsUnread::Compound),
            }
        }
        if self.commands.len() == before {
            self.commands.push(CommandRecord::default());
        }
        if let Some(last) = self.commands.last_mut() {
            last.words.extend(words);
            last.redirects.extend(redirects);
        }
    }

    /// A simple command's words and redirections, in source order. An
    /// assignment is a word `NAME=value` or `NAME+=value`; a declaration's or
    /// test's keyword (`export`, `unset`, `[`) is its first word; a test's
    /// operands are not listed. A word written after a redirection's target
    /// (`cmd > out a`) is the command's, as the shell reads it.
    fn command(&mut self, node: Node) -> CommandRecord {
        let mut command = CommandRecord::default();
        if node.kind() == "test_command" {
            let bracket = node
                .child(0)
                .and_then(|bracket| bracket.utf8_text(self.src).ok())
                .unwrap_or("[");
            command.words.push(bracket.to_owned());
            if has_expansion(node, 0) {
                self.unread = Some(CommandsUnread::Expansion);
            } else if bracket == "[" && self.single_bracket_has_metachar(node, 0) {
                self.unread = Some(CommandsUnread::Compound);
            }
            return command;
        }
        let mut iter = children(node).peekable();
        while let Some((field, child)) = iter.next() {
            let word = match (field, child.kind()) {
                (_, "comment") => continue,
                (_, "variable_assignment") => self.assignment(child),
                (_, kind) if kind.ends_with("_redirect") => {
                    self.redirect(child, &mut command.words, &mut command.redirects);
                    continue;
                }
                (Some("name"), _) => child.named_child(0).and_then(|name| self.literal(name)),
                // A declared or unset name, written bare.
                (_, "variable_name") => self.text(child),
                // An unnamed argument token (`$`, `==`, `=~`) is the
                // program's as written, except `$` immediately before a
                // double-quoted string (`$"..."`), which tree-sitter splits
                // from a locale-translated string.
                (Some("argument"), _) if !child.is_named() => {
                    let text = self.text(child);
                    if text.as_deref() == Some("$")
                        && iter.peek().is_some_and(|(_, next)| {
                            child.end_byte() == next.start_byte() && starts_with_string(*next)
                        })
                    {
                        self.unread = Some(CommandsUnread::Expansion);
                        continue;
                    }
                    text
                }
                _ if !child.is_named() => {
                    if command.words.is_empty() && node.kind() != "command" {
                        self.text(child)
                    } else {
                        continue;
                    }
                }
                _ => self.literal(child),
            };
            match word {
                Some(word) => command.words.push(word),
                None => self.unread = Some(CommandsUnread::Expansion),
            }
        }
        command
    }

    /// Whether a single-bracket `[ ... ]` test contains a shell metacharacter
    /// (redirection, unescaped `<`/`>`, pipeline/list/background operator or
    /// parenthesized expression) that bash executes rather than passing to `[`.
    /// `[[ ... ]]` is a shell keyword where those operators are test syntax.
    fn single_bracket_has_metachar(&self, node: Node, depth: usize) -> bool {
        if depth > MAX_TREE_DEPTH {
            return true;
        }
        let kind = node.kind();
        if kind == "redirected_statement"
            || kind.ends_with("_redirect")
            || matches!(kind, "parenthesized_expression" | "ternary_expression")
        {
            return true;
        }
        if kind == "binary_expression" {
            let safe_op = node.child_by_field_name("operator").is_some_and(|op| {
                op.kind() == "test_operator"
                    || matches!(op.utf8_text(self.src).ok(), Some("=" | "==" | "!="))
            });
            if !safe_op {
                return true;
            }
        }
        let mut cursor = node.walk();
        node.named_children(&mut cursor)
            .any(|child| self.single_bracket_has_metachar(child, depth + 1))
    }

    fn literal(&self, node: Node) -> Option<String> {
        literal_text(node, self.src)
    }

    fn text(&self, node: Node) -> Option<String> {
        node.utf8_text(self.src).ok().map(str::to_owned)
    }

    /// `NAME=value` or `NAME+=value` after quote removal; `None` when either
    /// part is not literal (or the target is an array subscript).
    fn assignment(&self, node: Node) -> Option<String> {
        let name_node = node.child_by_field_name("name")?;
        if name_node.kind() != "variable_name" {
            return None;
        }
        let name = name_node.utf8_text(self.src).ok()?;
        let op = children(node)
            .find_map(|(_, child)| {
                (!child.is_named())
                    .then(|| child.utf8_text(self.src).ok())
                    .flatten()
                    .filter(|text| matches!(*text, "=" | "+="))
            })
            .unwrap_or("=");
        let value = match node.child_by_field_name("value") {
            Some(value) => self.literal(value)?,
            None => String::new(),
        };
        Some(format!("{name}{op}{value}"))
    }

    /// A redirection's operator and literal target. A descriptor close
    /// (`>&-`, `<&-`) takes no target; tree-sitter may file the next word as
    /// its `destination`, which goes to `words`. Any other file redirection's
    /// first destination is its target, and further destinations go to
    /// `words`. A here-string or here-document records no target; nested
    /// file/here-string redirects on a here-document's line are read onto
    /// `redirects` in source order, while a pipeline or command list on its
    /// line leaves the commands unlisted.
    fn redirect(
        &mut self,
        node: Node,
        words: &mut Vec<String>,
        redirects: &mut Vec<RedirectRecord>,
    ) {
        let mut operator = String::new();
        let mut target = None;
        let mut nested = Vec::new();
        let kind = node.kind();
        for (field, child) in children(node) {
            if !child.is_named() {
                if operator.is_empty() {
                    operator = self.text(child).unwrap_or_default();
                }
                continue;
            }
            match (kind, field) {
                ("file_redirect", Some("destination")) => match self.literal(child) {
                    Some(text) if !operator.ends_with('-') && target.is_none() => {
                        target = Some(text);
                    }
                    Some(text) => words.push(text),
                    None => self.unread = Some(CommandsUnread::Expansion),
                },
                ("file_redirect", _) => {}
                ("heredoc_redirect", _)
                    if matches!(child.kind(), "file_redirect" | "herestring_redirect") =>
                {
                    self.redirect(child, words, &mut nested);
                }
                ("heredoc_redirect", _)
                    if !matches!(
                        child.kind(),
                        "file_descriptor" | "heredoc_start" | "heredoc_body" | "heredoc_end"
                    ) =>
                {
                    self.unread = Some(CommandsUnread::Compound);
                }
                _ => {}
            }
        }
        if self.unread.is_none() && kind != "file_redirect" && has_expansion(node, 0) {
            self.unread = Some(CommandsUnread::Expansion);
        }
        redirects.push(RedirectRecord {
            operator,
            target: target.unwrap_or_default(),
        });
        redirects.extend(nested);
    }
}

/// Whether `node` holds an expansion anywhere beneath it, `depth` levels
/// into the search. A node nested past [`MAX_TREE_DEPTH`] is taken to hold
/// one, which leaves the commands unlisted.
fn has_expansion(node: Node, depth: usize) -> bool {
    if depth > MAX_TREE_DEPTH || EXPANSIONS.contains(&node.kind()) {
        return true;
    }
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .any(|child| has_expansion(child, depth + 1))
}

#[cfg(test)]
mod tests {
    use crate::parse::record_shell_command;
    use crate::record::{CommandRecord, CommandsUnread, RedirectRecord};

    #[test]
    fn declarations_unset_and_tests_record_documented_words() {
        assert_eq!(
            record_shell_command("export LANG=C").commands,
            vec![CommandRecord {
                words: vec!["export".into(), "LANG=C".into()],
                redirects: vec![],
            }]
        );
        assert_eq!(
            record_shell_command("declare -x FOO=bar").commands,
            vec![CommandRecord {
                words: vec!["declare".into(), "-x".into(), "FOO=bar".into()],
                redirects: vec![],
            }]
        );
        assert_eq!(
            record_shell_command("readonly A=1").commands,
            vec![CommandRecord {
                words: vec!["readonly".into(), "A=1".into()],
                redirects: vec![],
            }]
        );
        assert_eq!(
            record_shell_command("unset PATH FOO").commands,
            vec![CommandRecord {
                words: vec!["unset".into(), "PATH".into(), "FOO".into()],
                redirects: vec![],
            }]
        );
        assert_eq!(
            record_shell_command("[ -f /etc/passwd ]").commands,
            vec![CommandRecord {
                words: vec!["[".into()],
                redirects: vec![],
            }]
        );
        assert_eq!(
            record_shell_command("[[ a > b ]]").commands,
            vec![CommandRecord {
                words: vec!["[[".into()],
                redirects: vec![],
            }]
        );
        assert_eq!(
            record_shell_command("[ a = b ] > out").commands,
            vec![CommandRecord {
                words: vec!["[".into()],
                redirects: vec![RedirectRecord {
                    operator: ">".into(),
                    target: "out".into(),
                }],
            }]
        );
    }

    #[test]
    fn descriptor_close_keeps_following_word_as_command_argument() {
        assert_eq!(
            record_shell_command("find . >&- -delete").commands,
            vec![CommandRecord {
                words: vec!["find".into(), ".".into(), "-delete".into()],
                redirects: vec![RedirectRecord {
                    operator: ">&-".into(),
                    target: String::new(),
                }],
            }]
        );
        assert_eq!(
            record_shell_command("find . 2<&- -delete").commands,
            vec![CommandRecord {
                words: vec!["find".into(), ".".into(), "-delete".into()],
                redirects: vec![RedirectRecord {
                    operator: "<&-".into(),
                    target: String::new(),
                }],
            }]
        );
    }

    #[test]
    fn single_bracket_test_with_metacharacters_is_compound() {
        for command in [
            "[ a > /etc/hosts ]",
            "[ a < /etc/hosts ]",
            "[ a >> /etc/hosts ]",
            "[ > /etc/hosts ]",
            "[ a ] && [ b > /etc/x ]",
            "[ a || rm -rf / ]",
        ] {
            let record = record_shell_command(command);
            assert!(record.commands.is_empty(), "{command}");
            assert_eq!(
                record.commands_unread,
                Some(CommandsUnread::Compound),
                "{command}"
            );
        }
        // Safe single-bracket tests remain listed.
        for command in [
            "[ -f /etc/passwd ]",
            "[ a = b ]",
            "[ 1 -eq 1 ]",
            "[[ a > b ]]",
        ] {
            let record = record_shell_command(command);
            assert_eq!(record.commands_unread, None, "{command}");
            assert_eq!(record.commands.len(), 1, "{command}");
        }
    }

    #[test]
    fn heredoc_line_redirects_attach_in_source_order() {
        let record = record_shell_command("cat <<EOF > out\nhello\nEOF");
        assert_eq!(record.commands_unread, None);
        assert_eq!(
            record.commands,
            vec![CommandRecord {
                words: vec!["cat".into()],
                redirects: vec![
                    RedirectRecord {
                        operator: "<<".into(),
                        target: String::new(),
                    },
                    RedirectRecord {
                        operator: ">".into(),
                        target: "out".into(),
                    },
                ],
            }]
        );
        for compound in [
            "cat <<'EOF' | sh\nrm -rf /\nEOF",
            "cat <<EOF && rm -rf d\nx\nEOF",
            "cat <<EOF > out && rm -rf d\nx\nEOF",
        ] {
            let record = record_shell_command(compound);
            assert_eq!(
                record.commands_unread,
                Some(CommandsUnread::Compound),
                "{compound}"
            );
        }
        let expanded = record_shell_command("cat <<EOF > out\n$(id)\nEOF");
        assert_eq!(expanded.commands_unread, Some(CommandsUnread::Expansion));
    }

    #[test]
    fn translated_strings_record_as_expansion_while_bare_dollar_stays_literal() {
        for command in [
            r#"cp a $"/etc/passwd""#,
            r#"echo $"hello""#,
            r#"[ $"a" = "a" ]"#,
            r#"X=$"hello""#,
        ] {
            let record = record_shell_command(command);
            assert!(record.commands.is_empty(), "{command}");
            assert_eq!(
                record.commands_unread,
                Some(CommandsUnread::Expansion),
                "{command}"
            );
        }
        let bare = record_shell_command(r#"echo $ "hello""#);
        assert_eq!(bare.commands_unread, None);
        assert_eq!(
            bare.commands,
            vec![CommandRecord {
                words: vec!["echo".into(), "$".into(), "hello".into()],
                redirects: vec![],
            }]
        );
    }

    #[test]
    fn append_assignments_keep_plus_equals_and_subscripts_fail_closed() {
        assert_eq!(
            record_shell_command("PATH+=:/tmp ls").commands,
            vec![CommandRecord {
                words: vec!["PATH+=:/tmp".into(), "ls".into()],
                redirects: vec![],
            }]
        );
        assert_eq!(
            record_shell_command("export LANG+=.UTF-8").commands,
            vec![CommandRecord {
                words: vec!["export".into(), "LANG+=.UTF-8".into()],
                redirects: vec![],
            }]
        );
        let subscript = record_shell_command("a[$(id)]=1");
        assert_eq!(subscript.commands_unread, Some(CommandsUnread::Expansion));
    }
}
