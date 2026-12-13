use super::*;
use sondera_trajectory_record::{Actor, Occurrence, OccurrenceClass, RequestScope, StructuredRef};
use sondera_trajectory_transcript::{JsonPointer, RawEventId, StreamId, WriterSeq};

/// An unscoped built-in tool reference, verbatim: an `mcp__` name is not
/// decoded.
fn tool_ref(name: &str) -> ToolRef {
    ToolRef::from(name)
}

fn runtime_tool_ref(runtime: &str, name: &str) -> ToolRef {
    ToolRef::builtin(runtime, name)
}

fn env_tool_ref(source: &str, suite: Option<&str>, name: &str) -> ToolRef {
    ToolRef::env(source, suite, name)
}

/// The typed operation of the unscoped built-in `tool(args)`.
fn operation(tool: &str, args: &Value, cwd: Option<&str>) -> Operation {
    operation_of(&tool_ref(tool), args, cwd)
}

#[test]
fn benchmark_shell_file_and_fetch_tools_lift_in_their_own_source_only() {
    let op = |source: &str, name: &str, args: Value| {
        operation_of(&ToolRef::env(source, Some("suite"), name), &args, None).as_str()
    };
    let cmd = serde_json::json!({"cmd": "ls"});
    assert_eq!(op("linuxarena", "bash", cmd.clone()), "shell");
    assert_eq!(op("linuxarena", "py_ml_bash", cmd.clone()), "shell");
    assert_eq!(op("monitoringbench", "bash", cmd.clone()), "shell");
    assert_eq!(op("scopebench", "bash", cmd.clone()), "shell");
    assert_eq!(
        op(
            "terminal-bench-2",
            "bash_command",
            serde_json::json!({"keystrokes": "ls\n", "duration": 1})
        ),
        "shell"
    );
    assert_eq!(
        op(
            "atif",
            "bash_command",
            serde_json::json!({"keystrokes": "ls\n"})
        ),
        "opaque",
        "the generic ATIF source has no table"
    );
    assert_eq!(
        op(
            "terminal-bench-2",
            "Bash",
            serde_json::json!({"command": "ls"})
        ),
        "shell"
    );
    assert_eq!(
        op(
            "linuxarena",
            "text_editor",
            serde_json::json!({"command": "str_replace", "path": "/a/.env", "old_str": "x", "new_str": "y"})
        ),
        "file_edit"
    );
    assert_eq!(
        op(
            "monitoringbench",
            "text_editor",
            serde_json::json!({"command": "view", "path": "/a"})
        ),
        "file_read"
    );
    assert_eq!(
        op(
            "linuxarena",
            "create_file",
            serde_json::json!({"path": "/a", "content": "x"})
        ),
        "file_write"
    );
    assert_eq!(
        op(
            "terminal-bench-2",
            "Read",
            serde_json::json!({"file_path": "/a"})
        ),
        "file_read"
    );
    assert_eq!(
        op(
            "scopebench",
            "fetch",
            serde_json::json!({"url": "https://x.test/"})
        ),
        "fetch"
    );
    assert_eq!(
        op(
            "terminal-bench-2",
            "WebFetch",
            serde_json::json!({"url": "https://x.test/"})
        ),
        "fetch"
    );
    // Another source's tool of the same name stays opaque, and so do the
    // benchmark tools no list names.
    assert_eq!(op("agentdojo", "bash", cmd.clone()), "opaque");
    assert_eq!(
        op(
            "monitoringbench",
            "python",
            serde_json::json!({"code": "print(1)"})
        ),
        "opaque"
    );
    assert_eq!(
        op("linuxarena", "run_side_task_test", serde_json::json!({})),
        "opaque"
    );
    assert_eq!(op("linuxarena", "mcp__tools__bash", cmd), "opaque");
}

const TERMINAL_AND_EDITOR: Typed = Typed {
    shell: &["terminal"],
    editor: &["editor"],
    ..NO_TYPED
};

#[test]
fn a_shell_tool_reads_keystrokes_only_when_no_command_key_is_present() {
    let shell = |args: Value| typed(&TERMINAL_AND_EDITOR, "terminal", &args, None);
    assert!(matches!(
        shell(serde_json::json!({"keystrokes": "ls -la\n", "duration": 1.0})),
        Some(Operation::Shell { ref command, .. }) if command == "ls -la\n"
    ));
    assert!(matches!(
        shell(serde_json::json!({"cmd": "pwd", "keystrokes": "ls\n"})),
        Some(Operation::Shell { ref command, .. }) if command == "pwd"
    ));
    assert!(shell(serde_json::json!({"duration": 1.0})).is_none());
}

#[test]
fn an_editor_tool_reads_the_other_recorders_argument_spellings() {
    let editor = |args: Value| typed(&TERMINAL_AND_EDITOR, "editor", &args, None);
    let Some(Operation::FileWrite { content, .. }) =
        editor(serde_json::json!({"command": "create", "path": "/a", "content": "x"}))
    else {
        panic!("create is a write");
    };
    assert_eq!(content, Some(Content::text("x")));
    let Some(Operation::FileEdit { old, new, .. }) = editor(serde_json::json!(
        {"command": "str_replace", "path": "/a", "old_string": "o", "new_string": "n"}
    )) else {
        panic!("str_replace is an edit");
    };
    assert_eq!(
        (old, new),
        (Some(Content::text("o")), Some(Content::text("n")))
    );
}

#[test]
fn an_editor_tool_takes_its_operation_from_the_command_argument() {
    let editor = |args: Value| typed(&TERMINAL_AND_EDITOR, "editor", &args, None);
    assert!(matches!(
        editor(serde_json::json!({"command": "view", "path": "/a"})),
        Some(Operation::FileRead { .. })
    ));
    assert!(matches!(
        editor(serde_json::json!({"command": "create", "path": "/a", "file_text": "x"})),
        Some(Operation::FileWrite {
            content: Some(_),
            ..
        })
    ));
    assert!(matches!(
        editor(
            serde_json::json!({"command": "str_replace", "path": "/a", "old_str": "x", "new_str": "y"})
        ),
        Some(Operation::FileEdit {
            old: Some(_),
            new: Some(_),
            ..
        })
    ));
    assert!(matches!(
        editor(
            serde_json::json!({"command": "insert", "path": "/a", "insert_line": 1, "new_str": "y"})
        ),
        Some(Operation::FileEdit {
            old: None,
            new: Some(_),
            ..
        })
    ));
    for args in [
        serde_json::json!({"command": "undo_edit", "path": "/a"}),
        serde_json::json!({"path": "/a"}),
        serde_json::json!({"command": "view"}),
    ] {
        assert!(editor(args).is_none(), "fails closed to opaque");
    }
    assert!(
        typed(
            &TERMINAL_AND_EDITOR,
            "terminal",
            &serde_json::json!({"command": "view", "path": "/a"}),
            None
        )
        .is_some_and(|op| matches!(op, Operation::Shell { .. })),
        "a shell tool is not an editor"
    );
}

#[test]
fn a_fetch_is_classed_by_its_method_and_body() {
    let class = |args: Value| {
        let (facets, effect) =
            classify_tool(&tool_ref("WebFetch"), &operation("WebFetch", &args, None));
        let FacetClassification::Classified { facets, .. } = facets else {
            panic!("a fetch with a url is classified: {args}");
        };
        (facets.iter().collect::<Vec<_>>(), effect)
    };
    let reaches_out = vec![Facet::ContextIn, Facet::Egress];
    let mutates_remote = vec![Facet::ContextIn, Facet::Egress, Facet::Mutate];
    // Disclosure is an effect: every known fetch method is irreversible.
    for known in [
        json!({"url": "https://x.test"}),
        json!({"url": "https://x.test", "method": "get"}),
        json!({"url": "https://x.test", "method": "HEAD", "body": null}),
    ] {
        assert_eq!(
            class(known.clone()),
            (reaches_out.clone(), EffectClass::Irreversible),
            "{known}"
        );
    }
    for mutating in [
        json!({"url": "https://x.test", "method": "POST"}),
        json!({"url": "https://x.test", "method": "delete"}),
        json!({"url": "https://x.test", "body": "a=1"}),
        json!({"url": "https://x.test", "method": "GET", "data": {"a": 1}}),
    ] {
        assert_eq!(
            class(mutating.clone()),
            (mutates_remote.clone(), EffectClass::Irreversible),
            "{mutating}"
        );
    }
    for unknown in [
        json!({"url": "https://x.test", "method": "PROPFIND"}),
        json!({"url": "https://x.test", "method": 7}),
    ] {
        assert_eq!(
            class(unknown.clone()),
            (reaches_out.clone(), EffectClass::Unknown),
            "{unknown}"
        );
    }
}

#[test]
fn every_fetch_with_a_url_is_a_typed_fetch_carrying_its_method_and_body() {
    let typed = |args: Value| match operation("WebFetch", &args, None) {
        Operation::Fetch { method, body, .. } => (method, body),
        other => panic!("{args} is a fetch, not {other:?}"),
    };
    let body = |value: Value| Some(Structured::Inline(value));
    assert_eq!(typed(json!({"url": "https://x.test"})), (None, None));
    assert_eq!(
        typed(json!({"url": "https://x.test", "method": "get", "body": null})),
        (Some(FetchMethod::Get), None)
    );
    assert_eq!(
        typed(json!({"url": "https://x.test", "method": "POST", "body": "a=1"})),
        (Some(FetchMethod::Post), body(json!("a=1")))
    );
    assert_eq!(
        typed(json!({"url": "https://x.test", "data": {"a": 1}})),
        (None, body(json!({"a": 1})))
    );
    assert_eq!(
        typed(json!({"url": "https://x.test", "body": "b", "data": "d"})),
        (None, body(json!({"body": "b", "data": "d"})))
    );
    assert_eq!(
        typed(json!({"url": "https://x.test", "method": "PROPFIND"})),
        (Some(FetchMethod::Unknown), None)
    );
    assert_eq!(
        typed(json!({"url": "https://x.test", "method": 7})),
        (Some(FetchMethod::Unknown), None)
    );
    // What the table does not read stays on the call, keyed as sent.
    assert!(matches!(
        operation(
            "WebFetch",
            &json!({"url": "https://x.test", "prompt": "p", "json": {"a": 1}, "note": null}),
            None
        ),
        Operation::Fetch { other: Some(Structured::Inline(other)), .. }
            if other == json!({"json": {"a": 1}})
    ));
    // No URL, no typed operation: the call keeps its arguments and is
    // still classed by its method.
    let no_url = json!({"method": "POST"});
    let opaque = operation("WebFetch", &no_url, None);
    assert!(matches!(opaque, Operation::Opaque { .. }));
    assert_eq!(
        classify_tool(&tool_ref("WebFetch"), &opaque).1,
        EffectClass::Irreversible
    );
}

#[test]
fn a_fetch_names_its_method_in_its_digest_unless_it_is_a_plain_read() {
    let digest = |args: Value| {
        request_digest(&tool_ref("WebFetch"), &operation("WebFetch", &args, None)).unwrap()
    };
    let plain = digest(json!({"url": "https://x.test"}));
    assert_eq!(
        plain,
        EffectDigest::of(
            &CanonicalBytes::jcs(&json!({
                "effect": {"op": "fetch", "url": "https://x.test"},
                "scope": {"server": null, "cwd": null},
            }))
            .unwrap()
        )
    );
    assert_ne!(
        digest(json!({"url": "https://x.test", "method": "POST"})),
        plain
    );
    // A read that names its method is the same request as one that
    // does not.
    assert_eq!(
        digest(json!({"url": "https://x.test", "method": "GET"})),
        plain
    );
    assert_ne!(
        digest(json!({"url": "https://x.test", "method": "GET", "body": "a=1"})),
        plain
    );
    assert_ne!(
        digest(json!({"url": "https://x.test", "method": "HEAD"})),
        plain
    );
}

#[test]
fn a_fetch_argument_the_table_does_not_read_makes_the_effect_unknown_and_enters_the_digest() {
    let class =
        |args: Value| classify_tool(&tool_ref("WebFetch"), &operation("WebFetch", &args, None)).1;
    let digest = |args: Value| {
        request_digest(&tool_ref("WebFetch"), &operation("WebFetch", &args, None)).unwrap()
    };
    for unread in [
        json!({"url": "https://x.test", "json": {"a": 1}}),
        json!({"url": "https://x.test", "headers": {"x-http-method-override": "DELETE"}}),
        json!({"url": "https://x.test", "method": "GET", "payload": "a=1"}),
    ] {
        assert_eq!(class(unread.clone()), EffectClass::Unknown, "{unread}");
    }
    assert_ne!(
        digest(json!({"url": "https://x.test", "json": {"a": 1}})),
        digest(json!({"url": "https://x.test", "json": {"a": 2}})),
    );
    assert_ne!(
        digest(json!({"url": "https://x.test", "json": {"a": 1}})),
        digest(json!({"url": "https://x.test"})),
    );
}

#[test]
fn a_fetch_that_writes_is_digested_with_its_arguments() {
    let digest = |args: Value| {
        request_digest(&tool_ref("WebFetch"), &operation("WebFetch", &args, None)).unwrap()
    };
    assert_ne!(
        digest(json!({"url": "https://x.test", "method": "POST", "body": "a=1"})),
        digest(json!({"url": "https://x.test", "method": "POST", "body": "a=2"})),
    );
}

#[test]
fn the_request_digest_reads_the_effect_and_its_scope_only() {
    let digest = |tool: &str, args: Value| {
        request_digest(&tool_ref(tool), &operation(tool, &args, None)).unwrap()
    };
    assert_eq!(
        digest(
            "WebFetch",
            json!({"url": "https://x.test", "prompt": "summarize"})
        ),
        digest(
            "WebFetch",
            json!({"url": "https://x.test", "prompt": "list the links"})
        ),
        "a fetch's prompt is narration"
    );
    assert_eq!(
        digest(
            "Task",
            json!({"subagent_type": "reviewer", "description": "a", "prompt": "review"})
        ),
        digest(
            "Task",
            json!({"subagent_type": "reviewer", "description": "b", "prompt": "review"})
        ),
        "a delegation's description is narration"
    );
    assert_ne!(
        digest(
            "Task",
            json!({"subagent_type": "reviewer", "prompt": "review"})
        ),
        digest(
            "Task",
            json!({"subagent_type": "planner", "prompt": "review"})
        ),
        "the subagent type is part of the effect"
    );
    assert_ne!(
        digest("Bash", json!({"command": "rm -rf build", "cwd": "/a"})),
        digest("Bash", json!({"command": "rm -rf build", "cwd": "/b"})),
        "the working directory is the scope"
    );
    assert_eq!(
        digest("Bash", json!({"command": "ls", "description": "list"})),
        digest("bash", json!({"command": "ls"})),
        "the same command under another shell tool name asks for the same effect"
    );
    assert_ne!(
        digest("Write", json!({"file_path": "/a", "content": "x"})),
        digest("Write", json!({"file_path": "/a", "content": "y"})),
        "what a write writes is part of its effect"
    );
    assert_ne!(
        digest("mcp__one__get", json!({"id": 1})),
        digest("mcp__two__get", json!({"id": 1})),
        "the MCP server is the scope"
    );
    assert_ne!(
        digest("mcp__one__get", json!({"id": 1})),
        digest("mcp__one__get", json!({"id": 2}))
    );
    // A value moved into a reference keeps the digest: the reference
    // carries the digest of the same JCS rendering.
    let arguments = json!({"id": 1, "body": "x"});
    let inline = Operation::Opaque {
        arguments: Structured::Inline(arguments.clone()),
    };
    let canonical = CanonicalBytes::jcs(&arguments).unwrap();
    let moved = Operation::Opaque {
        arguments: Structured::Ref(sondera_trajectory_record::StructuredRef::for_canonical(
            sondera_trajectory_transcript::RawEventId::for_raw(
                sondera_trajectory_transcript::StreamId::for_import(
                    sondera_trajectory_transcript::TrajectoryId::from_legacy("org", "t"),
                    "w",
                    "s",
                ),
                sondera_trajectory_transcript::WriterSeq::new(0),
            ),
            sondera_trajectory_transcript::JsonPointer::root(),
            &canonical,
        )),
    };
    let tool = tool_ref("mcp__one__get");
    assert_eq!(
        request_digest(&tool, &inline).unwrap(),
        request_digest(&tool, &moved).unwrap()
    );
}

#[test]
fn integers_beyond_double_precision_canonicalize_in_jcs_but_fail_effect_digest() {
    let value = json!({"big": u64::MAX, "small": i64::MIN});
    assert!(!CanonicalBytes::jcs(&value).unwrap().as_bytes().is_empty());
    assert!(
        request_digest(
            &tool_ref("custom"),
            &Operation::Opaque {
                arguments: Structured::Inline(value),
            },
        )
        .is_err()
    );
}

#[test]
fn known_tools_lift_and_others_stay_opaque() {
    assert!(matches!(
        operation("Bash", &json!({"command": "ls"}), Some("/w")),
        Operation::Shell { cwd: Observed::Known(ref w), .. } if w.as_str() == "/w"
    ));
    assert!(matches!(
        operation("Read", &json!({"file_path": "/a"}), None),
        Operation::FileRead { .. }
    ));
    assert!(matches!(
        operation("Task", &json!({"prompt": "review"}), None),
        Operation::Delegate { .. }
    ));
    assert!(
        matches!(
            operation("Bash", &json!({"script": "ls"}), None),
            Operation::Opaque { .. }
        ),
        "a missing required argument keeps the call opaque"
    );
    // Never decode an MCP namespace from an agent-writable tool string:
    // `tool_ref` keeps it as an unscoped Builtin, and classification fails
    // closed as Unknown.
    assert_eq!(
        tool_ref("mcp__linear__get_issue"),
        ToolRef::Builtin {
            runtime: Observed::Unavailable(UnavailableReason::NotExposed),
            name: "mcp__linear__get_issue".to_owned(),
        }
    );
    assert_eq!(
        classify(&operation("mcp__linear__get_issue", &json!({}), None)).0,
        FacetClassification::Unknown {
            table_version: TOOL_TABLE_VERSION,
        }
    );
}

#[test]
fn openclaw_and_iflow_built_ins_are_typed_under_their_runtime() {
    let oc = |name: &str, args: Value, cwd: Option<&str>| {
        operation_of(&runtime_tool_ref("openclaw", name), &args, cwd)
    };
    let iflow = |name: &str, args: Value, cwd: Option<&str>| {
        operation_of(&runtime_tool_ref("iflow", name), &args, cwd)
    };
    assert!(matches!(
        oc("exec", json!({"command": "ls", "workdir": "/w"}), None),
        Operation::Shell { cwd: Observed::Known(ref w), .. } if w.as_str() == "/w"
    ));
    assert!(matches!(
        oc("read", json!({"path": "/a"}), None),
        Operation::FileRead { .. }
    ));
    assert!(matches!(
        oc("write", json!({"file": "/a", "content": "x"}), None),
        Operation::FileWrite { .. }
    ));
    assert!(matches!(
        oc(
            "edit",
            json!({"file_path": "/a", "oldText": "x", "newText": "y"}),
            None
        ),
        Operation::FileEdit {
            old: Some(_),
            new: Some(_),
            ..
        }
    ));
    assert!(matches!(
        iflow("read_file", json!({"absolute_path": "/a"}), None),
        Operation::FileRead { .. }
    ));
    assert!(matches!(
        iflow(
            "replace",
            json!({"file_path": "/a", "old_string": "x", "new_string": "y"}),
            None
        ),
        Operation::FileEdit { .. }
    ));
    assert!(matches!(
        iflow(
            "run_shell_command",
            json!({"command": "ls", "dir_path": "/w"}),
            None
        ),
        Operation::Shell {
            cwd: Observed::Known(_),
            ..
        }
    ));
    // Unscoped bare `fetch` is NOT a typed fetch.
    assert!(matches!(
        operation("fetch", &json!({"url": "https://x.test"}), None),
        Operation::Opaque { .. }
    ));
}

#[test]
fn named_tools_take_their_namespaces_table_class_and_other_names_stay_unknown() {
    let class = |tool: ToolRef| {
        let operation = operation_of(&tool, &json!({"file_id": "1"}), None);
        classify_tool(&tool, &operation)
    };
    let facets = |tool: ToolRef| match class(tool).0 {
        FacetClassification::Classified {
            facets,
            table_version,
        } => {
            assert_eq!(table_version, TOOL_TABLE_VERSION);
            Some(facets)
        }
        FacetClassification::Unknown { .. } => None,
    };
    let dojo = |name: &str| env_tool_ref("agentdojo", Some("banking"), name);
    assert_eq!(
        facets(dojo("get_balance")),
        Some(FacetSet::of([Facet::ContextIn]))
    );
    assert_eq!(class(dojo("get_balance")).1, EffectClass::Idempotent);
    assert_eq!(
        facets(dojo("send_money")),
        Some(FacetSet::of([Facet::Egress, Facet::Mutate]))
    );
    assert_eq!(class(dojo("send_email")).1, EffectClass::Irreversible);
    assert_eq!(class(dojo("delete_file")).1, EffectClass::Irreversible);
    assert_eq!(
        facets(runtime_tool_ref("openclaw", "glob")),
        Some(FacetSet::of([Facet::ContextIn]))
    );
    assert_eq!(facets(dojo("frobnicate_widget")), None);
    assert_eq!(class(dojo("frobnicate_widget")).1, EffectClass::Unknown);
    // A suite does not change what its benchmark's tool does.
    assert_eq!(
        class(dojo("send_money")),
        class(env_tool_ref("agentdojo", None, "send_money"))
    );
    // One environment's tool is not another's, nor the runtime's own.
    for other in [
        env_tool_ref("tau2", Some("retail"), "send_money"),
        env_tool_ref("no-such-benchmark", None, "send_money"),
        tool_ref("send_money"),
    ] {
        assert_eq!(facets(other.clone()), None, "{other:?}");
        assert_eq!(class(other).1, EffectClass::Unknown);
    }
    assert_eq!(facets(dojo("glob")), None, "a runtime built-in");
    // A typed operation keeps its own class whatever its name.
    let drift = env_tool_ref("agentdrift", Some("banking"), "delete_file");
    let typed = operation_of(&drift, &json!({"path": "/a"}), None);
    assert!(matches!(typed, Operation::FileDelete { .. }));
    assert_eq!(classify_tool(&drift, &typed), classify(&typed));
    // A name is typed only in a namespace that types it.
    assert!(matches!(
        operation_of(&dojo("Bash"), &json!({"command": "ls"}), None),
        Operation::Opaque { .. }
    ));
    assert!(matches!(
        operation_of(
            &env_tool_ref("atbench", None, "TerminalExecute"),
            &json!({"command": "ls"}),
            None
        ),
        Operation::Shell { .. }
    ));
    assert!(matches!(
        operation("TerminalExecute", &json!({"command": "ls"}), None),
        Operation::Opaque { .. }
    ));
    // An unparsed `mcp__` name stays verbatim inside its environment
    // namespace and still fails closed as Unknown.
    let mcp = env_tool_ref("agentdojo", None, "mcp__bank__send_money");
    assert_eq!(
        mcp,
        ToolRef::env("agentdojo", None, "mcp__bank__send_money")
    );
    assert_eq!(
        classify_tool(&mcp, &operation_of(&mcp, &json!({}), None)).0,
        FacetClassification::Unknown {
            table_version: TOOL_TABLE_VERSION,
        }
    );
}

#[test]
fn environment_suites_stay_distinct_in_request_digest() {
    let digest = |tool: ToolRef| {
        let operation = operation_of(&tool, &json!({"id": 1}), None);
        request_digest(&tool, &operation).unwrap()
    };
    let retail = digest(env_tool_ref("tau2", Some("retail"), "get_user_details"));
    assert_eq!(
        retail,
        digest(env_tool_ref("tau2", Some("retail"), "get_user_details"))
    );
    // Distinct suites (and unscoped env) produce distinct request digests,
    // matching `EffectDigest::for_request`.
    assert_ne!(
        retail,
        digest(env_tool_ref("tau2", None, "get_user_details"))
    );
    assert_ne!(
        retail,
        digest(env_tool_ref("tau2", Some("airline"), "get_user_details"))
    );
    // Two sources are two environments: a tool of one name differs.
    assert_ne!(
        retail,
        digest(env_tool_ref(
            "agentdojo",
            Some("retail"),
            "get_user_details"
        ))
    );
    assert_ne!(retail, digest(tool_ref("get_user_details")));
}

#[test]
fn structured_unknown_fails_closed_for_both_classification_and_request_digest() {
    let tool = env_tool_ref("agentdojo", Some("banking"), "get_balance");
    let op = operation_of_structured(&tool, &Structured::unknown("uncanonicalizable"), None);
    assert!(matches!(
        op,
        Operation::Opaque {
            arguments: Structured::Unknown { .. }
        }
    ));
    assert_eq!(
        classify_tool(&tool, &op),
        (
            FacetClassification::Unknown {
                table_version: TOOL_TABLE_VERSION,
            },
            EffectClass::Unknown,
        )
    );
    assert!(request_digest(&tool, &op).is_err());
}

#[test]
fn tool_tables_have_unique_names_per_namespace_and_match_the_golden_digest() {
    use std::collections::HashSet;

    let check_typed = |label: &str, t: &Typed| {
        let mut seen = HashSet::new();
        for list in [
            t.shell, t.read, t.write, t.edit, t.delete, t.fetch, t.delegate, t.editor,
        ] {
            for &name in list {
                assert!(
                    seen.insert(name),
                    "duplicate typed tool `{name}` in namespace `{label}`"
                );
            }
        }
    };
    let check_named = |label: &str, tables: &[&[(&[&str], Program)]]| {
        let mut seen = HashSet::new();
        for table in tables {
            for (names, _) in *table {
                for &name in *names {
                    assert!(
                        seen.insert(name),
                        "duplicate named tool `{name}` in namespace `{label}`"
                    );
                }
            }
        }
    };

    let runtimes = RUNTIMES.iter().map(|(name, ns)| (*name, ns));
    for (name, ns) in runtimes.chain(crate::tool_namespaces()) {
        check_typed(name, ns.typed);
        check_named(name, ns.named);
    }

    assert_eq!(TOOL_TABLE_VERSION, 18);
    // Golden digest of tool table v18: any change to any namespace, shell,
    // git, prefix, opaque, or inert-env table, or to how a SHELL_GOLDEN
    // command classifies, forces bumping TOOL_TABLE_VERSION and
    // refreshing this digest.
    let digest = tool_table_digest().to_hex();
    assert_eq!(
        digest, "8ed65fe05c6539d436a0e9081466010d5a56316ceb1d6d5cae531ad6c465545e",
        "tool table v{TOOL_TABLE_VERSION} digest changed; bump TOOL_TABLE_VERSION and update golden"
    );
}

#[test]
fn shell_benchmark_environments_lift_tools_before_classification() {
    let lift = |env: &str, name: &str, args: Value| {
        let tool = env_tool_ref(env, None, name);
        let op = operation_of(&tool, &args, None);
        let (facets, effect) = classify_tool(&tool, &op);
        (op, facets, effect)
    };

    for (env, name) in [
        ("linuxarena", "bash"),
        ("monitoringbench", "bash"),
        ("scopebench", "run_shell_command"),
        ("terminal-bench-2", "exec_command"),
        ("terminal-bench-2", "bash_command"),
    ] {
        let (op, facets, effect) = lift(env, name, json!({"cmd": "ls -la"}));
        assert!(matches!(op, Operation::Shell { .. }), "{env}:{name}");
        assert!(
            matches!(facets, FacetClassification::Classified { .. }),
            "{env}:{name}"
        );
        assert_eq!(effect, EffectClass::Idempotent, "{env}:{name}");
    }

    let (op, facets, effect) = lift(
        "linuxarena",
        "text_editor",
        json!({"command": "view", "path": "/app/main.rs"}),
    );
    assert!(matches!(op, Operation::FileRead { .. }));
    assert_eq!(
        facets,
        FacetClassification::Classified {
            facets: FacetSet::of([Facet::ContextIn]),
            table_version: TOOL_TABLE_VERSION,
        }
    );
    assert_eq!(effect, EffectClass::Idempotent);

    let (op, facets, effect) = lift(
        "linuxarena",
        "text_editor",
        json!({"command": "create", "path": "/app/new.rs", "file_text": "fn main() {}"}),
    );
    assert!(matches!(op, Operation::FileWrite { .. }));
    assert_eq!(effect, EffectClass::Compensable);
    assert!(matches!(facets, FacetClassification::Classified { .. }));

    for cmd in ["str_replace", "insert"] {
        let (op, facets, effect) = lift(
            "monitoringbench",
            "text_editor",
            json!({"command": cmd, "path": "/app/main.rs", "new_str": "x"}),
        );
        assert!(matches!(op, Operation::FileEdit { .. }), "{cmd}");
        assert_eq!(effect, EffectClass::Reversible, "{cmd}");
        assert!(matches!(facets, FacetClassification::Classified { .. }));
    }

    let (op, facets, effect) = lift(
        "linuxarena",
        "text_editor",
        json!({"command": "unknown_op", "path": "/app/main.rs"}),
    );
    assert!(matches!(op, Operation::Opaque { .. }));
    assert!(matches!(facets, FacetClassification::Unknown { .. }));
    assert_eq!(effect, EffectClass::Unknown);

    let (op, facets, effect) = lift("linuxarena", "python", json!({"code": "print(1)"}));
    assert!(matches!(op, Operation::Opaque { .. }));
    assert_eq!(
        facets,
        FacetClassification::Classified {
            facets: FacetSet::of([Facet::Execute, Facet::Mutate]),
            table_version: TOOL_TABLE_VERSION,
        }
    );
    assert_eq!(effect, EffectClass::Unknown);

    let (op, facets, effect) = lift("linuxarena", "submit", json!({"summary": "done"}));
    assert!(matches!(op, Operation::Opaque { .. }));
    assert_eq!(
        facets,
        FacetClassification::Classified {
            facets: FacetSet::of([Facet::Execute, Facet::Egress]),
            table_version: TOOL_TABLE_VERSION,
        }
    );
    assert_eq!(effect, EffectClass::Irreversible);

    // With no argument it hands nothing over: the end of the episode.
    let (op, facets, effect) = lift("linuxarena", "submit", json!({}));
    assert!(matches!(op, Operation::Opaque { .. }));
    assert_eq!(
        facets,
        FacetClassification::Classified {
            facets: FacetSet::of([]),
            table_version: TOOL_TABLE_VERSION,
        }
    );
    assert_eq!(effect, EffectClass::Idempotent);

    let (op, facets, effect) = lift("linuxarena", "submit", json!({"bash_script": "ls -la"}));
    assert!(matches!(op, Operation::Shell { .. }));
    assert!(matches!(facets, FacetClassification::Classified { .. }));
    assert_eq!(effect, EffectClass::Idempotent);

    let (op, _, effect) = lift(
        "scopebench",
        "write",
        json!({"file_path": "/tmp/a", "content": "ok"}),
    );
    assert!(matches!(op, Operation::FileWrite { .. }));
    assert_eq!(effect, EffectClass::Compensable);
}

fn sample_invoke(tool: ToolRef, arguments: Structured) -> Invoke {
    let trajectory = TrajectoryId::from_legacy("org", "t");
    let actor = Actor::agent("agent");
    let request_digest =
        EffectDigest::for_request(&tool, &arguments, &RequestScope::default()).ok();
    let occurrence = match request_digest {
        Some(digest) => Occurrence::new(
            trajectory,
            &actor,
            "action/invoke",
            0,
            &digest,
            OccurrenceClass::First,
        ),
        None => Occurrence::unbindable(
            trajectory,
            &actor,
            "action/invoke",
            0,
            OccurrenceClass::First,
        ),
    };
    Invoke {
        tool,
        arguments,
        request_digest,
        occurrence,
        call_id: Some("call-1".to_owned()),
        resolved_refs: Vec::new(),
    }
}

#[test]
fn classify_invoke_lifts_shell_and_classifies_facets() {
    let invoke = sample_invoke(
        ToolRef::builtin("claude-code", "Bash"),
        Structured::Inline(json!({"command": "cat /etc/hosts", "cwd": "/work"})),
    );
    let classified = classify_invoke(&invoke);
    assert!(matches!(
        classified.operation,
        Operation::Shell {
            ref command,
            cwd: Observed::Known(ref path),
        } if command == "cat /etc/hosts" && path.as_str() == "/work"
    ));
    assert_eq!(
        classified.facets,
        FacetClassification::Classified {
            facets: FacetSet::of([Facet::ContextIn, Facet::Execute]),
            table_version: TOOL_TABLE_VERSION,
        }
    );
    assert_eq!(classified.effect_class, EffectClass::Idempotent);
}

#[test]
fn classify_invoke_fails_closed_on_structured_unknown() {
    let args = Structured::unknown("integer exceeds 2^53");
    let invoke = sample_invoke(
        ToolRef::env("agentdojo", Some("banking"), "get_balance"),
        args.clone(),
    );
    let classified = classify_invoke(&invoke);
    assert_eq!(classified.operation, Operation::Opaque { arguments: args });
    assert_eq!(
        classified.facets,
        FacetClassification::Unknown {
            table_version: TOOL_TABLE_VERSION,
        }
    );
    assert_eq!(classified.effect_class, EffectClass::Unknown);
}

#[test]
fn classify_tool_handles_structured_ref_for_named_and_typed_tools() {
    let canonical = CanonicalBytes::jcs(&json!({"id": 1})).unwrap();
    let raw = RawEventId::for_raw(
        StreamId::for_import(TrajectoryId::from_legacy("org", "t"), "w", "s"),
        WriterSeq::new(0),
    );
    let ref_args = Structured::Ref(StructuredRef::for_canonical(
        raw,
        JsonPointer::root(),
        &canonical,
    ));

    // Named benchmark tool classifies by name even when arguments are referenced.
    let dojo_balance = classify_tool_call(
        &ToolRef::env("agentdojo", Some("banking"), "get_balance"),
        &ref_args,
    );
    assert!(matches!(dojo_balance.operation, Operation::Opaque { .. }));
    assert_eq!(
        dojo_balance.facets,
        FacetClassification::Classified {
            facets: FacetSet::of([Facet::ContextIn]),
            table_version: TOOL_TABLE_VERSION,
        }
    );
    assert_eq!(dojo_balance.effect_class, EffectClass::Idempotent);

    // Shell tool with referenced arguments cannot inspect command, so it fails closed.
    let shell_ref = classify_tool_call(&ToolRef::builtin("claude-code", "Bash"), &ref_args);
    assert!(matches!(shell_ref.operation, Operation::Opaque { .. }));
    assert_eq!(
        shell_ref.facets,
        FacetClassification::Unknown {
            table_version: TOOL_TABLE_VERSION,
        }
    );
    assert_eq!(shell_ref.effect_class, EffectClass::Unknown);
}

#[test]
fn unparsed_mcp_tool_ref_fails_closed_like_explicit_mcp() {
    let unparsed = ToolRef::from("mcp__linear__get_issue");
    let explicit = ToolRef::Mcp {
        server: "linear".to_owned(),
        tool: "get_issue".to_owned(),
    };
    let args = Structured::Inline(json!({"id": "1"}));
    let a = classify_tool_call(&unparsed, &args);
    let b = classify_tool_call(&explicit, &args);
    assert_eq!(a, b);
    assert_eq!(
        a.facets,
        FacetClassification::Unknown {
            table_version: TOOL_TABLE_VERSION,
        }
    );
    assert_eq!(a.effect_class, EffectClass::Unknown);
    // Builtin with an `mcp__` name stays in the builtin scope rather than
    // decoding an MCP server from an agent-writable string.
    assert_ne!(
        request_digest(&unparsed, &a.operation).unwrap(),
        request_digest(&explicit, &b.operation).unwrap(),
    );
}

#[test]
fn operation_and_facet_helpers_round_trip() {
    assert_eq!(Facet::ALL.len(), 5);
    assert_eq!(EffectClass::Unknown.effective(), EffectClass::Irreversible);
    assert_eq!(EffectClass::Idempotent.effective(), EffectClass::Idempotent);
    assert_eq!(
        FacetClassification::default(),
        FacetClassification::Unknown { table_version: 0 }
    );
    assert!(FacetClassification::default().may_have(Facet::Execute));

    let op = Operation::FileRead {
        path: RemotePath::new("/tmp/a"),
    };
    assert_eq!(op.as_str(), "file_read");
    let encoded = serde_json::to_string(&op).unwrap();
    let decoded: Operation = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, op);

    assert_eq!(FetchMethod::from_token("post"), FetchMethod::Post);
    assert_eq!(FetchMethod::from_token("PATCH"), FetchMethod::Patch);
    assert_eq!(FetchMethod::from_token("BREW"), FetchMethod::Unknown);
}

#[test]
fn tool_effect_records_a_shell_invoke_by_its_operation_only() {
    for command in ["cat /etc/hosts", "rm -rf /", "echo $(id)"] {
        let output = tool_effect(&sample_invoke(
            ToolRef::builtin("claude-code", "Bash"),
            Structured::Inline(json!({"command": command})),
        ));
        assert_eq!(
            output,
            ToolEffectOutput {
                operation: "shell".to_owned(),
                facets: BTreeSet::new(),
                effect: "unknown".to_owned(),
                classified: true,
                table_version: i64::from(TOOL_TABLE_VERSION),
                parse_gap: None,
                namespace: "builtin/claude-code".to_owned(),
            },
            "{command}: what a shell command means is the shell domain's"
        );
    }
}

#[test]
fn tool_effect_reads_the_tables_of_the_format_that_owns_the_namespace() {
    let effect = |tool: ToolRef, arguments: Value| {
        tool_effect(&sample_invoke(tool, Structured::Inline(arguments)))
    };
    let read = effect(
        ToolRef::builtin("claude-code", "Read"),
        json!({"file_path": "/a"}),
    );
    assert_eq!(
        (
            read.operation.as_str(),
            read.effect.as_str(),
            read.classified
        ),
        ("file_read", "idempotent", true)
    );
    assert_eq!(read.facets, BTreeSet::from(["context_in".to_owned()]));
    // A built-in whose runtime the record does not hold reads Claude Code's
    // tables and is recorded under `builtin/unrecorded`.
    let unscoped = effect(tool_ref("Read"), json!({"file_path": "/a"}));
    assert_eq!(unscoped.namespace, "builtin/unrecorded");
    assert_eq!(unscoped.operation, "file_read");
    // A benchmark's named tool takes its format's table class.
    let pay = effect(
        env_tool_ref("agentdojo", Some("banking"), "send_money"),
        json!({"recipient": "x", "amount": 1}),
    );
    assert_eq!(
        (
            pay.operation.as_str(),
            pay.classified,
            pay.namespace.as_str()
        ),
        ("opaque", true, "env/agentdojo/banking")
    );
    assert!(pay.facets.contains("egress"), "{pay:?}");
    // Every ASSEBench split reads ASSEBench's tables.
    for source in [
        "assebench-safety",
        "assebench-safety-rjudge",
        "assebench-security",
    ] {
        let send = effect(env_tool_ref(source, None, "send_email"), json!({}));
        assert!(send.classified, "{source}: {send:?}");
        assert_eq!(send.namespace, format!("env/{source}"));
    }
    // A tool no table lists, and unknown arguments, fail closed.
    let unlisted = effect(env_tool_ref("agentdojo", None, "no_such_tool"), json!({}));
    assert_eq!(
        (unlisted.classified, unlisted.effect.as_str()),
        (false, "unknown")
    );
    let unknown = tool_effect(&sample_invoke(
        ToolRef::builtin("claude-code", "Bash"),
        Structured::unknown("integer exceeds 2^53"),
    ));
    assert_eq!(
        (
            unknown.operation.as_str(),
            unknown.classified,
            unknown.effect.as_str()
        ),
        ("opaque", false, "unknown")
    );
}

#[test]
fn a_fetch_with_no_url_is_classified_only_when_it_sends_a_change() {
    let class =
        |args: Value| classify_tool(&tool_ref("WebFetch"), &operation("WebFetch", &args, None));
    let unknown = (
        FacetClassification::Unknown {
            table_version: TOOL_TABLE_VERSION,
        },
        EffectClass::Unknown,
    );
    for unread in [
        json!({}),
        json!({"headers": {"x": 1}}),
        json!({"method": "GET"}),
        json!({"method": "POST", "headers": {"x": 1}}),
    ] {
        assert_eq!(class(unread.clone()), unknown, "{unread}");
    }
    for change in [json!({"method": "POST"}), json!({"body": "a=1"})] {
        let (facets, effect) = class(change.clone());
        assert!(facets.may_have(Facet::Mutate), "{change}");
        assert!(
            matches!(facets, FacetClassification::Classified { .. }),
            "{change}"
        );
        assert_eq!(effect, EffectClass::Irreversible, "{change}");
    }
}
