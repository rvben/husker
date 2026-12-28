//! Tests that `husker schema` output validates against the bundled clispec v0.3
//! JSON Schema fixture. This catches schema shape regressions without network
//! access and without running a daemon.

use assert_cmd::Command;

/// The vendored clispec v0.3 JSON Schema, embedded at compile time so the test
/// is fully self-contained.
const CLISPEC_V03_SCHEMA: &str = include_str!("fixtures/clispec-v0.3.json");

fn schema_document() -> serde_json::Value {
    let output = Command::cargo_bin("husker")
        .unwrap()
        .arg("schema")
        .output()
        .expect("husker schema should run");
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).expect("husker schema should emit JSON")
}

fn command_at_path<'a>(document: &'a serde_json::Value, path: &str) -> &'a serde_json::Value {
    document["commands"]
        .as_array()
        .expect("commands array")
        .iter()
        .find(|command| command["name"].as_str() == Some(path))
        .unwrap_or_else(|| panic!("missing command path '{path}'"))
}

fn named_entry<'a>(entries: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    entries
        .as_array()
        .expect("metadata array")
        .iter()
        .find(|entry| entry["name"].as_str() == Some(name))
        .unwrap_or_else(|| panic!("missing metadata entry '{name}'"))
}

#[test]
fn schema_command_produces_valid_json() {
    let output = Command::cargo_bin("husker")
        .unwrap()
        .arg("schema")
        .output()
        .expect("husker schema should run");

    assert!(output.status.success(), "husker schema should exit 0");
    assert!(
        output.stderr.is_empty(),
        "husker schema should produce no stderr output"
    );

    let stdout = String::from_utf8(output.stdout).expect("schema output should be valid UTF-8");
    serde_json::from_str::<serde_json::Value>(&stdout)
        .expect("husker schema should emit valid JSON");
}

#[test]
fn schema_validates_against_clispec_v03() {
    let schema_doc: serde_json::Value =
        serde_json::from_str(CLISPEC_V03_SCHEMA).expect("bundled schema should be valid JSON");

    let output = Command::cargo_bin("husker")
        .unwrap()
        .arg("schema")
        .output()
        .expect("husker schema should run");

    assert!(output.status.success(), "husker schema should exit 0");
    let stdout = String::from_utf8(output.stdout).expect("schema output should be valid UTF-8");
    let instance: serde_json::Value =
        serde_json::from_str(&stdout).expect("husker schema should emit valid JSON");

    let validator = jsonschema::validator_for(&schema_doc)
        .expect("bundled clispec v0.3 schema should be a valid JSON Schema");

    let errors: Vec<String> = validator
        .iter_errors(&instance)
        .map(|e| format!("{e}"))
        .collect();

    assert!(
        errors.is_empty(),
        "husker schema output should validate against clispec v0.3:\n{}",
        errors.join("\n")
    );
}

#[test]
fn schema_has_required_clispec_version() {
    let output = Command::cargo_bin("husker")
        .unwrap()
        .arg("schema")
        .output()
        .expect("husker schema should run");

    let stdout = String::from_utf8(output.stdout).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&stdout).unwrap();

    assert_eq!(
        doc.get("clispec").and_then(|v| v.as_str()),
        Some("0.3"),
        "schema should declare clispec version 0.3"
    );
}

#[test]
fn schema_commands_are_array_with_mutating_markers() {
    let output = Command::cargo_bin("husker")
        .unwrap()
        .arg("schema")
        .output()
        .expect("husker schema should run");

    let stdout = String::from_utf8(output.stdout).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&stdout).unwrap();

    let commands = doc
        .get("commands")
        .and_then(|v| v.as_array())
        .expect("commands should be an array");

    assert!(!commands.is_empty(), "commands array should not be empty");

    for command in commands {
        let name = command.get("name").and_then(|n| n.as_str()).unwrap_or("?");
        assert!(
            command.get("mutating").is_some(),
            "command '{name}' should have a mutating marker"
        );
        assert!(
            command.get("effects").is_some(),
            "command '{name}' should declare effects"
        );
        assert!(command.get("subcommands").is_none());
    }
}

#[test]
fn schema_errors_have_exit_codes() {
    let output = Command::cargo_bin("husker")
        .unwrap()
        .arg("schema")
        .output()
        .expect("husker schema should run");

    let stdout = String::from_utf8(output.stdout).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&stdout).unwrap();

    let errors = doc
        .get("errors")
        .and_then(|v| v.as_array())
        .expect("errors should be an array");

    assert!(!errors.is_empty(), "errors array should not be empty");

    for entry in errors {
        let kind = entry.get("kind").and_then(|k| k.as_str()).unwrap_or("?");
        assert!(
            entry.get("exit_code").and_then(|c| c.as_u64()).is_some(),
            "error kind '{kind}' should have an exit_code"
        );
    }
}

#[test]
fn schema_works_without_config_or_network() {
    // Run with a non-existent config file to prove schema doesn't need one.
    let output = Command::cargo_bin("husker")
        .unwrap()
        .args(["--config", "/nonexistent/path/husker.toml", "schema"])
        .output()
        .expect("husker schema should run");

    assert!(
        output.status.success(),
        "husker schema should succeed even with a non-existent config path"
    );
}

#[test]
fn schema_does_not_resolve_the_daemon_target() {
    // Schema is a local introspection command. An invalid daemon URL must not
    // prevent it from running or turn it into an accidental network command.
    let output = Command::cargo_bin("husker")
        .unwrap()
        .args(["--api-url", "ssh://", "schema"])
        .output()
        .expect("husker schema should run");

    assert!(
        output.status.success(),
        "husker schema should ignore daemon target resolution: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn schema_global_args_is_array() {
    let output = Command::cargo_bin("husker")
        .unwrap()
        .arg("schema")
        .output()
        .expect("husker schema should run");

    let stdout = String::from_utf8(output.stdout).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&stdout).unwrap();

    let global_args = doc
        .get("global_args")
        .and_then(|v| v.as_array())
        .expect("global_args should be an array");

    assert!(
        !global_args.is_empty(),
        "global_args should not be empty (at least --output should be listed)"
    );

    // Every global arg must have name and type.
    for arg in global_args {
        let name = arg.get("name").and_then(|n| n.as_str()).unwrap_or("?");
        assert!(
            arg.get("type").and_then(|t| t.as_str()).is_some(),
            "global arg '{name}' should have a type"
        );
    }
}

#[test]
fn schema_uses_semantic_output_types_and_full_command_paths() {
    let document = schema_document();

    let run = command_at_path(&document, "run");
    assert_eq!(named_entry(&run["output_fields"], "vm")["type"], "object");
    assert_eq!(
        named_entry(&run["output_fields"], "userdata_queued")["type"],
        "boolean"
    );

    let balloon = command_at_path(&document, "balloon");
    assert_eq!(
        named_entry(&balloon["output_fields"], "amount_mib")["type"],
        "integer"
    );

    let list = command_at_path(&document, "list");
    assert_eq!(
        named_entry(&list["output_fields"], "vcpu_count")["type"],
        "integer"
    );
    assert_eq!(
        named_entry(&list["output_fields"], "auto_resume")["type"],
        "boolean"
    );
    assert_eq!(
        named_entry(&list["output_fields"], "auto_resume")["nullable"],
        true
    );

    let port_forward_add = command_at_path(&document, "port-forward add");
    assert_eq!(
        named_entry(&port_forward_add["output_fields"], "host_port")["type"],
        "integer"
    );
    assert!(port_forward_add["mutating"].as_bool().unwrap());

    let setup_storage = command_at_path(&document, "setup storage");
    assert_eq!(setup_storage["mutating"], true);
}

#[test]
fn schema_derives_argument_types_and_defaults_from_clap() {
    let document = schema_document();
    let run = command_at_path(&document, "run");
    assert_eq!(named_entry(&run["args"], "rootfs")["type"], "path");
    assert_eq!(
        named_entry(&run["args"], "--idle-timeout")["type"],
        "integer"
    );
    assert_eq!(named_entry(&run["args"], "--env-file")["type"], "path[]");
    let desktop = command_at_path(&document, "desktop new");
    assert_eq!(named_entry(&desktop["args"], "--ttl")["type"], "string");

    let list = command_at_path(&document, "list");
    let limit = named_entry(&list["args"], "--limit");
    assert_eq!(limit["type"], "integer");
    assert_eq!(limit["default"], 100);
}

#[test]
fn schema_advertises_every_stable_cli_error_kind() {
    let document = schema_document();
    let kinds: std::collections::BTreeSet<&str> = document["errors"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|error| error["kind"].as_str())
        .collect();

    for kind in [
        "error",
        "not_found",
        "invalid_usage",
        "conflict",
        "permission_denied",
        "daemon_unreachable",
        "confirmation_required",
        "confirmation_declined",
        "out_matched_nothing",
        "job_cleanup_failed",
        "vm_not_running",
        "timeout",
    ] {
        assert!(kinds.contains(kind), "missing error kind '{kind}'");
    }
}

/// Every arg the schema lists as global must parse after the subcommand, which
/// is where an agent following the contract places it. A root arg that only
/// parses before the subcommand is a different contract and must not be listed.
#[test]
fn every_global_arg_parses_after_the_subcommand() {
    let document = schema_document();
    let global_args = document["global_args"].as_array().unwrap();
    assert!(!global_args.is_empty());
    for arg in global_args {
        let name = arg["name"].as_str().unwrap();
        let value = match arg["type"].as_str().unwrap() {
            "boolean" => None,
            "path" => Some("/nonexistent/husker.toml"),
            _ => Some(
                arg["enum"]
                    .as_array()
                    .and_then(|values| values.first())
                    .and_then(|value| value.as_str())
                    .unwrap_or("value"),
            ),
        };
        let mut command = Command::cargo_bin("husker").unwrap();
        command.arg("schema").arg(name).args(value);
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "`husker schema {name} {}` should parse: {}",
            value.unwrap_or_default(),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// `husker list --api-url ...` used to exit 2 because the flag only parsed
/// before the subcommand while the schema advertised it as global.
#[test]
fn list_accepts_the_daemon_target_after_the_subcommand() {
    let output = Command::cargo_bin("husker")
        .unwrap()
        .env_remove("HUSKER_CONTEXT")
        .env_remove("HUSKER_API_URL")
        .args([
            "list",
            "--api-url",
            "http://127.0.0.1:0",
            "--output",
            "json",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "exit {:?}: {stderr}",
        output.status.code()
    );
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["daemon_reachable"], false);
}

/// `effects` is declared per command, not derived from the command name:
/// commands that start a VM, run a command in a guest, or mint a value are
/// `non_idempotent`; converging state changes are `idempotent`; reads are
/// `read_only`. The deprecated `mutating` marker must agree with it.
#[test]
fn schema_effects_are_declared_per_command() {
    let document = schema_document();
    let expected = [
        ("exec", "non_idempotent"),
        ("job", "non_idempotent"),
        ("session start", "non_idempotent"),
        ("prompt", "non_idempotent"),
        ("port-forward add", "non_idempotent"),
        ("snapshot restore", "non_idempotent"),
        ("secret rotate", "non_idempotent"),
        ("dev prepare", "non_idempotent"),
        ("dev new", "non_idempotent"),
        ("desktop prepare", "non_idempotent"),
        ("desktop warm", "non_idempotent"),
        ("desktop new", "non_idempotent"),
        ("desktop click", "non_idempotent"),
        ("desktop type", "non_idempotent"),
        ("shell", "non_idempotent"),
        ("run", "non_idempotent"),
        ("stop", "idempotent"),
        ("image pull", "idempotent"),
        ("destroy", "idempotent"),
        ("port-forward remove", "idempotent"),
        ("session cancel", "idempotent"),
        ("context use", "idempotent"),
        ("setup storage", "idempotent"),
        ("setup storage-config", "idempotent"),
        ("desktop start", "idempotent"),
        ("desktop screenshot", "idempotent"),
        ("desktop status", "read_only"),
        ("list", "read_only"),
        ("session list", "read_only"),
        ("session get", "read_only"),
        ("events", "read_only"),
        ("logs", "read_only"),
        ("schema", "read_only"),
    ];
    for (path, effects) in expected {
        let command = command_at_path(&document, path);
        assert_eq!(command["effects"], effects, "effects of `{path}`");
    }

    for command in document["commands"].as_array().unwrap() {
        let name = command["name"].as_str().unwrap();
        let effects = command["effects"].as_str().unwrap();
        let mutating = command["mutating"].as_bool().unwrap();
        assert!(
            matches!(effects, "read_only" | "idempotent" | "non_idempotent"),
            "`{name}` declares unknown effects {effects:?}"
        );
        assert_eq!(
            mutating,
            effects != "read_only",
            "`{name}`: mutating={mutating} disagrees with effects={effects}"
        );
    }
}

/// The commands that exit with a guest command's exit code declare it in a
/// schema extension, since a passed-through code is neither one of the tool's
/// error kinds nor a fixed outcome code, and their descriptions say so. No
/// other command carries the extension.
#[test]
fn guest_exit_code_passthrough_is_declared_per_command() {
    let document = schema_document();
    let passthrough = ["exec", "job", "shell"];
    for path in passthrough {
        let command = command_at_path(&document, path);
        let exit_code = &command["extensions"]["exit_code"];
        assert_eq!(exit_code["source"], "guest_command", "`{path}`");
        assert!(
            exit_code["description"]
                .as_str()
                .is_some_and(|text| text.contains("envelope")),
            "`{path}` must say how a guest exit code is told from a tool error"
        );
        assert!(
            command["description"]
                .as_str()
                .is_some_and(|text| text.contains("exit code")),
            "`{path}` description: {}",
            command["description"]
        );
    }
    for command in document["commands"].as_array().unwrap() {
        let name = command["name"].as_str().unwrap();
        assert_eq!(
            command.get("extensions").is_some(),
            passthrough.contains(&name),
            "`{name}` extensions"
        );
    }
}
