#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;

static SESSION_COUNTER: AtomicUsize = AtomicUsize::new(1);

const POLICY: &str = r#"
name = "telemetry-test"

[[exec.allow]]
path = "/bin/echo"
check_paths = false

[[exec.allow]]
path = "/usr/bin/echo"
check_paths = false

[[exec.allow]]
path = "/bin/true"
check_paths = false

[[exec.allow]]
path = "/usr/bin/true"
check_paths = false

[sandbox]
enabled = true
strict_landlock = false
allow_exec_child = false
"#;

fn must<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => unreachable!("unexpected test failure: {}", error),
    }
}

fn session_dir() -> PathBuf {
    let id = SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("eazyshell_telemetry_{}_{}", std::process::id(), id));
    must(std::fs::create_dir_all(&dir));
    dir
}

struct Session {
    log: PathBuf,
    output: Output,
}

impl Session {
    fn pubkey(&self) -> PathBuf {
        let mut name = self.log.as_os_str().to_os_string();
        name.push(".pub");
        PathBuf::from(name)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(dir) = self.log.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

fn run_session(input: &str) -> Session {
    let dir = session_dir();
    let policy_path = dir.join("policy.toml");
    let log_path = dir.join("audit.jsonl");
    must(std::fs::write(&policy_path, POLICY));

    let mut child = must(
        Command::new(env!("CARGO_BIN_EXE_eazyshell"))
            .env("EAZYSHELL_POLICY", &policy_path)
            .env_remove("EAZYSHELL_PROFILE")
            .env("EAZYSHELL_AUDIT_LOG", &log_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn(),
    );

    let Some(stdin) = child.stdin.as_mut() else {
        unreachable!("shell stdin was not captured");
    };
    must(stdin.write_all(input.as_bytes()));
    let output = must(child.wait_with_output());

    Session {
        log: log_path,
        output,
    }
}

fn run_verify(log_path: &Path, pubkey_path: &Path) -> Output {
    must(
        Command::new(env!("CARGO_BIN_EXE_eazyshell"))
            .arg("verify-log")
            .arg("--pubkey")
            .arg(pubkey_path)
            .arg(log_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )
}

fn read_entries(log_path: &Path) -> Vec<Value> {
    let text = must(std::fs::read_to_string(log_path));
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| must(serde_json::from_str::<Value>(line)))
        .collect()
}

fn get<'a>(value: &'a Value, key: &str) -> &'a Value {
    match value.get(key) {
        Some(found) => found,
        None => unreachable!("missing JSON field '{}' in {}", key, value),
    }
}

fn payload(entry: &Value) -> &Value {
    get(entry, "payload")
}

fn event_kind(entry: &Value) -> &str {
    match get(get(payload(entry), "unmapped"), "event_kind").as_str() {
        Some(kind) => kind,
        None => unreachable!("event_kind was not a string in {}", entry),
    }
}

fn find_event<'a>(entries: &'a [Value], kind: &str) -> &'a Value {
    match entries.iter().find(|entry| event_kind(entry) == kind) {
        Some(entry) => entry,
        None => unreachable!("no '{}' event in audit log", kind),
    }
}

fn number(value: &Value, key: &str) -> u64 {
    match get(value, key).as_u64() {
        Some(found) => found,
        None => unreachable!("field '{}' was not an unsigned integer in {}", key, value),
    }
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    match get(value, key).as_str() {
        Some(found) => found,
        None => unreachable!("field '{}' was not a string in {}", key, value),
    }
}

fn assert_ocsf_shape(entries: &[Value]) {
    assert!(!entries.is_empty(), "audit log has no entries");
    for entry in entries {
        let payload = payload(entry);
        assert_eq!(number(payload, "class_uid"), 1007);
        assert_eq!(number(payload, "category_uid"), 1);
        assert!(number(payload, "activity_id") >= 1);
        assert!(number(payload, "type_uid") >= 100_700);
        assert!(number(payload, "time") > 0);
        assert!(number(payload, "severity_id") >= 1);
        assert!(number(payload, "status_id") >= 1);
        assert!(!text(payload, "status").is_empty());

        let actor = get(payload, "actor");
        assert!(!text(get(actor, "user"), "uid").is_empty());
        let session_id = text(get(actor, "session"), "uid");
        assert_eq!(session_id.len(), 36, "session id was {}", session_id);
        assert_eq!(session_id.matches('-').count(), 4);
    }
}

fn count_kind(entries: &[Value], kind: &str) -> usize {
    entries
        .iter()
        .filter(|entry| event_kind(entry) == kind)
        .count()
}

#[test]
fn full_session_produces_verifiable_ocsf_log() {
    let input = concat!(
        "/bin/echo allowed-command\n",
        "/bin/echo one | /bin/echo two\n",
        "echo $(id)\n",
        "/usr/bin/find / -maxdepth 0 -name x\n",
        "exit 0\n",
    );
    let session = run_session(input);
    let stderr = String::from_utf8_lossy(&session.output.stderr);
    assert_eq!(
        session.output.status.code(),
        Some(0),
        "stderr was: {:?}",
        stderr
    );

    let pubkey = session.pubkey();
    assert!(pubkey.exists(), "public key file was not written");

    let verify = run_verify(&session.log, &pubkey);
    let verify_stdout = String::from_utf8_lossy(&verify.stdout);
    let verify_stderr = String::from_utf8_lossy(&verify.stderr);
    assert!(
        verify.status.success(),
        "verify-log failed: stdout={:?} stderr={:?}",
        verify_stdout,
        verify_stderr
    );
    assert!(
        verify_stdout.contains("verify-log: OK"),
        "verify output was: {:?}",
        verify_stdout
    );
    assert!(
        !verify_stdout.contains("checkpoints=0"),
        "rolling checkpoints were not signed: {:?}",
        verify_stdout
    );

    let entries = read_entries(&session.log);
    assert_ocsf_shape(&entries);

    for kind in [
        "session_start",
        "raw_input",
        "parsed_ast",
        "expanded_command",
        "process_spawn",
        "process_exit",
        "policy_denial",
        "session_close",
    ] {
        assert!(
            count_kind(&entries, kind) > 0,
            "audit log is missing '{}' events: {:?}",
            kind,
            entries.iter().map(event_kind).collect::<Vec<_>>()
        );
    }

    assert!(
        count_kind(&entries, "process_spawn") >= 3,
        "expected one spawn per external command"
    );
    assert_eq!(
        count_kind(&entries, "process_spawn"),
        count_kind(&entries, "process_exit"),
        "every spawned process must have a matching exit event"
    );

    let denial = find_event(&entries, "policy_denial");
    let denial_payload = payload(denial);
    assert_eq!(number(denial_payload, "severity_id"), 4);
    assert_eq!(number(denial_payload, "status_id"), 2);
    assert_eq!(text(denial_payload, "severity"), "High");
    assert_eq!(text(denial_payload, "status"), "Failure");
    assert!(
        text(denial_payload, "raw_data").contains("$(id)"),
        "denial did not record the blocked raw input"
    );

    let spawn = find_event(&entries, "process_spawn");
    let process = get(payload(spawn), "process");
    let process_path = text(process, "path");
    assert!(process_path.starts_with('/'), "path was {}", process_path);
    let hashes = get(get(process, "file"), "hashes");
    let first_hash = match hashes.as_array().and_then(|items| items.first()) {
        Some(hash) => hash,
        None => unreachable!("process file hashes were missing"),
    };
    assert_eq!(text(first_hash, "algorithm"), "SHA-256");
    assert_eq!(text(first_hash, "value").len(), 64);

    let parent = get(payload(spawn), "parent_process");
    assert!(text(parent, "path").starts_with('/'));
    assert!(!text(parent, "name").is_empty());

    let raw = find_event(&entries, "raw_input");
    let mitre = get(get(payload(raw), "unmapped"), "mitre_attack");
    let tags = match mitre.as_array() {
        Some(items) => items,
        None => unreachable!("mitre_attack was not an array"),
    };
    assert!(
        tags.iter().any(|tag| tag.as_str() == Some("T1059.004")),
        "T1059.004 missing from {:?}",
        tags
    );

    let pipeline = entries
        .iter()
        .find(|entry| {
            get(get(payload(entry), "unmapped"), "heuristics")
                .as_array()
                .is_some_and(|items| items.iter().any(|item| item.as_str() == Some("pipeline")))
        })
        .is_some();
    assert!(pipeline, "pipeline heuristic was never recorded");

    let close = find_event(&entries, "session_close");
    let close_payload = payload(close);
    assert_eq!(number(close_payload, "severity_id"), 1);
}

fn short_session() -> Session {
    let session = run_session("/bin/echo marker\nexit 0\n");
    let stderr = String::from_utf8_lossy(&session.output.stderr);
    assert_eq!(
        session.output.status.code(),
        Some(0),
        "stderr was: {:?}",
        stderr
    );
    let verify = run_verify(&session.log, &session.pubkey());
    assert!(
        verify.status.success(),
        "baseline log did not verify: {:?}",
        String::from_utf8_lossy(&verify.stderr)
    );
    session
}

#[test]
fn verify_log_rejects_modified_entry() {
    let session = short_session();
    let text = must(std::fs::read_to_string(&session.log));
    let tampered_text = text.replacen("marker", "tampered", 1);
    assert_ne!(text, tampered_text, "tampering did not change the log");
    let tampered = session.log.with_file_name("audit_modified.jsonl");
    must(std::fs::write(&tampered, tampered_text));

    let verify = run_verify(&tampered, &session.pubkey());
    let stderr = String::from_utf8_lossy(&verify.stderr);
    assert!(!verify.status.success(), "modified entry was accepted");
    assert!(
        stderr.contains("entry") && stderr.contains("hash"),
        "modification was not reported at entry granularity: {:?}",
        stderr
    );
}

#[test]
fn verify_log_rejects_deleted_entry() {
    let session = short_session();
    let text = must(std::fs::read_to_string(&session.log));
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        lines.len() > 5,
        "session log was too short to delete a line"
    );
    let kept: Vec<&str> = lines
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != 3)
        .map(|(_, line)| *line)
        .collect();
    let tampered = session.log.with_file_name("audit_deleted.jsonl");
    must(std::fs::write(&tampered, format!("{}\n", kept.join("\n"))));

    let verify = run_verify(&tampered, &session.pubkey());
    let stderr = String::from_utf8_lossy(&verify.stderr);
    assert!(!verify.status.success(), "deleted entry was accepted");
    assert!(
        stderr.contains("entry 4") && stderr.contains("chain link mismatch"),
        "deletion was not reported at entry granularity: {:?}",
        stderr
    );
}

#[test]
fn verify_log_rejects_reordered_entries() {
    let session = short_session();
    let text = must(std::fs::read_to_string(&session.log));
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    assert!(lines.len() > 5, "session log was too short to reorder");
    lines.swap(3, 4);
    let tampered = session.log.with_file_name("audit_reordered.jsonl");
    must(std::fs::write(&tampered, format!("{}\n", lines.join("\n"))));

    let verify = run_verify(&tampered, &session.pubkey());
    let stderr = String::from_utf8_lossy(&verify.stderr);
    assert!(!verify.status.success(), "reordered entries were accepted");
    assert!(
        stderr.contains("entry 4") && stderr.contains("chain link mismatch"),
        "reordering was not reported at entry granularity: {:?}",
        stderr
    );
}

#[test]
fn verify_log_rejects_truncated_tail() {
    let session = short_session();
    let text = must(std::fs::read_to_string(&session.log));
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines.len() > 2, "session log was too short to truncate");
    let (_, kept) = match lines.split_last() {
        Some(parts) => parts,
        None => unreachable!("session log had no lines"),
    };
    let tampered = session.log.with_file_name("audit_truncated.jsonl");
    must(std::fs::write(&tampered, format!("{}\n", kept.join("\n"))));

    let verify = run_verify(&tampered, &session.pubkey());
    let stderr = String::from_utf8_lossy(&verify.stderr);
    assert!(!verify.status.success(), "truncated log was accepted");
    assert!(
        stderr.contains("session_close"),
        "truncation was not reported: {:?}",
        stderr
    );
}

#[test]
fn verify_log_rejects_wrong_pubkey_and_bad_signature() {
    let session = short_session();
    let wrong_pub = session.log.with_file_name("wrong.pub");
    must(std::fs::write(&wrong_pub, format!("{}\n", "00".repeat(32))));

    let wrong_verify = run_verify(&session.log, &wrong_pub);
    assert!(!wrong_verify.status.success(), "wrong pubkey was accepted");

    let text = must(std::fs::read_to_string(&session.log));
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    if let Some(first) = lines.first_mut() {
        let mut obj: Value = must(serde_json::from_str(first));
        if let Some(map) = obj.as_object_mut() {
            map.insert(
                "signature".to_string(),
                Value::String(format!("ff{}", "00".repeat(63))),
            );
        }
        *first = must(serde_json::to_string(&obj));
    }
    let bad_sig_log = session.log.with_file_name("audit_bad_sig.jsonl");
    must(std::fs::write(
        &bad_sig_log,
        format!("{}\n", lines.join("\n")),
    ));

    let sig_verify = run_verify(&bad_sig_log, &session.pubkey());
    let sig_stderr = String::from_utf8_lossy(&sig_verify.stderr);
    assert!(!sig_verify.status.success(), "bad signature was accepted");
    assert!(
        sig_stderr.contains("Ed25519 signature is invalid"),
        "stderr was: {:?}",
        sig_stderr
    );
}

#[test]
fn fg_exit_and_builtin_policy_denial_and_key_isolation_are_audited() {
    let dir = session_dir();
    let policy_path = dir.join("policy.toml");
    let log_path = dir.join("audit.jsonl");
    let key_path = dir.join("signing.key");
    let pub_path = dir.join("audit.jsonl.pub");
    let env_policy = r#"
name = "telemetry-isolation"

[[exec.allow]]
path = "/bin/true"
check_paths = false

[[exec.allow]]
path = "/usr/bin/true"
check_paths = false

[[exec.allow]]
path = "/bin/env"
check_paths = false

[[exec.allow]]
path = "/usr/bin/env"
check_paths = false

[[exec.allow]]
path = "/bin/sleep"
check_paths = false

[[exec.allow]]
path = "/usr/bin/sleep"
check_paths = false

[sandbox]
enabled = true
strict_landlock = false
allow_exec_child = false
"#;
    must(std::fs::write(&policy_path, env_policy));
    must(std::fs::write(&key_path, format!("{}\n", "11".repeat(32))));

    let mut child = must(
        Command::new(env!("CARGO_BIN_EXE_eazyshell"))
            .env("EAZYSHELL_POLICY", &policy_path)
            .env_remove("EAZYSHELL_PROFILE")
            .env("VAULTSH_AUDIT_LOG", &log_path)
            .env("VAULTSH_SIGNING_KEY", &key_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn(),
    );
    let Some(stdin) = child.stdin.as_mut() else {
        unreachable!("shell stdin was not captured");
    };
    must(stdin.write_all(
        b"/bin/true &\nfg\n/bin/sleep 0.1 &\nfg\nexport PATH=/tmp\n/usr/bin/env\nexit 0\n",
    ));
    let output = must(child.wait_with_output());
    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("VAULTSH_AUDIT_LOG="));
    assert!(!stdout.contains("VAULTSH_SIGNING_KEY="));
    assert!(!stdout.contains("EAZYSHELL_AUDIT_LOG="));
    assert!(!stdout.contains("EAZYSHELL_SIGNING_KEY="));

    let verify = run_verify(&log_path, &pub_path);
    assert!(
        verify.status.success(),
        "verify-log failed: {:?}",
        String::from_utf8_lossy(&verify.stderr)
    );

    let entries = read_entries(&log_path);
    assert_eq!(
        count_kind(&entries, "process_spawn"),
        count_kind(&entries, "process_exit"),
        "fg-awaited background job did not emit matching process_exit"
    );
    let denial = find_event(&entries, "policy_denial");
    assert_eq!(number(payload(denial), "severity_id"), 4);
    assert!(text(payload(denial), "raw_data").contains("export PATH=/tmp"));

    let _ = std::fs::remove_dir_all(&dir);
}
