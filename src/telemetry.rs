use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::ast::AstNode;
use crate::attest::AuditChain;
use crate::error::ShellError;
use crate::policy::AuthorizedCommand;

const OCSF_CLASS_UID: u64 = 1007;
const OCSF_CATEGORY_UID: u64 = 1;
const ACTIVITY_LAUNCH: u64 = 1;
const ACTIVITY_TERMINATE: u64 = 2;
const ACTIVITY_OTHER: u64 = 6;
const SEVERITY_INFORMATIONAL: u64 = 1;
const SEVERITY_HIGH: u64 = 4;
const STATUS_SUCCESS: u64 = 1;
const STATUS_FAILURE: u64 = 2;
const CHECKPOINT_INTERVAL: u64 = 16;

#[derive(Clone)]
struct ProcessInfo {
    pid: Option<u32>,
    name: String,
    path: String,
    cmd_line: String,
    digest: Option<String>,
    cwd: Option<String>,
}

struct EmitEvent<'a> {
    activity_id: u64,
    kind: &'a str,
    status_id: u64,
    severity_id: u64,
    raw_data: Option<&'a str>,
    process: Option<&'a ProcessInfo>,
    extra: Value,
}

pub struct Telemetry {
    chain: AuditChain,
    session_id: String,
    uid: u32,
    user_name: Option<String>,
    hostname: String,
    shell: ProcessInfo,
    parent: Option<ProcessInfo>,
    children: HashMap<u32, ProcessInfo>,
    event_count: u64,
}

impl Telemetry {
    pub fn from_env(policy_name: &str) -> Result<Option<Self>, ShellError> {
        let Some(log_path) = environment_value("VAULTSH_AUDIT_LOG")
            .or_else(|| environment_value("EAZYSHELL_AUDIT_LOG"))
        else {
            return Ok(None);
        };
        let key_path = environment_value("VAULTSH_SIGNING_KEY")
            .or_else(|| environment_value("EAZYSHELL_SIGNING_KEY"));
        let telemetry = Self::from_paths(
            policy_name,
            Path::new(&log_path),
            key_path.as_deref().map(Path::new),
        )?;
        Ok(Some(telemetry))
    }

    pub fn from_paths(
        policy_name: &str,
        log_path: &Path,
        key_path: Option<&Path>,
    ) -> Result<Self, ShellError> {
        let chain = AuditChain::open(log_path, key_path)?;
        let mut telemetry = Telemetry::new(chain)?;
        telemetry.log_session_start(policy_name)?;
        Ok(telemetry)
    }

    fn new(chain: AuditChain) -> Result<Self, ShellError> {
        let shell_path = current_executable();
        let shell_digest = sha256_path(&shell_path).ok();
        let shell_name = file_name(Path::new(&shell_path));
        let shell_pid = std::process::id();
        let shell = ProcessInfo {
            pid: Some(shell_pid),
            name: shell_name,
            path: shell_path.clone(),
            cmd_line: std::env::args().collect::<Vec<String>>().join(" "),
            digest: shell_digest,
            cwd: std::env::current_dir()
                .ok()
                .map(|path| path.display().to_string()),
        };
        let parent = parent_process(shell_pid);
        let user_name = environment_value("USER").or_else(|| environment_value("LOGNAME"));
        let hostname = read_trimmed("/proc/sys/kernel/hostname")
            .or_else(|| environment_value("HOSTNAME"))
            .unwrap_or_else(|| "unknown".to_string());
        Ok(Telemetry {
            chain,
            session_id: uuid::Uuid::new_v4().to_string(),
            uid: unsafe { libc::getuid() },
            user_name,
            hostname,
            shell,
            parent,
            children: HashMap::new(),
            event_count: 0,
        })
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn log_session_start(&mut self, policy_name: &str) -> Result<(), ShellError> {
        let session_id = self.session_id.clone();
        self.emit(EmitEvent {
            activity_id: ACTIVITY_OTHER,
            kind: "session_start",
            status_id: STATUS_SUCCESS,
            severity_id: SEVERITY_INFORMATIONAL,
            raw_data: None,
            process: Some(&self.shell.clone()),
            extra: json!({
                "session_start": {
                    "uid": session_id,
                    "policy": policy_name,
                    "key_id": self.chain.key_id(),
                }
            }),
        })
    }

    pub fn log_raw_input(&mut self, line: &str) -> Result<(), ShellError> {
        self.emit(EmitEvent {
            activity_id: ACTIVITY_OTHER,
            kind: "raw_input",
            status_id: STATUS_SUCCESS,
            severity_id: SEVERITY_INFORMATIONAL,
            raw_data: Some(line),
            process: Some(&self.shell.clone()),
            extra: json!({ "input": line }),
        })
    }

    pub fn log_ast(&mut self, ast: &AstNode) -> Result<(), ShellError> {
        let summary = summarize_ast(ast);
        self.emit(EmitEvent {
            activity_id: ACTIVITY_OTHER,
            kind: "parsed_ast",
            status_id: STATUS_SUCCESS,
            severity_id: SEVERITY_INFORMATIONAL,
            raw_data: None,
            process: Some(&self.shell.clone()),
            extra: json!({ "ast": summary }),
        })
    }

    pub fn log_expanded(
        &mut self,
        command: &AuthorizedCommand,
        digest: &str,
    ) -> Result<(), ShellError> {
        let cwd = self.shell.cwd.clone().or_else(|| {
            std::env::current_dir()
                .ok()
                .map(|p| p.display().to_string())
        });
        let info = process_info_from_command(command, None, Some(digest.to_string()), cwd);
        let cmd_line = info.cmd_line.clone();
        self.emit(EmitEvent {
            activity_id: ACTIVITY_OTHER,
            kind: "expanded_command",
            status_id: STATUS_SUCCESS,
            severity_id: SEVERITY_INFORMATIONAL,
            raw_data: Some(&cmd_line),
            process: Some(&info),
            extra: json!({
                "canonical_command": {
                    "path": info.path,
                    "cmd_line": cmd_line,
                }
            }),
        })
    }

    pub fn log_spawn(
        &mut self,
        pid: u32,
        command: &AuthorizedCommand,
        digest: &str,
    ) -> Result<(), ShellError> {
        let cwd = self.shell.cwd.clone().or_else(|| {
            std::env::current_dir()
                .ok()
                .map(|p| p.display().to_string())
        });
        let info = process_info_from_command(command, Some(pid), Some(digest.to_string()), cwd);
        let cmd_line = info.cmd_line.clone();
        self.children.insert(pid, info.clone());
        self.emit(EmitEvent {
            activity_id: ACTIVITY_LAUNCH,
            kind: "process_spawn",
            status_id: STATUS_SUCCESS,
            severity_id: SEVERITY_INFORMATIONAL,
            raw_data: Some(&cmd_line),
            process: Some(&info),
            extra: json!({ "spawn": { "pid": pid } }),
        })
    }

    pub fn log_spawn_failure(
        &mut self,
        command: &AuthorizedCommand,
        digest: &str,
        reason: &str,
    ) -> Result<(), ShellError> {
        let info = process_info_from_command(command, None, Some(digest.to_string()), None);
        let cmd_line = info.cmd_line.clone();
        self.emit(EmitEvent {
            activity_id: ACTIVITY_OTHER,
            kind: "spawn_failure",
            status_id: STATUS_FAILURE,
            severity_id: SEVERITY_HIGH,
            raw_data: Some(&cmd_line),
            process: Some(&info),
            extra: json!({ "spawn_failure": { "reason": reason } }),
        })
    }

    pub fn log_exit(
        &mut self,
        pid: u32,
        exit_code: i32,
        signal: Option<i32>,
    ) -> Result<(), ShellError> {
        let info = self.children.remove(&pid).unwrap_or_else(|| ProcessInfo {
            pid: Some(pid),
            name: "unknown".to_string(),
            path: String::new(),
            cmd_line: String::new(),
            digest: None,
            cwd: None,
        });
        let failed = exit_code != 0 || signal.is_some();
        self.emit(EmitEvent {
            activity_id: ACTIVITY_TERMINATE,
            kind: "process_exit",
            status_id: if failed {
                STATUS_FAILURE
            } else {
                STATUS_SUCCESS
            },
            severity_id: SEVERITY_INFORMATIONAL,
            raw_data: None,
            process: Some(&info),
            extra: json!({
                "exit": {
                    "code": exit_code,
                    "signal": signal,
                }
            }),
        })
    }

    pub fn log_denial(&mut self, raw: &str, stage: &str, reason: &str) -> Result<(), ShellError> {
        self.emit(EmitEvent {
            activity_id: ACTIVITY_OTHER,
            kind: "policy_denial",
            status_id: STATUS_FAILURE,
            severity_id: SEVERITY_HIGH,
            raw_data: Some(raw),
            process: Some(&self.shell.clone()),
            extra: json!({
                "denial": {
                    "stage": stage,
                    "reason": reason,
                }
            }),
        })
    }

    pub fn log_session_close(&mut self) -> Result<(), ShellError> {
        let entries = self.event_count.saturating_add(1);
        let last_hash = self.chain.last_hash_hex();
        self.emit(EmitEvent {
            activity_id: ACTIVITY_OTHER,
            kind: "session_close",
            status_id: STATUS_SUCCESS,
            severity_id: SEVERITY_INFORMATIONAL,
            raw_data: None,
            process: Some(&self.shell.clone()),
            extra: json!({
                "session_close": {
                    "entries": entries,
                    "last_hash": last_hash,
                }
            }),
        })?;
        self.chain.sync()
    }

    fn emit(&mut self, event: EmitEvent<'_>) -> Result<(), ShellError> {
        let EmitEvent {
            activity_id,
            kind,
            status_id,
            severity_id,
            raw_data,
            process,
            extra,
        } = event;
        let now = epoch_ms();
        let process_owned = process.cloned();
        let parent_owned = match process_owned.as_ref() {
            Some(info) if info.pid != self.shell.pid => Some(self.shell.clone()),
            _ => self.parent.clone(),
        };
        let tags = mitre_tags(raw_data.unwrap_or(""));
        let heuristics = heuristics(raw_data.unwrap_or(""));

        let mut unmapped = match extra {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        unmapped.insert("event_kind".to_string(), json!(kind));
        unmapped.insert("mitre_attack".to_string(), json!(tags));
        unmapped.insert("heuristics".to_string(), json!(heuristics));

        let status = if status_id == STATUS_SUCCESS {
            "Success"
        } else {
            "Failure"
        };
        let severity = if severity_id >= SEVERITY_HIGH {
            "High"
        } else {
            "Informational"
        };

        let mut object = Map::new();
        object.insert("class_uid".to_string(), json!(OCSF_CLASS_UID));
        object.insert("class_name".to_string(), json!("Process Activity"));
        object.insert("category_uid".to_string(), json!(OCSF_CATEGORY_UID));
        object.insert("category_name".to_string(), json!("System Activity"));
        object.insert("activity_id".to_string(), json!(activity_id));
        object.insert(
            "activity_name".to_string(),
            json!(activity_name(activity_id)),
        );
        object.insert(
            "type_uid".to_string(),
            json!(OCSF_CLASS_UID * 100 + activity_id),
        );
        object.insert("time".to_string(), json!(now));
        object.insert("severity_id".to_string(), json!(severity_id));
        object.insert("severity".to_string(), json!(severity));
        object.insert("status_id".to_string(), json!(status_id));
        object.insert("status".to_string(), json!(status));
        object.insert(
            "metadata".to_string(),
            json!({
                "version": "1.3.0",
                "logged_time": now,
                "product": {
                    "vendor_name": "vaultsh",
                    "name": "vaultsh",
                    "version": env!("CARGO_PKG_VERSION"),
                },
            }),
        );
        object.insert(
            "actor".to_string(),
            json!({
                "user": {
                    "uid": self.uid.to_string(),
                    "name": self.user_name.clone().unwrap_or_else(|| self.uid.to_string()),
                },
                "session": {
                    "uid": self.session_id,
                },
                "app_name": "vaultsh",
            }),
        );
        object.insert(
            "device".to_string(),
            json!({
                "hostname": self.hostname,
            }),
        );
        if let Some(info) = process_owned.as_ref() {
            object.insert("process".to_string(), process_json(info));
        }
        if let Some(info) = parent_owned.as_ref() {
            object.insert("parent_process".to_string(), process_json(info));
        }
        if let Some(raw) = raw_data {
            object.insert("raw_data".to_string(), json!(raw));
        }
        object.insert("unmapped".to_string(), Value::Object(unmapped));

        self.chain.append(&Value::Object(object))?;
        self.event_count = self.event_count.saturating_add(1);

        if self.event_count.is_multiple_of(CHECKPOINT_INTERVAL)
            && kind != "checkpoint"
            && kind != "session_close"
        {
            let count = self.event_count;
            let last_hash = self.chain.last_hash_hex();
            self.emit(EmitEvent {
                activity_id: ACTIVITY_OTHER,
                kind: "checkpoint",
                status_id: STATUS_SUCCESS,
                severity_id: SEVERITY_INFORMATIONAL,
                raw_data: None,
                process: None,
                extra: json!({
                    "checkpoint": {
                        "count": count,
                        "last_hash": last_hash,
                    }
                }),
            })?;
        }

        Ok(())
    }
}

fn activity_name(activity_id: u64) -> &'static str {
    match activity_id {
        ACTIVITY_LAUNCH => "Launch",
        ACTIVITY_TERMINATE => "Terminate",
        _ => "Other",
    }
}

fn process_info_from_command(
    command: &AuthorizedCommand,
    pid: Option<u32>,
    digest: Option<String>,
    cwd: Option<String>,
) -> ProcessInfo {
    let path = command.executable().display().to_string();
    let name = file_name(command.executable());
    let cmd_line = command
        .argv()
        .iter()
        .map(|value| value.to_string_lossy().into_owned())
        .collect::<Vec<String>>()
        .join(" ");
    ProcessInfo {
        pid,
        name,
        path,
        cmd_line,
        digest,
        cwd,
    }
}

fn process_json(info: &ProcessInfo) -> Value {
    let mut object = Map::new();
    if let Some(pid) = info.pid {
        object.insert("pid".to_string(), json!(pid));
    }
    object.insert("name".to_string(), json!(info.name));
    object.insert("path".to_string(), json!(info.path));
    object.insert("cmd_line".to_string(), json!(info.cmd_line));
    if let Some(cwd) = &info.cwd {
        object.insert("cwd".to_string(), json!(cwd));
    }
    if let Some(digest) = &info.digest {
        object.insert(
            "file".to_string(),
            json!({
                "path": info.path,
                "name": info.name,
                "hashes": [
                    {
                        "algorithm_id": 3,
                        "algorithm": "SHA-256",
                        "value": digest,
                    }
                ],
            }),
        );
    }
    Value::Object(object)
}

fn summarize_ast(node: &AstNode) -> Value {
    let mut stats = AstStats::default();
    visit_ast(node, 1, &mut stats);
    json!({
        "node_count": stats.nodes,
        "max_depth": stats.depth,
        "kinds": stats.kinds.into_iter().collect::<Vec<&str>>(),
        "commands": stats.commands,
    })
}

#[derive(Default)]
struct AstStats {
    nodes: u64,
    depth: u64,
    kinds: BTreeSet<&'static str>,
    commands: Vec<String>,
}

fn visit_ast(node: &AstNode, depth: u64, stats: &mut AstStats) {
    stats.nodes = stats.nodes.saturating_add(1);
    stats.depth = stats.depth.max(depth);
    match node {
        AstNode::Command { command } => {
            stats.kinds.insert("command");
            if !command.argv.is_empty() {
                stats.commands.push(command.argv.join(" "));
            }
        }
        AstNode::Pipeline { pipeline } => {
            stats.kinds.insert("pipeline");
            for command in &pipeline.commands {
                if !command.argv.is_empty() {
                    stats.commands.push(command.argv.join(" "));
                }
            }
        }
        AstNode::And { left, right } => {
            stats.kinds.insert("and");
            visit_ast(left, depth.saturating_add(1), stats);
            visit_ast(right, depth.saturating_add(1), stats);
        }
        AstNode::Or { left, right } => {
            stats.kinds.insert("or");
            visit_ast(left, depth.saturating_add(1), stats);
            visit_ast(right, depth.saturating_add(1), stats);
        }
        AstNode::Semicolon { left, right } => {
            stats.kinds.insert("semicolon");
            visit_ast(left, depth.saturating_add(1), stats);
            visit_ast(right, depth.saturating_add(1), stats);
        }
        AstNode::Background { body } => {
            stats.kinds.insert("background");
            visit_ast(body, depth.saturating_add(1), stats);
        }
        AstNode::Group { body } => {
            stats.kinds.insert("group");
            visit_ast(body, depth.saturating_add(1), stats);
        }
        AstNode::If(stmt) => {
            stats.kinds.insert("if");
            visit_ast(&stmt.condition, depth.saturating_add(1), stats);
            visit_ast(&stmt.then_body, depth.saturating_add(1), stats);
            if let Some(else_body) = &stmt.else_body {
                visit_ast(else_body, depth.saturating_add(1), stats);
            }
        }
        AstNode::While(stmt) => {
            stats.kinds.insert("while");
            visit_ast(&stmt.condition, depth.saturating_add(1), stats);
            visit_ast(&stmt.body, depth.saturating_add(1), stats);
        }
        AstNode::For(stmt) => {
            stats.kinds.insert("for");
            visit_ast(&stmt.body, depth.saturating_add(1), stats);
        }
    }
}

fn mitre_tags(raw: &str) -> Vec<&'static str> {
    let mut tags = vec!["T1059.004"];
    if looks_encoded(raw) {
        tags.push("T1027");
        tags.push("T1140");
    }
    tags
}

fn heuristics(raw: &str) -> Vec<&'static str> {
    let mut found = Vec::new();
    if raw.contains('|') {
        found.push("pipeline");
    }
    if raw.contains('>') || raw.contains('<') {
        found.push("redirection");
    }
    if looks_encoded(raw) {
        found.push("encoded");
    }
    if raw.contains("$(") || raw.contains("${") || raw.contains('`') {
        found.push("expansion");
    }
    found
}

fn looks_encoded(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("base64")
        || lower.contains("\\x")
        || lower.contains("$'")
        || lower.contains("eval ")
        || lower.contains("eval(")
        || lower.contains("exec ")
        || lower.contains("xxd")
        || lower.contains("fromhex")
        || lower.contains("atob")
    {
        return true;
    }
    raw.split(|character: char| {
        character.is_whitespace()
            || matches!(
                character,
                '|' | ';' | '&' | '>' | '<' | '(' | ')' | '"' | '\''
            )
    })
    .any(|token| {
        token.len() >= 32
            && token.chars().all(|character| {
                character.is_ascii_alphanumeric()
                    || matches!(character, '+' | '/' | '=' | '-' | '_')
            })
    })
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

fn current_executable() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|path| std::fs::canonicalize(path).ok())
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

fn sha256_path(path: &str) -> Result<String, ShellError> {
    let mut file = File::open(path)
        .map_err(|error| ShellError::eval(format!("cannot open '{}': {}", path, error)))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8192];
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(|error| ShellError::eval(format!("cannot read '{}': {}", path, error)))?;
        if count == 0 {
            break;
        }
        let Some(chunk) = buffer.get(..count) else {
            break;
        };
        hasher.update(chunk);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn parent_process(shell_pid: u32) -> Option<ProcessInfo> {
    let raw_pid = rustix::process::getppid().map(|pid| pid.as_raw_nonzero().get())?;
    let parent_pid = u32::try_from(raw_pid).ok()?;
    if parent_pid == 0 || parent_pid == shell_pid {
        return None;
    }
    let link = format!("/proc/{}/exe", parent_pid);
    let path = std::fs::read_link(link).ok()?;
    let canonical = std::fs::canonicalize(&path).unwrap_or(path);
    let path_text = canonical.display().to_string();
    let cmd_line = read_trimmed(&format!("/proc/{}/cmdline", parent_pid))
        .map(|value| value.replace('\0', " "))
        .unwrap_or_default();
    Some(ProcessInfo {
        pid: Some(parent_pid),
        name: file_name(&canonical),
        digest: sha256_path(&path_text).ok(),
        path: path_text,
        cmd_line,
        cwd: None,
    })
}

fn read_trimmed(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn environment_value(name: &str) -> Option<String> {
    std::env::var_os(name)
        .and_then(|value| value.into_string().ok())
        .filter(|value| !value.is_empty())
}
