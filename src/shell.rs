use std::collections::VecDeque;
use std::io::Write;
use std::path::PathBuf;
use std::process::Child;
use std::sync::{Arc, Mutex};

use crate::error::ShellError;
use crate::policy::{AuthorizedCommand, Policy};
use crate::telemetry::Telemetry;

const MAX_SUBSHELL_DEPTH: usize = 64;

pub enum JobStatus {
    Running,
    Done(i32),
}

pub struct Job {
    pub id: usize,
    pub child: Child,
    pub cmdline: String,
    pub status: JobStatus,
}

pub struct Shell {
    pub variables: Vec<(String, String)>,
    pub aliases: Vec<(String, String)>,
    pub last_status: i32,
    pub oldpwd: Option<String>,
    pub running: bool,
    pub pending_heredocs: VecDeque<String>,
    pub jobs: Vec<Job>,
    pub next_job_id: usize,
    pub last_bg_pid: Option<i32>,
    pub policy: Policy,
    pub telemetry: Option<Arc<Mutex<Telemetry>>>,
    pub subshell_cwd: Option<PathBuf>,
    capture_stdout: Option<Vec<u8>>,
    subshell_depth: usize,
}

impl Shell {
    pub fn new() -> Self {
        Self::with_policy(Policy::strict())
    }

    pub fn from_environment() -> Result<Self, ShellError> {
        let policy = Policy::from_environment()?;
        let mut shell = Self::with_policy(policy);
        if let Some(telemetry) = Telemetry::from_env(shell.policy.name())? {
            shell.telemetry = Some(Arc::new(Mutex::new(telemetry)));
        }
        Ok(shell)
    }

    pub fn with_policy(policy: Policy) -> Self {
        let environment: Vec<(String, String)> = std::env::vars_os()
            .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
            .collect();
        let variables = policy.sanitize_env(&environment);
        Shell {
            variables,
            aliases: Vec::new(),
            last_status: 0,
            oldpwd: None,
            running: true,
            pending_heredocs: VecDeque::new(),
            jobs: Vec::new(),
            next_job_id: 1,
            last_bg_pid: None,
            policy,
            telemetry: None,
            subshell_cwd: None,
            capture_stdout: None,
            subshell_depth: 0,
        }
    }

    pub fn fork_subshell(&self) -> Result<Self, ShellError> {
        if self.subshell_depth >= MAX_SUBSHELL_DEPTH {
            return Err(ShellError::eval("command substitution nested too deeply"));
        }
        let cwd = self
            .subshell_cwd
            .clone()
            .or_else(|| std::env::current_dir().ok());
        Ok(Shell {
            variables: self.variables.clone(),
            aliases: self.aliases.clone(),
            last_status: self.last_status,
            oldpwd: self.oldpwd.clone(),
            running: true,
            pending_heredocs: VecDeque::new(),
            jobs: Vec::new(),
            next_job_id: 1,
            last_bg_pid: self.last_bg_pid,
            policy: self.policy.clone(),
            telemetry: self.telemetry.clone(),
            subshell_cwd: cwd,
            capture_stdout: Some(Vec::new()),
            subshell_depth: self.subshell_depth + 1,
        })
    }

    pub fn is_capturing_stdout(&self) -> bool {
        self.capture_stdout.is_some()
    }

    pub fn write_stdout(&mut self, bytes: &[u8]) {
        if let Some(buf) = self.capture_stdout.as_mut() {
            buf.extend_from_slice(bytes);
        } else {
            let mut out = std::io::stdout();
            let _ = out.write_all(bytes);
            let _ = out.flush();
        }
    }

    pub fn write_stdout_line(&mut self, line: &str) {
        if let Some(buf) = self.capture_stdout.as_mut() {
            buf.extend_from_slice(line.as_bytes());
            buf.push(b'\n');
        } else {
            println!("{}", line);
        }
    }

    pub fn take_captured_stdout(&mut self) -> Vec<u8> {
        self.capture_stdout.take().unwrap_or_default()
    }

    pub fn process_env(&self) -> Vec<(String, String)> {
        self.policy.process_env(&self.variables)
    }

    fn audit<F>(&self, action: F) -> Result<(), ShellError>
    where
        F: FnOnce(&mut Telemetry) -> Result<(), ShellError>,
    {
        match &self.telemetry {
            Some(telemetry) => {
                let mut guard = telemetry
                    .lock()
                    .map_err(|_| ShellError::eval("audit log lock is poisoned"))?;
                action(&mut guard)
            }
            None => Ok(()),
        }
    }

    pub fn audit_raw_input(&self, line: &str) -> Result<(), ShellError> {
        self.audit(|telemetry| telemetry.log_raw_input(line))
    }

    pub fn audit_ast(&self, ast: &crate::ast::AstNode) -> Result<(), ShellError> {
        self.audit(|telemetry| telemetry.log_ast(ast))
    }

    pub fn audit_expanded(
        &self,
        command: &AuthorizedCommand,
        digest: &str,
    ) -> Result<(), ShellError> {
        self.audit(|telemetry| telemetry.log_expanded(command, digest))
    }

    pub fn audit_spawn(
        &self,
        pid: u32,
        command: &AuthorizedCommand,
        digest: &str,
    ) -> Result<(), ShellError> {
        self.audit(|telemetry| telemetry.log_spawn(pid, command, digest))
    }

    pub fn audit_spawn_failure(
        &self,
        command: &AuthorizedCommand,
        digest: &str,
        reason: &str,
    ) -> Result<(), ShellError> {
        self.audit(|telemetry| telemetry.log_spawn_failure(command, digest, reason))
    }

    pub fn audit_exit(
        &self,
        pid: u32,
        exit_code: i32,
        signal: Option<i32>,
    ) -> Result<(), ShellError> {
        self.audit(|telemetry| telemetry.log_exit(pid, exit_code, signal))
    }

    pub fn audit_denial(&self, raw: &str, stage: &str, reason: &str) -> Result<(), ShellError> {
        self.audit(|telemetry| telemetry.log_denial(raw, stage, reason))
    }

    pub fn audit_session_close(&self) -> Result<(), ShellError> {
        self.audit(|telemetry| telemetry.log_session_close())
    }

    pub fn add_job(&mut self, child: Child, cmdline: String) -> usize {
        let id = self.next_job_id;
        self.next_job_id += 1;
        self.jobs.push(Job {
            id,
            child,
            cmdline,
            status: JobStatus::Running,
        });
        id
    }

    pub fn reap_jobs(&mut self) {
        let mut exited: Vec<(u32, i32, Option<i32>)> = Vec::new();
        self.jobs.retain_mut(|job| {
            if let JobStatus::Running = job.status {
                match job.child.try_wait() {
                    Ok(Some(st)) => {
                        let (code, signal) = exit_parts(st);
                        exited.push((job.child.id(), code, signal));
                        job.status = JobStatus::Done(status_code(st));
                        true
                    }
                    Ok(None) => true,
                    Err(_) => {
                        exited.push((job.child.id(), -1, None));
                        job.status = JobStatus::Done(-1);
                        true
                    }
                }
            } else {
                true
            }
        });
        for (pid, code, signal) in exited {
            let _ = self.audit_exit(pid, code, signal);
        }
    }

    pub fn get_var(&self, name: &str) -> Option<&str> {
        self.variables
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn set_var(&mut self, name: &str, value: &str) -> Result<(), ShellError> {
        self.policy.check_env_set(name, value)?;
        match self.variables.iter_mut().find(|(n, _)| n == name) {
            Some((_, v)) => *v = value.to_string(),
            None => self.variables.push((name.to_string(), value.to_string())),
        }
        Ok(())
    }

    pub fn unset_var(&mut self, name: &str) -> Result<bool, ShellError> {
        self.policy.check_env_unset(name)?;
        let before = self.variables.len();
        self.variables.retain(|(n, _)| n != name);
        Ok(self.variables.len() != before)
    }

    pub fn get_alias(&self, name: &str) -> Option<&str> {
        self.aliases
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn set_alias(&mut self, name: &str, value: &str) {
        match self.aliases.iter_mut().find(|(n, _)| n == name) {
            Some((_, v)) => *v = value.to_string(),
            None => self.aliases.push((name.to_string(), value.to_string())),
        }
    }

    pub fn home(&self) -> Option<String> {
        self.get_var("HOME").map(|s| s.to_string())
    }
}

impl Default for Shell {
    fn default() -> Self {
        Self::new()
    }
}

pub fn status_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    if let Some(code) = status.code() {
        code
    } else if let Some(sig) = status.signal() {
        128 + sig
    } else {
        1
    }
}

pub fn exit_parts(status: std::process::ExitStatus) -> (i32, Option<i32>) {
    use std::os::unix::process::ExitStatusExt;
    (status.code().unwrap_or(-1), status.signal())
}
