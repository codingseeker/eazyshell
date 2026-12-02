use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::ast::{AstNode, Command};
use crate::error::ShellError;

const STRICT_PROFILE: &str = include_str!("policy/strict.toml");
const PERMISSIVE_PROFILE: &str = include_str!("policy/permissive.toml");
const SHA256_HEX_LEN: usize = 64;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    #[serde(default = "default_policy_name")]
    pub name: String,
    #[serde(default)]
    pub ast: AstRules,
    #[serde(default)]
    pub exec: ExecRules,
    #[serde(default)]
    pub env: EnvRules,
    #[serde(default)]
    pub paths: PathRules,
    #[serde(default)]
    pub sandbox: SandboxRules,
}

fn default_policy_name() -> String {
    "custom".to_string()
}

impl Default for PolicyConfig {
    fn default() -> Self {
        PolicyConfig {
            name: default_policy_name(),
            ast: AstRules::default(),
            exec: ExecRules::default(),
            env: EnvRules::default(),
            paths: PathRules::default(),
            sandbox: SandboxRules::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AstRules {
    pub forbid_command_substitution: bool,
    pub forbid_parameter_modifiers: bool,
    pub forbid_backticks: bool,
    pub forbid_subshells: bool,
    pub forbid_output_redirection: bool,
    pub forbid_input_redirection: bool,
    pub forbid_loops: bool,
    pub forbid_background: bool,
    pub max_depth: usize,
    pub max_nodes: usize,
    pub max_argv: usize,
    pub max_word_len: usize,
}

impl Default for AstRules {
    fn default() -> Self {
        AstRules {
            forbid_command_substitution: true,
            forbid_parameter_modifiers: true,
            forbid_backticks: true,
            forbid_subshells: true,
            forbid_output_redirection: true,
            forbid_input_redirection: true,
            forbid_loops: true,
            forbid_background: false,
            max_depth: 32,
            max_nodes: 2048,
            max_argv: 128,
            max_word_len: 4096,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExecRules {
    pub allow_all: bool,
    pub allow: Vec<ExecAllow>,
    pub deny_args: Vec<String>,
    pub deny_arg_prefixes: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecAllow {
    pub path: String,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub inode: Option<u64>,
    #[serde(default)]
    pub device: Option<u64>,
    #[serde(default)]
    pub check_paths: bool,
    #[serde(default)]
    pub deny_args: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EnvRules {
    pub allow_all: bool,
    pub path: String,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    pub strip_prefixes: Vec<String>,
    pub allow_path_mutation: bool,
}

impl Default for EnvRules {
    fn default() -> Self {
        EnvRules {
            allow_all: false,
            path: "/usr/local/bin:/usr/bin:/bin".to_string(),
            allow: vec![
                "HOME".to_string(),
                "USER".to_string(),
                "LOGNAME".to_string(),
                "TERM".to_string(),
                "LANG".to_string(),
                "LC_ALL".to_string(),
                "LC_CTYPE".to_string(),
                "TZ".to_string(),
                "EAZYSHELL_PROFILE".to_string(),
                "EAZYSHELL_POLICY".to_string(),
            ],
            deny: vec![
                "PATH".to_string(),
                "LD_PRELOAD".to_string(),
                "LD_LIBRARY_PATH".to_string(),
                "LD_AUDIT".to_string(),
                "GCONV_PATH".to_string(),
                "BASH_ENV".to_string(),
                "ENV".to_string(),
                "SHELLOPTS".to_string(),
                "BASHOPTS".to_string(),
                "IFS".to_string(),
                "CDPATH".to_string(),
                "EAZYSHELL_PROFILE".to_string(),
                "EAZYSHELL_POLICY".to_string(),
                "VAULTSH_PROFILE".to_string(),
                "VAULTSH_POLICY".to_string(),
                "EAZYSHELL_AUDIT_LOG".to_string(),
                "EAZYSHELL_SIGNING_KEY".to_string(),
                "VAULTSH_AUDIT_LOG".to_string(),
                "VAULTSH_SIGNING_KEY".to_string(),
            ],
            strip_prefixes: vec!["LD_".to_string(), "GCONV_".to_string()],
            allow_path_mutation: false,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PathRules {
    pub allow_all_reads: bool,
    pub allow_all_writes: bool,
    pub read_prefixes: Vec<String>,
    pub write_prefixes: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SandboxRules {
    pub enabled: bool,
    pub enable_landlock: bool,
    pub enable_seccomp: bool,
    pub strict_landlock: bool,
    pub require_landlock_net: bool,
    pub require_landlock_scope: bool,
    pub allow_network: bool,
    pub allow_raw_sockets: bool,
    pub allow_shebang: bool,
    pub allow_exec_child: bool,
    pub drop_caps: bool,
    pub rlimit_nofile: u64,
    pub rlimit_nproc: u64,
    pub rlimit_as_mb: u64,
    pub rlimit_fsize_mb: u64,
    pub rlimit_core: u64,
}

impl Default for SandboxRules {
    fn default() -> Self {
        SandboxRules {
            enabled: true,
            enable_landlock: true,
            enable_seccomp: true,
            strict_landlock: true,
            require_landlock_net: false,
            require_landlock_scope: false,
            allow_network: false,
            allow_raw_sockets: false,
            allow_shebang: false,
            allow_exec_child: false,
            drop_caps: true,
            rlimit_nofile: 256,
            rlimit_nproc: 0,
            rlimit_as_mb: 1024,
            rlimit_fsize_mb: 64,
            rlimit_core: 0,
        }
    }
}

#[derive(Debug, Clone)]
struct AllowedExecutable {
    path: PathBuf,
    sha256: Option<Vec<u8>>,
    inode: Option<u64>,
    device: Option<u64>,
    check_paths: bool,
    deny_args: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AuthorizedCommand {
    executable: PathBuf,
    argv: Vec<OsString>,
    sha256: Option<Vec<u8>>,
    inode: Option<u64>,
    device: Option<u64>,
}

impl AuthorizedCommand {
    pub fn executable(&self) -> &Path {
        &self.executable
    }

    pub fn argv(&self) -> &[OsString] {
        &self.argv
    }

    pub fn expected_sha256(&self) -> Option<&[u8]> {
        self.sha256.as_deref()
    }

    pub fn expected_inode(&self) -> Option<u64> {
        self.inode
    }

    pub fn expected_device(&self) -> Option<u64> {
        self.device
    }
}

#[derive(Debug, Clone)]
pub struct Policy {
    config: PolicyConfig,
    allowed: Vec<AllowedExecutable>,
    read_prefixes: Vec<PathBuf>,
    write_prefixes: Vec<PathBuf>,
}

impl Policy {
    pub fn strict_toml() -> &'static str {
        STRICT_PROFILE
    }

    pub fn permissive_toml() -> &'static str {
        PERMISSIVE_PROFILE
    }

    pub fn strict() -> Self {
        match Self::from_toml_str(STRICT_PROFILE) {
            Ok(policy) => policy,
            Err(_) => Self::deny_all(),
        }
    }

    pub fn permissive() -> Self {
        match Self::from_toml_str(PERMISSIVE_PROFILE) {
            Ok(policy) => policy,
            Err(_) => Self::deny_all(),
        }
    }

    pub fn from_profile_name(profile: &str) -> Result<Self, ShellError> {
        match profile {
            "strict" => Ok(Self::strict()),
            "permissive" => Ok(Self::permissive()),
            other => Err(ShellError::policy(format!("unknown profile '{}'", other))),
        }
    }

    pub fn from_environment() -> Result<Self, ShellError> {
        let policy_var =
            std::env::var_os("VAULTSH_POLICY").or_else(|| std::env::var_os("EAZYSHELL_POLICY"));
        match policy_var {
            Some(raw) => {
                let path = raw
                    .to_str()
                    .ok_or_else(|| ShellError::policy("policy path env var is not valid UTF-8"))?;
                if path.is_empty() {
                    return Err(ShellError::policy("policy path env var is empty"));
                }
                Self::from_path(path)
            }
            None => {
                let profile_var = std::env::var_os("VAULTSH_PROFILE")
                    .or_else(|| std::env::var_os("EAZYSHELL_PROFILE"));
                match profile_var {
                    None => Ok(Self::strict()),
                    Some(raw) => {
                        let profile = raw.to_str().ok_or_else(|| {
                            ShellError::policy("profile env var is not valid UTF-8")
                        })?;
                        Self::from_profile_name(profile)
                    }
                }
            }
        }
    }

    pub fn from_path(path: &str) -> Result<Self, ShellError> {
        let text = std::fs::read_to_string(path).map_err(|error| {
            ShellError::policy(format!("cannot read policy '{}': {}", path, error))
        })?;
        Self::from_toml_str(&text)
    }

    pub fn from_toml_str(text: &str) -> Result<Self, ShellError> {
        let config: PolicyConfig = toml::from_str(text)
            .map_err(|error| ShellError::policy(format!("invalid policy: {}", error)))?;
        Self::build(config)
    }

    fn deny_all() -> Self {
        Policy {
            config: PolicyConfig::default(),
            allowed: Vec::new(),
            read_prefixes: Vec::new(),
            write_prefixes: Vec::new(),
        }
    }

    fn build(config: PolicyConfig) -> Result<Self, ShellError> {
        let mut allowed = Vec::new();
        for entry in &config.exec.allow {
            if entry.path.is_empty() {
                return Err(ShellError::policy("allowlisted executable path is empty"));
            }
            if entry.inode.is_some() != entry.device.is_some() {
                return Err(ShellError::policy(format!(
                    "executable '{}' must specify both inode and device",
                    entry.path
                )));
            }
            let digest = match &entry.sha256 {
                Some(text) => Some(parse_sha256(text)?),
                None => None,
            };
            allowed.push(AllowedExecutable {
                path: canonical_or_raw(Path::new(&entry.path)),
                sha256: digest,
                inode: entry.inode,
                device: entry.device,
                check_paths: entry.check_paths,
                deny_args: entry.deny_args.clone(),
            });
        }

        let read_prefixes = absolute_prefixes(&config.paths.read_prefixes)?;
        let write_prefixes = absolute_prefixes(&config.paths.write_prefixes)?;

        if config.env.path.is_empty() {
            return Err(ShellError::policy("pinned PATH is empty"));
        }
        for component in config.env.path.split(':') {
            if component.is_empty() {
                continue;
            }
            if !Path::new(component).is_absolute() {
                return Err(ShellError::policy(format!(
                    "PATH component '{}' is not absolute",
                    component
                )));
            }
        }

        Ok(Policy {
            config,
            allowed,
            read_prefixes,
            write_prefixes,
        })
    }

    pub fn name(&self) -> &str {
        &self.config.name
    }

    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    pub fn pinned_path(&self) -> &str {
        &self.config.env.path
    }

    pub fn read_prefixes(&self) -> &[PathBuf] {
        &self.read_prefixes
    }

    pub fn write_prefixes(&self) -> &[PathBuf] {
        &self.write_prefixes
    }

    pub fn check_ast(&self, node: &AstNode) -> Result<(), ShellError> {
        let mut nodes = 0usize;
        self.walk_ast(node, 0, &mut nodes)
    }

    fn walk_ast(&self, node: &AstNode, depth: usize, nodes: &mut usize) -> Result<(), ShellError> {
        if depth > self.config.ast.max_depth {
            return Err(ShellError::policy("AST depth budget exceeded"));
        }
        *nodes = nodes.saturating_add(1);
        if *nodes > self.config.ast.max_nodes {
            return Err(ShellError::policy("AST node budget exceeded"));
        }

        match node {
            AstNode::Command { command } => self.check_command(command, nodes),
            AstNode::Pipeline { pipeline } => {
                if pipeline.commands.is_empty() {
                    return Err(ShellError::policy("empty pipeline"));
                }
                for command in &pipeline.commands {
                    self.check_command(command, nodes)?;
                }
                Ok(())
            }
            AstNode::And { left, right }
            | AstNode::Or { left, right }
            | AstNode::Semicolon { left, right } => {
                self.walk_ast(left, depth + 1, nodes)?;
                self.walk_ast(right, depth + 1, nodes)
            }
            AstNode::Background { body } => {
                if self.config.ast.forbid_background {
                    return Err(ShellError::policy("background jobs are forbidden"));
                }
                self.walk_ast(body, depth + 1, nodes)
            }
            AstNode::Group { body } => {
                if self.config.ast.forbid_subshells {
                    return Err(ShellError::policy("subshells are forbidden"));
                }
                self.walk_ast(body, depth + 1, nodes)
            }
            AstNode::If(stmt) => {
                self.walk_ast(&stmt.condition, depth + 1, nodes)?;
                self.walk_ast(&stmt.then_body, depth + 1, nodes)?;
                match &stmt.else_body {
                    Some(else_body) => self.walk_ast(else_body, depth + 1, nodes),
                    None => Ok(()),
                }
            }
            AstNode::While(stmt) => {
                if self.config.ast.forbid_loops {
                    return Err(ShellError::policy("loops are forbidden"));
                }
                self.walk_ast(&stmt.condition, depth + 1, nodes)?;
                self.walk_ast(&stmt.body, depth + 1, nodes)
            }
            AstNode::For(stmt) => {
                if self.config.ast.forbid_loops {
                    return Err(ShellError::policy("loops are forbidden"));
                }
                self.check_word(&stmt.var)?;
                for word in &stmt.wordlist {
                    self.check_word(word)?;
                }
                self.walk_ast(&stmt.body, depth + 1, nodes)
            }
        }
    }

    fn check_command(&self, command: &Command, nodes: &mut usize) -> Result<(), ShellError> {
        *nodes = nodes.saturating_add(1);
        if *nodes > self.config.ast.max_nodes {
            return Err(ShellError::policy("AST node budget exceeded"));
        }
        if command.argv.len() > self.config.ast.max_argv {
            return Err(ShellError::policy("argument budget exceeded"));
        }
        if self.config.ast.forbid_output_redirection && command.outfile.is_some() {
            return Err(ShellError::policy("output redirection is forbidden"));
        }
        if self.config.ast.forbid_input_redirection
            && (command.infile.is_some() || command.heredoc_delim.is_some())
        {
            return Err(ShellError::policy("input redirection is forbidden"));
        }

        for word in &command.argv {
            self.check_word(word)?;
        }
        for word in &command.env_assigns {
            self.check_word(word)?;
        }
        for word in command.infile.iter().chain(command.outfile.iter()) {
            self.check_word(word)?;
        }
        if let Some(delimiter) = &command.heredoc_delim {
            self.check_word(delimiter)?;
        }
        Ok(())
    }

    fn check_word(&self, word: &str) -> Result<(), ShellError> {
        if word.len() > self.config.ast.max_word_len {
            return Err(ShellError::policy("word length budget exceeded"));
        }
        if self.config.ast.forbid_command_substitution && contains_command_substitution(word) {
            return Err(ShellError::policy("command substitution is forbidden"));
        }
        if self.config.ast.forbid_parameter_modifiers && contains_parameter_modifier(word) {
            return Err(ShellError::policy(
                "parameter expansion modifier is forbidden",
            ));
        }
        if self.config.ast.forbid_backticks && word.contains('`') {
            return Err(ShellError::policy("backtick substitution is forbidden"));
        }
        Ok(())
    }

    pub fn authorize_argv(&self, argv: &[String]) -> Result<AuthorizedCommand, ShellError> {
        let os_argv: Vec<OsString> = argv.iter().map(OsString::from).collect();
        self.authorize_os_argv(&os_argv)
    }

    pub fn authorize_os_argv(&self, argv: &[OsString]) -> Result<AuthorizedCommand, ShellError> {
        let first = match argv.first() {
            Some(value) => value,
            None => return Err(ShellError::policy("empty command")),
        };
        if first.is_empty() {
            return Err(ShellError::policy("empty executable name"));
        }
        for argument in argv {
            if argument.to_string_lossy().contains('\0') {
                return Err(ShellError::policy("NUL byte in argument"));
            }
        }

        self.check_spoofing(argv)?;
        for argument in argv.iter().skip(1) {
            let text = argument.to_string_lossy();
            for denied in &self.config.exec.deny_args {
                if text == denied.as_str() {
                    return Err(ShellError::policy(format!(
                        "argument '{}' is forbidden",
                        denied
                    )));
                }
            }
            for prefix in &self.config.exec.deny_arg_prefixes {
                if text.starts_with(prefix.as_str()) {
                    return Err(ShellError::policy(format!(
                        "argument prefix '{}' is forbidden",
                        prefix
                    )));
                }
            }
        }

        let (executable, sha256, inode, device) = if self.config.exec.allow_all {
            let resolved = self.resolve_executable(first)?;
            let canonical = std::fs::canonicalize(&resolved).map_err(|error| {
                ShellError::policy(format!(
                    "cannot canonicalize executable '{}': {}",
                    resolved.display(),
                    error
                ))
            })?;
            (canonical, None, None, None)
        } else {
            let resolved = self.resolve_executable(first)?;
            let canonical = std::fs::canonicalize(&resolved).map_err(|error| {
                ShellError::policy(format!(
                    "cannot canonicalize executable '{}': {}",
                    resolved.display(),
                    error
                ))
            })?;
            let entries = self.match_executable(&canonical)?;
            let mut check_paths = false;
            let mut expected_sha256 = None;
            let mut expected_inode = None;
            let mut expected_device = None;
            for entry in entries {
                for denied in &entry.deny_args {
                    for argument in argv.iter().skip(1) {
                        if argument.to_string_lossy() == denied.as_str() {
                            return Err(ShellError::policy(format!(
                                "argument '{}' is forbidden",
                                denied
                            )));
                        }
                    }
                }
                if entry.check_paths {
                    check_paths = true;
                }
                if expected_sha256.is_none()
                    && let Some(digest) = &entry.sha256
                {
                    expected_sha256 = Some(digest.clone());
                }
                if expected_inode.is_none()
                    && let Some(ino) = entry.inode
                {
                    expected_inode = Some(ino);
                    expected_device = entry.device;
                }
            }
            if check_paths {
                self.check_path_arguments(argv)?;
            }
            (canonical, expected_sha256, expected_inode, expected_device)
        };

        Ok(AuthorizedCommand {
            executable,
            argv: argv.to_vec(),
            sha256,
            inode,
            device,
        })
    }

    fn check_spoofing(&self, argv: &[OsString]) -> Result<(), ShellError> {
        let Some(first) = argv.first() else {
            return Ok(());
        };
        let base = Path::new(first)
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or("");
        if !matches!(base, "exec" | "env" | "builtin" | "command") {
            return Ok(());
        }
        for argument in argv.iter().skip(1) {
            let text = argument.to_string_lossy();
            if text.starts_with("-a")
                || text == "-u"
                || text == "--unset"
                || text.starts_with("--unset=")
                || text.starts_with("LD_")
                || text.starts_with("GCONV_")
                || text.starts_with("PATH=")
                || text.starts_with("BASH_ENV=")
                || text.starts_with("ENV=")
                || text.starts_with("SHELLOPTS=")
                || text.starts_with("BASHOPTS=")
                || text.starts_with("IFS=")
                || text.starts_with("CDPATH=")
                || text.starts_with("EAZYSHELL_POLICY=")
                || text.starts_with("EAZYSHELL_PROFILE=")
                || text.starts_with("VAULTSH_POLICY=")
                || text.starts_with("VAULTSH_PROFILE=")
                || text.starts_with("EAZYSHELL_AUDIT_LOG=")
                || text.starts_with("EAZYSHELL_SIGNING_KEY=")
                || text.starts_with("VAULTSH_AUDIT_LOG=")
                || text.starts_with("VAULTSH_SIGNING_KEY=")
            {
                return Err(ShellError::policy(
                    "environment or argv[0] spoofing is forbidden",
                ));
            }
        }
        Ok(())
    }

    fn resolve_executable(&self, name: &OsStr) -> Result<PathBuf, ShellError> {
        let text = name.to_string_lossy();
        if text.contains('/') {
            let path = PathBuf::from(name);
            if is_executable_file(&path) {
                return Ok(path);
            }
            return Err(ShellError::policy(format!(
                "executable '{}' is not executable",
                path.display()
            )));
        }
        for directory in self.config.env.path.split(':') {
            if directory.is_empty() {
                continue;
            }
            let candidate = Path::new(directory).join(name);
            if is_executable_file(&candidate) {
                return Ok(candidate);
            }
        }
        Err(ShellError::policy(format!(
            "executable '{}' is not in the pinned PATH",
            text
        )))
    }

    fn match_executable(&self, canonical: &Path) -> Result<Vec<&AllowedExecutable>, ShellError> {
        let mut matched = Vec::new();
        for entry in &self.allowed {
            if entry.path == canonical {
                self.verify_executable(entry, canonical)?;
                matched.push(entry);
            }
        }
        if matched.is_empty() {
            return Err(ShellError::policy(format!(
                "executable '{}' is not allowlisted",
                canonical.display()
            )));
        }
        Ok(matched)
    }

    fn verify_executable(
        &self,
        entry: &AllowedExecutable,
        canonical: &Path,
    ) -> Result<(), ShellError> {
        if let Some(expected) = &entry.sha256 {
            let data = std::fs::read(canonical).map_err(|error| {
                ShellError::policy(format!("cannot read executable for hashing: {}", error))
            })?;
            let actual = Sha256::digest(&data);
            if actual.as_slice() != expected.as_slice() {
                return Err(ShellError::policy(format!(
                    "executable digest mismatch for '{}'",
                    canonical.display()
                )));
            }
        }
        if let Some(inode) = entry.inode {
            let metadata = std::fs::metadata(canonical).map_err(|error| {
                ShellError::policy(format!("cannot stat executable: {}", error))
            })?;
            if metadata.ino() != inode {
                return Err(ShellError::policy(format!(
                    "executable inode mismatch for '{}'",
                    canonical.display()
                )));
            }
            if let Some(device) = entry.device
                && metadata.dev() != device
            {
                return Err(ShellError::policy(format!(
                    "executable device mismatch for '{}'",
                    canonical.display()
                )));
            }
        }
        Ok(())
    }

    fn check_path_arguments(&self, argv: &[OsString]) -> Result<(), ShellError> {
        for argument in argv.iter().skip(1) {
            let Some(text) = argument.to_str() else {
                return Err(ShellError::policy("non-UTF-8 path argument is forbidden"));
            };
            if text.starts_with('-') {
                if let Some((_, rhs)) = text.split_once('=')
                    && looks_like_path(rhs)
                {
                    self.authorize_read_target(rhs)?;
                }
                continue;
            }
            if !looks_like_path(text) {
                continue;
            }
            self.authorize_read_target(text)?;
        }
        Ok(())
    }

    pub fn authorize_read_target(&self, raw: &str) -> Result<PathBuf, ShellError> {
        if self.config.paths.allow_all_reads {
            return Ok(PathBuf::from(raw));
        }
        let path = validate_target(raw)?;
        let canonical = std::fs::canonicalize(&path).map_err(|_| {
            ShellError::policy(format!("read path '{}' cannot be canonicalized", raw))
        })?;
        if self
            .read_prefixes
            .iter()
            .any(|prefix| canonical.starts_with(prefix))
        {
            return Ok(canonical);
        }
        Err(ShellError::policy(format!(
            "read path '{}' is not allowlisted",
            canonical.display()
        )))
    }

    pub fn authorize_write_target(&self, raw: &str) -> Result<PathBuf, ShellError> {
        if self.config.paths.allow_all_writes {
            return Ok(PathBuf::from(raw));
        }
        let path = validate_target(raw)?;
        let target = if path.is_absolute() {
            path
        } else {
            let current = std::env::current_dir().map_err(|error| {
                ShellError::policy(format!("cannot resolve write path: {}", error))
            })?;
            current.join(path)
        };
        let resolved = if std::fs::symlink_metadata(&target).is_ok() {
            std::fs::canonicalize(&target).map_err(|error| {
                ShellError::policy(format!("cannot canonicalize write path: {}", error))
            })?
        } else {
            let parent = target
                .parent()
                .ok_or_else(|| ShellError::policy("write path has no parent"))?;
            let name = target
                .file_name()
                .ok_or_else(|| ShellError::policy("write path has no file name"))?;
            let canonical_parent = std::fs::canonicalize(parent).map_err(|error| {
                ShellError::policy(format!("cannot canonicalize write directory: {}", error))
            })?;
            canonical_parent.join(name)
        };
        if self
            .write_prefixes
            .iter()
            .any(|prefix| resolved.starts_with(prefix))
        {
            return Ok(resolved);
        }
        Err(ShellError::policy(format!(
            "write path '{}' is not allowlisted",
            resolved.display()
        )))
    }

    pub fn sanitize_env(&self, vars: &[(String, String)]) -> Vec<(String, String)> {
        let allowed: BTreeSet<&str> = self.config.env.allow.iter().map(String::as_str).collect();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut output = Vec::new();

        if seen.insert("PATH".to_string()) {
            output.push(("PATH".to_string(), self.config.env.path.clone()));
        }

        for (name, value) in vars {
            if name == "PATH"
                || !is_valid_env_name(name)
                || (!self.config.env.allow_all && !allowed.contains(name.as_str()))
                || self.is_denied_env(name)
            {
                continue;
            }
            if seen.insert(name.clone()) {
                output.push((name.clone(), value.clone()));
            }
        }
        output
    }

    pub fn process_env(&self, vars: &[(String, String)]) -> Vec<(String, String)> {
        self.sanitize_env(vars)
    }

    pub fn check_env_set(&self, name: &str, value: &str) -> Result<(), ShellError> {
        if !is_valid_env_name(name) {
            return Err(ShellError::policy(format!(
                "invalid variable name '{}'",
                name
            )));
        }
        if name == "PATH" {
            if self.config.env.allow_path_mutation {
                return Ok(());
            }
            return Err(ShellError::policy("PATH mutation is forbidden"));
        }
        if self.is_denied_env(name) {
            return Err(ShellError::policy(format!(
                "variable '{}' cannot be set",
                name
            )));
        }
        if value.contains('\0') {
            return Err(ShellError::policy("NUL byte in variable value"));
        }
        Ok(())
    }

    pub fn check_env_unset(&self, name: &str) -> Result<(), ShellError> {
        if name == "PATH" && !self.config.env.allow_path_mutation {
            return Err(ShellError::policy("PATH mutation is forbidden"));
        }
        if self.config.env.deny.iter().any(|denied| denied == name) {
            return Err(ShellError::policy(format!(
                "variable '{}' cannot be unset",
                name
            )));
        }
        Ok(())
    }

    fn is_denied_env(&self, name: &str) -> bool {
        self.config.env.deny.iter().any(|denied| denied == name)
            || self
                .config
                .env
                .strip_prefixes
                .iter()
                .any(|prefix| name.starts_with(prefix))
    }
}

fn canonical_or_raw(path: &Path) -> PathBuf {
    match std::fs::canonicalize(path) {
        Ok(canonical) => canonical,
        Err(_) => path.to_path_buf(),
    }
}

fn absolute_prefixes(prefixes: &[String]) -> Result<Vec<PathBuf>, ShellError> {
    let mut output = Vec::new();
    for prefix in prefixes {
        let path = Path::new(prefix);
        if !path.is_absolute() {
            return Err(ShellError::policy(format!(
                "path prefix '{}' is not absolute",
                prefix
            )));
        }
        output.push(canonical_or_raw(path));
    }
    Ok(output)
}

fn parse_sha256(text: &str) -> Result<Vec<u8>, ShellError> {
    let trimmed = text.trim();
    if trimmed.len() != SHA256_HEX_LEN {
        return Err(ShellError::policy(
            "sha256 digest must contain 64 hexadecimal characters",
        ));
    }
    let mut output = Vec::with_capacity(32);
    for pair in trimmed.as_bytes().chunks(2) {
        let high = pair
            .first()
            .copied()
            .and_then(hex_value)
            .ok_or_else(|| ShellError::policy("invalid sha256 digest"))?;
        let low = pair
            .get(1)
            .copied()
            .and_then(hex_value)
            .ok_or_else(|| ShellError::policy("invalid sha256 digest"))?;
        output.push((high << 4) | low);
    }
    if output.len() != 32 {
        return Err(ShellError::policy("invalid sha256 digest"));
    }
    Ok(output)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn is_executable_file(path: &Path) -> bool {
    match std::fs::metadata(path) {
        Ok(metadata) => metadata.is_file() && (metadata.mode() & 0o111) != 0,
        Err(_) => false,
    }
}

fn validate_target(raw: &str) -> Result<PathBuf, ShellError> {
    if raw.is_empty() {
        return Err(ShellError::policy("empty path"));
    }
    if raw.contains('\0') {
        return Err(ShellError::policy("NUL byte in path"));
    }
    Ok(PathBuf::from(raw))
}

fn looks_like_path(text: &str) -> bool {
    text.contains('/') || Path::new(text).exists()
}

fn is_valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {
            chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        }
        _ => false,
    }
}

fn contains_command_substitution(word: &str) -> bool {
    let bytes = word.as_bytes();
    let mut index = 0usize;
    while let Some(byte) = bytes.get(index) {
        if *byte == b'$'
            && bytes.get(index + 1) == Some(&b'(')
            && bytes.get(index + 2) != Some(&b'(')
        {
            return true;
        }
        index += 1;
    }
    false
}

fn contains_parameter_modifier(word: &str) -> bool {
    let chars: Vec<char> = word.chars().collect();
    let mut index = 0usize;
    while let Some(current) = chars.get(index) {
        if *current == '$' && chars.get(index + 1) == Some(&'{') {
            let mut depth = 1usize;
            let mut end = index + 2;
            while let Some(ch) = chars.get(end) {
                match ch {
                    '{' => depth += 1,
                    '}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                end += 1;
            }
            if chars.get(end) != Some(&'}') {
                return true;
            }
            let inner: String = chars
                .get(index + 2..end)
                .map(|items| items.iter().collect())
                .unwrap_or_default();
            if !is_simple_parameter(&inner) {
                return true;
            }
            index = end + 1;
            continue;
        }
        index += 1;
    }
    false
}

fn is_simple_parameter(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_digit() => chars.next().is_none(),
        Some(first) if first == '?' || first == '!' => chars.next().is_none(),
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {
            chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        }
        _ => false,
    }
}
