#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use sha2::{Digest, Sha256};

use eazyshell::ast::AstNode;
use eazyshell::error::ShellError;
use eazyshell::executor;
use eazyshell::expansion::{expand_cmd_word, expand_word};
use eazyshell::lexer::tokenize;
use eazyshell::parser::parse;
use eazyshell::policy::Policy;
use eazyshell::sandbox::open_validated_binary;
use eazyshell::shell::Shell;

static NEXT_TEMP_ID: AtomicUsize = AtomicUsize::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("eazyshell_{}_{}_{}", label, std::process::id(), id));
        if let Err(error) = fs::create_dir_all(&path) {
            unreachable!("failed to create temp dir: {}", error);
        }
        TempDir { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn must<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => unreachable!("unexpected error: {}", error),
    }
}

fn parse_line(line: &str) -> AstNode {
    let tokens = must(tokenize(line));
    must(parse(&tokens))
}

fn eval_strict(line: &str) -> Result<i32, ShellError> {
    let ast = parse_line(line);
    let mut shell = Shell::new();
    executor::eval(&ast, &mut shell)
}

fn assert_policy_err<T>(result: Result<T, ShellError>, context: &str) {
    match result {
        Err(ShellError::Policy { .. }) => {}
        Err(other) => unreachable!("expected policy error for {}, got {:?}", context, other),
        Ok(_) => unreachable!("expected policy error for {}, got Ok", context),
    }
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for &byte in digest.as_slice() {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

#[test]
fn strict_ast_gate_blocks_command_substitution() {
    let policy = Policy::strict();
    let ast = parse_line("echo \"$(bash 1>&2)\"");
    assert_policy_err(policy.check_ast(&ast), "echo \"$(bash 1>&2)\"");
    assert_policy_err(eval_strict("echo \"$(bash 1>&2)\""), "eval command sub");

    let nested_arith = parse_line("echo $(( $(bash) ))");
    assert_policy_err(
        policy.check_ast(&nested_arith),
        "nested command sub in arith",
    );
}

#[test]
fn strict_ast_gate_blocks_backticks_and_subshells() {
    let policy = Policy::strict();
    assert_policy_err(policy.check_ast(&parse_line("echo `id`")), "backticks");
    assert_policy_err(
        policy.check_ast(&parse_line("( /bin/echo inside )")),
        "subshell group",
    );
    assert_policy_err(eval_strict("( /bin/echo inside )"), "eval subshell group");
}

#[test]
fn strict_ast_gate_blocks_redirections_and_short_command_writes() {
    let policy = Policy::strict();
    let temp = TempDir::new("short_cmd");
    let target = temp.path().join("short-command");
    let line = format!(">{}", target.display());
    assert_policy_err(policy.check_ast(&parse_line(&line)), ">short-command AST");
    assert_policy_err(eval_strict(&line), ">short-command eval");
    assert!(!target.exists());

    assert_policy_err(
        policy.check_ast(&parse_line("/bin/echo x >> /tmp/out.txt")),
        "append redirection",
    );
    assert_policy_err(
        policy.check_ast(&parse_line("/bin/cat < /etc/passwd")),
        "input redirection",
    );
    assert_policy_err(
        policy.check_ast(&parse_line("/bin/cat << EOF")),
        "heredoc redirection",
    );
}

#[test]
fn strict_ast_gate_blocks_loops() {
    let policy = Policy::strict();
    assert_policy_err(
        policy.check_ast(&parse_line("while /bin/true; do /bin/echo x; done")),
        "while loop",
    );
    assert_policy_err(
        policy.check_ast(&parse_line("for x in a b; do /bin/echo $x; done")),
        "for loop",
    );
}

#[test]
fn strict_ast_gate_blocks_parameter_modifiers_such_as_path_slice() {
    let policy = Policy::strict();
    assert_policy_err(
        policy.check_ast(&parse_line("echo ${PATH:0:1}")),
        "${PATH:0:1}",
    );
    assert_policy_err(
        policy.check_ast(&parse_line("echo \"${PATH:0:1}\"")),
        "quoted ${PATH:0:1}",
    );
    assert_policy_err(
        policy.check_ast(&parse_line("echo ${HOME:-/tmp}")),
        "${HOME:-/tmp}",
    );
    assert_policy_err(eval_strict("echo ${PATH:0:1}"), "eval ${PATH:0:1}");

    assert!(policy.check_ast(&parse_line("echo $HOME ${HOME}")).is_ok());
}

#[test]
fn ast_depth_node_argv_and_word_budgets_fail_closed() {
    let toml = r#"
name = "budget"

[ast]
forbid_subshells = false
max_depth = 3
max_nodes = 4
max_argv = 3
max_word_len = 8
"#;
    let policy = must(Policy::from_toml_str(toml));

    assert_policy_err(
        policy.check_ast(&parse_line("((((/bin/echo a))))")),
        "depth budget",
    );
    assert_policy_err(
        policy.check_ast(&parse_line(
            "/bin/echo a; /bin/echo b; /bin/echo c; /bin/echo d",
        )),
        "node budget",
    );
    assert_policy_err(
        policy.check_ast(&parse_line("/bin/echo 1 2 3")),
        "argv budget",
    );
    assert_policy_err(
        policy.check_ast(&parse_line("/bin/echo 123456789")),
        "word len budget",
    );
}

#[test]
fn post_expansion_blocks_glob_obfuscated_executable() {
    assert_policy_err(eval_strict("/usr/bin/p?ng"), "/usr/bin/p?ng eval");

    let shell = Shell::new();
    let expanded_cmd = must(expand_cmd_word("/usr/bin/p?ng", &shell));
    let os_argv: Vec<OsString> = expanded_cmd.iter().map(OsString::from).collect();
    assert_policy_err(
        shell.policy.authorize_os_argv(&os_argv),
        "/usr/bin/p?ng authorize_os_argv",
    );

    let expanded_glob = must(expand_word("/usr/bin/p?ng", &shell));
    let glob_argv: Vec<OsString> = expanded_glob.iter().map(OsString::from).collect();
    assert_policy_err(
        shell.policy.authorize_os_argv(&glob_argv),
        "expanded /usr/bin/p?ng authorize_os_argv",
    );
}

#[test]
fn post_expansion_blocks_uninitialized_var_split_obfuscation() {
    assert_policy_err(
        eval_strict("cat$u /etc$u/passwd$u"),
        "cat$u /etc$u/passwd$u eval",
    );

    let shell = Shell::new();
    let cmd = must(expand_cmd_word("cat$u", &shell));
    let arg = must(expand_word("/etc$u/passwd$u", &shell));
    assert_eq!(cmd, vec!["cat"]);
    assert_eq!(arg, vec!["/etc/passwd"]);

    let os_argv = vec![OsString::from("cat"), OsString::from("/etc/passwd")];
    assert_policy_err(
        shell.policy.authorize_os_argv(&os_argv),
        "cat /etc/passwd canonical gate",
    );
}

#[test]
fn short_command_write_is_blocked_at_post_expansion_gate_when_ast_allows_redirection() {
    let temp = TempDir::new("short_write_post");
    let allowed_dir = temp.path().join("allowed");
    let forbidden_dir = temp.path().join("forbidden");
    must(fs::create_dir_all(&allowed_dir));
    must(fs::create_dir_all(&forbidden_dir));

    let toml = format!(
        r#"
name = "write-gated"

[ast]
forbid_output_redirection = false

[paths]
allow_all_writes = false
write_prefixes = ["{}"]
"#,
        allowed_dir.display()
    );
    let policy = must(Policy::from_toml_str(&toml));
    let mut shell = Shell::with_policy(policy);

    let bad_target = forbidden_dir.join("short-command");
    let bad_line = format!(">{}", bad_target.display());
    assert_policy_err(
        executor::eval(&parse_line(&bad_line), &mut shell),
        "forbidden >short-command post-expansion",
    );
    assert!(!bad_target.exists());

    let ok_target = allowed_dir.join("ok.txt");
    let ok_line = format!(">{}", ok_target.display());
    assert!(executor::eval(&parse_line(&ok_line), &mut shell).is_ok());
    assert!(ok_target.exists());
}

#[test]
fn canonical_allowlist_verifies_sha256_inode_device_and_symlinks() {
    let temp = TempDir::new("canonical_verify");
    let bin_path = temp.path().join("tool");
    let content = b"#!/bin/sh\nexit 0\n";
    must(fs::write(&bin_path, content));
    let mut perms = must(fs::metadata(&bin_path)).permissions();
    perms.set_mode(0o755);
    must(fs::set_permissions(&bin_path, perms));

    let link_path = temp.path().join("tool-link");
    must(symlink(&bin_path, &link_path));

    let canonical = must(fs::canonicalize(&bin_path));
    let meta = must(fs::metadata(&canonical));
    let digest = hex_sha256(content);

    let good_toml = format!(
        r#"
name = "digest-and-inode"

[[exec.allow]]
path = "{}"
sha256 = "{}"
inode = {}
device = {}
"#,
        canonical.display(),
        digest,
        meta.ino(),
        meta.dev()
    );
    let good_policy = must(Policy::from_toml_str(&good_toml));
    let auth = must(good_policy.authorize_os_argv(&[link_path.as_os_str().to_os_string()]));
    assert_eq!(auth.executable(), canonical.as_path());

    let bad_digest_toml = format!(
        r#"
name = "bad-digest"

[[exec.allow]]
path = "{}"
sha256 = "{}"
"#,
        canonical.display(),
        "0".repeat(64)
    );
    let bad_digest_policy = must(Policy::from_toml_str(&bad_digest_toml));
    assert_policy_err(
        bad_digest_policy.authorize_os_argv(&[bin_path.as_os_str().to_os_string()]),
        "sha256 mismatch",
    );

    let bad_inode_toml = format!(
        r#"
name = "bad-inode"

[[exec.allow]]
path = "{}"
inode = {}
device = {}
"#,
        canonical.display(),
        meta.ino().saturating_add(1),
        meta.dev()
    );
    let bad_inode_policy = must(Policy::from_toml_str(&bad_inode_toml));
    assert_policy_err(
        bad_inode_policy.authorize_os_argv(&[bin_path.as_os_str().to_os_string()]),
        "inode mismatch",
    );
}

#[test]
fn clean_env_hygiene_and_spoofing_protection() {
    let policy = Policy::strict();
    let dirty = vec![
        ("PATH".to_string(), "/tmp/evil".to_string()),
        ("LD_PRELOAD".to_string(), "/tmp/evil.so".to_string()),
        ("LD_LIBRARY_PATH".to_string(), "/tmp/lib".to_string()),
        ("GCONV_PATH".to_string(), "/tmp/gconv".to_string()),
        ("BASH_ENV".to_string(), "/tmp/bashenv".to_string()),
        ("IFS".to_string(), "/".to_string()),
        ("EAZYSHELL_PROFILE".to_string(), "permissive".to_string()),
        ("UNTRUSTED".to_string(), "value".to_string()),
        ("HOME".to_string(), "/home/tester".to_string()),
        ("TERM".to_string(), "xterm-256color".to_string()),
    ];
    let clean = policy.sanitize_env(&dirty);
    assert_eq!(
        clean,
        vec![
            (
                "PATH".to_string(),
                "/usr/local/bin:/usr/bin:/bin".to_string()
            ),
            ("HOME".to_string(), "/home/tester".to_string()),
            ("TERM".to_string(), "xterm-256color".to_string()),
        ]
    );

    let mut shell = Shell::new();
    assert_policy_err(shell.set_var("PATH", "/tmp"), "set PATH");
    assert_policy_err(shell.set_var("LD_PRELOAD", "/tmp/x.so"), "set LD_PRELOAD");
    assert_policy_err(shell.set_var("GCONV_PATH", "/tmp"), "set GCONV_PATH");
    assert_policy_err(shell.unset_var("PATH"), "unset PATH");

    assert_policy_err(
        eval_strict("PATH=/tmp /bin/echo hi"),
        "prefix PATH assignment",
    );
    assert_policy_err(
        eval_strict("LD_PRELOAD=/tmp/x.so /bin/echo hi"),
        "prefix LD_PRELOAD assignment",
    );
    assert_policy_err(
        eval_strict("PATH=/tmp /bin/echo hi | /bin/cat"),
        "pipeline prefix PATH assignment",
    );

    assert_policy_err(
        policy.authorize_os_argv(&[
            OsString::from("exec"),
            OsString::from("-a"),
            OsString::from("/bin/echo"),
            OsString::from("/bin/sh"),
        ]),
        "exec -a spoofing",
    );
    assert_policy_err(
        policy.authorize_os_argv(&[
            OsString::from("env"),
            OsString::from("LD_PRELOAD=/tmp/evil.so"),
            OsString::from("/bin/echo"),
        ]),
        "env LD_PRELOAD spoofing",
    );
    assert_policy_err(
        policy.authorize_os_argv(&[
            OsString::from("env"),
            OsString::from("PATH=/tmp"),
            OsString::from("/bin/echo"),
        ]),
        "env PATH spoofing",
    );
}

#[test]
fn strict_allows_safe_allowlisted_commands_and_permissive_allows_control_flow() {
    let mut strict_shell = Shell::new();
    let status = must(executor::eval(
        &parse_line("/bin/echo safe-ok"),
        &mut strict_shell,
    ));
    assert_eq!(status, 0);

    let mut permissive_shell = Shell::with_policy(Policy::permissive());
    let perm_status = must(executor::eval(
        &parse_line("for i in 1 2; do /bin/true; done"),
        &mut permissive_shell,
    ));
    assert_eq!(perm_status, 0);
}

#[test]
fn invalid_toml_policies_fail_closed() {
    assert_policy_err(
        Policy::from_toml_str("unknown_field = true\n"),
        "unknown field",
    );
    assert_policy_err(
        Policy::from_toml_str("[env]\npath = \"relative/bin\"\n"),
        "relative PATH",
    );
    assert_policy_err(
        Policy::from_toml_str("[paths]\nread_prefixes = [\"relative/dir\"]\n"),
        "relative read prefix",
    );
    assert_policy_err(
        Policy::from_toml_str("[[exec.allow]]\npath = \"/bin/echo\"\ninode = 1\n"),
        "inode without device",
    );
    assert_policy_err(
        Policy::from_toml_str("[[exec.allow]]\npath = \"/bin/echo\"\nsha256 = \"abcd\"\n"),
        "short sha256",
    );
}

#[test]
fn open_validated_binary_rejects_symlinks_and_shebangs_and_verifies_fd_digest() {
    let temp = TempDir::new("openat2_verify");
    let bin_path = temp.path().join("elf_stub");
    let content = b"\x7fELFstub-binary-bytes";
    must(fs::write(&bin_path, content));
    let mut perms = must(fs::metadata(&bin_path)).permissions();
    perms.set_mode(0o755);
    must(fs::set_permissions(&bin_path, perms));

    let link_path = temp.path().join("elf_link");
    must(symlink(&bin_path, &link_path));

    let canonical = must(fs::canonicalize(&bin_path));
    let meta = must(fs::metadata(&canonical));
    let digest = hex_sha256(content);

    let toml = format!(
        r#"
name = "fd-verify"

[[exec.allow]]
path = "{}"
sha256 = "{}"
inode = {}
device = {}
"#,
        canonical.display(),
        digest,
        meta.ino(),
        meta.dev()
    );
    let policy = must(Policy::from_toml_str(&toml));
    let authorized = must(policy.authorize_os_argv(&[link_path.as_os_str().to_os_string()]));
    let validated = must(open_validated_binary(&authorized, &policy));
    assert!(!validated.is_shebang);

    let script_path = temp.path().join("script.sh");
    must(fs::write(&script_path, "#!/bin/sh\necho hi\n"));
    let mut script_perms = must(fs::metadata(&script_path)).permissions();
    script_perms.set_mode(0o755);
    must(fs::set_permissions(&script_path, script_perms));
    let canonical_script = must(fs::canonicalize(&script_path));

    let script_toml = format!(
        r#"
name = "no-shebang"

[[exec.allow]]
path = "{}"
"#,
        canonical_script.display()
    );
    let script_policy = must(Policy::from_toml_str(&script_toml));
    let script_auth =
        must(script_policy.authorize_os_argv(&[script_path.as_os_str().to_os_string()]));
    assert_policy_err(
        open_validated_binary(&script_auth, &script_policy),
        "strict shebang rejection",
    );
}

#[test]
fn symlink_write_escape_and_dangling_symlink_are_blocked() {
    let temp = TempDir::new("symlink_write");
    let allowed_dir = temp.path().join("allowed");
    let forbidden_dir = temp.path().join("forbidden");
    must(fs::create_dir_all(&allowed_dir));
    must(fs::create_dir_all(&forbidden_dir));

    let dangling_target = forbidden_dir.join("dangling_pwned");
    let dangling_link = allowed_dir.join("dangling");
    must(symlink(&dangling_target, &dangling_link));

    let existing_target = forbidden_dir.join("existing_pwned");
    must(fs::write(&existing_target, "keep"));
    let existing_link = allowed_dir.join("existing");
    must(symlink(&existing_target, &existing_link));

    let toml = format!(
        r#"
name = "symlink-write-guard"

[ast]
forbid_output_redirection = false

[paths]
allow_all_writes = false
write_prefixes = ["{}"]
"#,
        allowed_dir.display()
    );
    let policy = must(Policy::from_toml_str(&toml));
    let mut shell = Shell::with_policy(policy.clone());

    assert_policy_err(
        policy.authorize_write_target(&dangling_link.display().to_string()),
        "dangling symlink write",
    );
    assert_policy_err(
        executor::eval(
            &parse_line(&format!(">{}", dangling_link.display())),
            &mut shell,
        ),
        "dangling symlink eval write",
    );
    assert!(!dangling_target.exists());

    assert_policy_err(
        policy.authorize_write_target(&existing_link.display().to_string()),
        "existing symlink write escape",
    );
    assert_eq!(must(fs::read_to_string(&existing_target)), "keep");
}
