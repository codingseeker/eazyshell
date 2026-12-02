#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::io::Write;
use std::process::{Command, Stdio};

fn must<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => unreachable!("unexpected test failure: {}", error),
    }
}

fn run_shell(input: &str) -> String {
    let mut child = must(
        Command::new(env!("CARGO_BIN_EXE_eazyshell"))
            .env("EAZYSHELL_PROFILE", "permissive")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn(),
    );

    let Some(stdin) = child.stdin.as_mut() else {
        unreachable!();
    };
    must(stdin.write_all(input.as_bytes()));

    let output = must(child.wait_with_output());
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn shell_exit_code(input: &str) -> i32 {
    let mut child = must(
        Command::new(env!("CARGO_BIN_EXE_eazyshell"))
            .env("EAZYSHELL_PROFILE", "permissive")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn(),
    );

    let Some(stdin) = child.stdin.as_mut() else {
        unreachable!();
    };
    must(stdin.write_all(input.as_bytes()));

    must(child.wait()).code().unwrap_or(-1)
}

#[test]
fn reports_prompt_and_echo_output() {
    let out = run_shell("echo hello\nexit\n");
    assert!(out.contains("hello"), "output was: {:?}", out);
}

#[test]
fn echo_dash_n_suppresses_newline() {
    let out = run_shell("echo -n ab; echo cd\nexit\n");
    assert!(out.contains("abcd"), "output was: {:?}", out);
}

#[test]
fn external_commands_run() {
    let out = run_shell("/bin/echo external-ok\nexit\n");
    assert!(out.contains("external-ok"), "output was: {:?}", out);
}

#[test]
fn command_not_found_reports_error_but_keeps_going() {
    let out = run_shell("definitely_not_a_real_command_xyz\necho after\nexit\n");
    assert!(out.contains("after"), "output was: {:?}", out);
}

#[test]
fn lexer_error_keeps_shell_alive() {
    let out = run_shell("echo \"unclosed\necho after-error\nexit\n");
    assert!(out.contains("after-error"), "output was: {:?}", out);
}

#[test]
fn and_or_operator_short_circuits() {
    let out = run_shell(
        "/bin/true && echo yes\n/bin/false && echo nope\n/bin/false || echo fallback\nexit\n",
    );
    assert!(out.contains("yes"), "output was: {:?}", out);
    assert!(!out.contains("nope"), "output was: {:?}", out);
    assert!(out.contains("fallback"), "output was: {:?}", out);
}

#[test]
fn semicolon_runs_in_sequence() {
    let out = run_shell("echo one; echo two; echo three\nexit\n");
    assert!(out.contains("one"), "output was: {:?}", out);
    assert!(out.contains("two"), "output was: {:?}", out);
    assert!(out.contains("three"), "output was: {:?}", out);
}

#[test]
fn export_and_parameter_expansion() {
    let out = run_shell("export GREETING=hi\necho $GREETING world\nexit\n");
    assert!(out.contains("hi world"), "output was: {:?}", out);
}

#[test]
fn pipe_connects_commands() {
    let out = run_shell("/bin/echo piped | /bin/cat\nexit\n");
    assert!(out.contains("piped"), "output was: {:?}", out);
}

#[test]
fn multi_stage_pipeline() {
    let out = run_shell("/bin/printf 'b\\na\\nc\\n' | /bin/sort | /bin/cat\nexit\n");
    assert!(out.contains("a"), "output was: {:?}", out);
    assert!(out.contains("b"), "output was: {:?}", out);
    assert!(out.contains("c"), "output was: {:?}", out);
}

#[test]
fn exit_sets_last_status() {
    let out = run_shell("/bin/false\necho $?\nexit\n");
    assert!(out.contains("1"), "output was: {:?}", out);
}

#[test]
fn output_redirection_to_file() {
    let dir = std::env::temp_dir().join(format!("eazyshell_out_test_{}", std::process::id()));
    must(std::fs::create_dir_all(&dir));
    let target = dir.join("out.txt");
    let script = format!("/bin/echo redirected > {}\nexit\n", target.display());
    run_shell(&script);
    let content = must(std::fs::read_to_string(&target));
    assert!(content.contains("redirected"), "file was: {:?}", content);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn append_redirection() {
    let dir = std::env::temp_dir().join(format!("eazyshell_append_test_{}", std::process::id()));
    must(std::fs::create_dir_all(&dir));
    let target = dir.join("append.txt");
    let script = format!(
        "/bin/echo one >> {}\n/bin/echo two >> {}\nexit\n",
        target.display(),
        target.display()
    );
    run_shell(&script);
    let content = must(std::fs::read_to_string(&target));
    assert!(content.contains("one"), "file was: {:?}", content);
    assert!(content.contains("two"), "file was: {:?}", content);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn input_redirection_from_file() {
    let dir = std::env::temp_dir().join(format!("eazyshell_in_test_{}", std::process::id()));
    must(std::fs::create_dir_all(&dir));
    let target = dir.join("in.txt");
    must(std::fs::write(&target, "from-file\n"));
    let out = run_shell(&format!("/bin/cat < {}\nexit\n", target.display()));
    assert!(out.contains("from-file"), "output was: {:?}", out);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn heredoc_feeds_stdin() {
    let out = run_shell("/bin/cat << EOF\nline one\nline two\nEOF\nexit\n");
    assert!(out.contains("line one"), "output was: {:?}", out);
    assert!(out.contains("line two"), "output was: {:?}", out);
}

#[test]
fn heredoc_on_first_pipeline_command_feeds_stdin() {
    let out = run_shell("/bin/cat << EOF | /bin/tr a-z A-Z\nhello world\nEOF\nexit\n");
    assert!(out.contains("HELLO WORLD"), "output was: {:?}", out);
}

#[test]
fn heredoc_on_non_first_pipeline_command_is_rejected() {
    use std::process::Stdio;
    let mut child = must(
        Command::new(env!("CARGO_BIN_EXE_eazyshell"))
            .env("EAZYSHELL_PROFILE", "permissive")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn(),
    );
    let Some(stdin) = child.stdin.as_mut() else {
        unreachable!();
    };
    must(stdin.write_all(b"/bin/echo hi | /bin/cat << EOF\nbody\nEOF\nexit\n"));
    let output = must(child.wait_with_output());
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        err.contains("heredoc on non-first pipeline command is not supported"),
        "stderr was: {:?}",
        err
    );
}

#[test]
fn arithmetic_expansion() {
    let out = run_shell("echo $(( 6 * 7 ))\nexit\n");
    assert!(out.contains("42"), "output was: {:?}", out);
}

#[test]
fn brace_expansion() {
    let out = run_shell("echo file{A,B,C}.txt\nexit\n");
    assert!(out.contains("fileA.txt"), "output was: {:?}", out);
    assert!(out.contains("fileB.txt"), "output was: {:?}", out);
    assert!(out.contains("fileC.txt"), "output was: {:?}", out);
}

#[test]
fn word_splitting_on_unquoted_variable() {
    let out = run_shell("export PAIR='alpha beta'\necho $PAIR\nexit\n");
    assert!(out.contains("alpha beta"), "output was: {:?}", out);
}

#[test]
fn quoted_variable_keeps_spaces() {
    let out = run_shell("export SPACED='x y'\necho \"$SPACED\"\nexit\n");
    assert!(out.contains("x y"), "output was: {:?}", out);
}

#[test]
fn glob_matches_files() {
    let dir = std::env::temp_dir().join(format!("eazyshell_glob_test_{}", std::process::id()));
    must(std::fs::create_dir_all(&dir));
    must(std::fs::write(dir.join("globA.txt"), "x"));
    must(std::fs::write(dir.join("globB.txt"), "x"));
    let script = format!("/bin/echo {}/glob*.txt\nexit\n", dir.display());
    let out = run_shell(&script);
    assert!(out.contains("globA.txt"), "output was: {:?}", out);
    assert!(out.contains("globB.txt"), "output was: {:?}", out);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn if_then_else_runs_taken_branch() {
    let out = run_shell(
        "if /bin/true; then echo IFYES; else echo IFNO; fi\nif /bin/false; then echo Y2; else echo E2; fi\nexit\n",
    );
    assert!(out.contains("IFYES"), "output was: {:?}", out);
    assert!(out.contains("E2"), "output was: {:?}", out);
    assert!(!out.contains("IFNO"), "output was: {:?}", out);
    assert!(!out.contains("Y2"), "output was: {:?}", out);
}

#[test]
fn if_elif_chain() {
    let out = run_shell(
        "if /bin/false; then echo A; elif /bin/true; then echo ELIFOK; else echo B; fi\nexit\n",
    );
    assert!(out.contains("ELIFOK"), "output was: {:?}", out);
    assert!(!out.contains("A"), "output was: {:?}", out);
}

#[test]
fn while_loop_with_break() {
    let out = run_shell("i=0; while [ $i -lt 3 ]; do echo WH=$i; i=$((i+1)); done\nexit\n");
    assert!(out.contains("WH=0"), "output was: {:?}", out);
    assert!(out.contains("WH=1"), "output was: {:?}", out);
    assert!(out.contains("WH=2"), "output was: {:?}", out);
}

#[test]
fn for_loop_iterates_wordlist() {
    let out = run_shell("for v in alpha beta gamma; do echo LOOP=$v; done\nexit\n");
    assert!(out.contains("LOOP=alpha"), "output was: {:?}", out);
    assert!(out.contains("LOOP=beta"), "output was: {:?}", out);
    assert!(out.contains("LOOP=gamma"), "output was: {:?}", out);
}

#[test]
fn command_substitution_captures_output() {
    let out = run_shell("echo SUB $(/bin/echo captured)\nexit\n");
    assert!(out.contains("captured"), "output was: {:?}", out);
}

#[test]
fn command_substitution_inline_concatenation() {
    let out = run_shell("echo pre$(/bin/echo mid)post\nexit\n");
    assert!(out.contains("premidpost"), "output was: {:?}", out);
}

#[test]
fn command_substitution_leading_inline_suffix() {
    let out = run_shell("echo $(/bin/echo hi)-world\nexit\n");
    assert!(out.contains("hi-world"), "output was: {:?}", out);
}

#[test]
fn command_substitution_leading_inline_with_variable() {
    let out = run_shell("g=hello; echo $(echo $g)-world\nexit\n");
    assert!(out.contains("hello-world"), "output was: {:?}", out);
}

#[test]
fn arithmetic_inline_suffix() {
    let out = run_shell("echo val$((2+3))x\nexit\n");
    assert!(out.contains("val5x"), "output was: {:?}", out);
}

#[test]
fn nested_command_substitution() {
    let out = run_shell("echo N $(echo OUT $(echo IN))\nexit\n");
    assert!(out.contains("IN"), "output was: {:?}", out);
    assert!(out.contains("OUT"), "output was: {:?}", out);
}

#[test]
fn background_job_sets_bang_and_shows_in_jobs() {
    let out = run_shell("/bin/sleep 1 &\necho BGPID=$!\njobs\nfg\necho after-fg\nexit\n");
    let pid_line = out.lines().find(|line| line.starts_with("BGPID="));
    assert!(
        pid_line.is_some_and(|line| {
            let pid_str = line.trim_start_matches("BGPID=");
            !pid_str.is_empty() && pid_str.chars().all(|c| c.is_ascii_digit())
        }),
        "missing numeric BGPID in output: {:?}",
        out
    );
    assert!(out.contains("[1]"), "output was: {:?}", out);
    assert!(out.contains("after-fg"), "output was: {:?}", out);
}

#[test]
fn background_only_last_segment() {
    let out = run_shell("echo bgstart; /bin/sleep 1 &\necho bgend\nexit\n");
    assert!(out.contains("bgstart"), "output was: {:?}", out);
    assert!(out.contains("bgend"), "output was: {:?}", out);
}

#[test]
fn double_quoted_argument_keeps_spaces() {
    let out = run_shell("echo \"hello world\"\nexit\n");
    assert!(out.contains("hello world"), "output was: {:?}", out);
}

#[test]
fn double_quoted_assignment_value() {
    let out = run_shell("x=\"a b c\"; echo X=$x\nexit\n");
    assert!(out.contains("X=a b c"), "output was: {:?}", out);
}

#[test]
fn unquoted_assignment_initializes_variable() {
    let out = run_shell("x=initial; echo X=$x\nexit\n");
    assert!(out.contains("X=initial"), "output was: {:?}", out);
}

#[test]
fn command_substitution_with_quoted_inner_word() {
    let out = run_shell("echo $(/bin/echo \"a b c\")\nexit\n");
    assert!(out.contains("a b c"), "output was: {:?}", out);
}

#[test]
fn command_substitution_inline_preserves_inner_spaces() {
    let out = run_shell("echo P=$(/bin/echo \"x y z\")Q\nexit\n");
    assert!(out.contains("P=x y zQ"), "output was: {:?}", out);
}

#[test]
fn command_substitution_uses_shell_variables() {
    let out = run_shell("g=hello; echo $(echo $g)-world\nexit\n");
    assert!(out.contains("hello-world"), "output was: {:?}", out);
}

#[test]
fn command_substitution_empty_concatenates() {
    let out = run_shell("echo A$()B\nexit\n");
    assert!(out.contains("AB"), "output was: {:?}", out);
}

#[test]
fn command_substitution_with_arithmetic() {
    let out = run_shell("echo N=$(echo $((3+4)))M\nexit\n");
    assert!(out.contains("N=7M"), "output was: {:?}", out);
}

#[test]
fn command_substitution_in_double_quotes() {
    let out = run_shell("echo \"$(/bin/echo inside)\"\nexit\n");
    assert!(out.contains("inside"), "output was: {:?}", out);
}

#[test]
fn cd_and_pwd_builtins() {
    let out = run_shell("cd /tmp; pwd\nexit\n");
    assert!(out.contains("/tmp"), "output was: {:?}", out);
}

#[test]
fn last_status_special_variable() {
    let out = run_shell("/bin/false; echo STATUS=$?\nexit\n");
    assert!(out.contains("STATUS=1"), "output was: {:?}", out);
}

#[test]
fn if_without_else_continues() {
    let out = run_shell("if /bin/true; then echo TAKEN; fi; echo DONE\nexit\n");
    assert!(out.contains("TAKEN"), "output was: {:?}", out);
    assert!(out.contains("DONE"), "output was: {:?}", out);
}

#[test]
fn elif_chain_with_else() {
    let out = run_shell(
        "x=5; if [ $x -eq 9 ]; then echo NINE; elif [ $x -eq 5 ]; then echo FIVE; else echo OTHER; fi\nexit\n",
    );
    assert!(out.contains("FIVE"), "output was: {:?}", out);
    assert!(!out.contains("NINE"), "output was: {:?}", out);
    assert!(!out.contains("OTHER"), "output was: {:?}", out);
}

#[test]
fn nested_loop_with_conditional() {
    let out = run_shell("for i in 1 2 3; do if [ $i -ne 2 ]; then echo N$i; fi; done\nexit\n");
    assert!(out.contains("N1"), "output was: {:?}", out);
    assert!(out.contains("N3"), "output was: {:?}", out);
    assert!(!out.contains("N2"), "output was: {:?}", out);
}

#[test]
fn while_false_runs_zero_times() {
    let out = run_shell("i=0; while [ $i -gt 5 ]; do echo NO; done; echo AFTER\nexit\n");
    assert!(!out.contains("NO"), "output was: {:?}", out);
    assert!(out.contains("AFTER"), "output was: {:?}", out);
}

#[test]
fn group_command_runs_in_current_shell() {
    let out = run_shell("( echo grouped-in )\nexit\n");
    assert!(out.contains("grouped-in"), "output was: {:?}", out);
}

#[test]
fn background_command_with_assignment() {
    let out = run_shell("M=bgval /bin/echo bg-ran &\necho after\nexit\n");
    assert!(out.contains("after"), "output was: {:?}", out);
}

#[test]
fn double_quoted_variable_keeps_single_field() {
    let out = run_shell("v=\"a b\"; echo \"[$v]\"\nexit\n");
    assert!(out.contains("[a b]"), "output was: {:?}", out);
}

#[test]
fn empty_argv_pipeline_does_not_panic() {
    let out = run_shell("VAR=x | $UNDEFINED_NONE\necho shell-alive\nexit\n");
    assert!(!out.contains("panicked"), "output was: {:?}", out);
    assert!(out.contains("shell-alive"), "output was: {:?}", out);
}

#[test]
fn empty_var_in_pipeline_does_not_panic() {
    let out = run_shell("echo a | $UNSET_VAR | echo c\necho alive\nexit\n");
    assert!(!out.contains("panicked"), "output was: {:?}", out);
    assert!(out.contains("alive"), "output was: {:?}", out);
}

#[test]
fn undefined_var_background_does_not_panic() {
    let out = run_shell("$UNDEF_BG &\necho bg-alive\nexit\n");
    assert!(!out.contains("panicked"), "output was: {:?}", out);
    assert!(out.contains("bg-alive"), "output was: {:?}", out);
}

#[test]
fn undefined_var_alone_is_graceful() {
    let out = run_shell("echo $UNSET_SOLO\necho still-here\nexit\n");
    assert!(!out.contains("panicked"), "output was: {:?}", out);
    assert!(out.contains("still-here"), "output was: {:?}", out);
}

#[test]
fn bracket_test_command_name_not_mangled_by_glob() {
    let out = run_shell("[ 0 -eq 1 ]; echo rc=$?\nexit\n");
    assert!(!out.contains("failed to launch"), "output was: {:?}", out);
    assert!(out.contains("rc=1"), "output was: {:?}", out);
}

#[test]
fn bracket_test_conditionals_in_loop() {
    let out = run_shell("i=0; while [ $i -lt 3 ]; do echo IT=$i; i=$((i+1)); done\nexit\n");
    assert!(out.contains("IT=0"), "output was: {:?}", out);
    assert!(out.contains("IT=1"), "output was: {:?}", out);
    assert!(out.contains("IT=2"), "output was: {:?}", out);
    assert!(!out.contains("failed to launch"), "output was: {:?}", out);
}

#[test]
fn exit_code_with_argument_is_propagated() {
    assert_eq!(shell_exit_code("exit 3\n"), 3);
    assert_eq!(shell_exit_code("exit 0\n"), 0);
}

#[test]
fn exit_code_reflects_last_status() {
    assert_eq!(shell_exit_code("/bin/false\nexit $?\n"), 1);
    assert_eq!(shell_exit_code("/bin/true\nexit $?\n"), 0);
    assert_eq!(shell_exit_code("/bin/false\n exit\n"), 1);
}

#[test]
fn completed_background_job_is_reaped_and_listed() {
    let out = run_shell("/bin/true &\n/bin/sleep 0.3\njobs\nexit\n");
    assert!(out.contains("[1]"), "output was: {:?}", out);
    assert!(out.contains("Done"), "output was: {:?}", out);
    assert!(!out.contains("Running"), "output was: {:?}", out);
}

#[test]
fn fg_with_no_jobs_errors_gracefully() {
    let out = run_shell("fg\necho fg-rc=$?\nexit\n");
    assert!(out.contains("fg-rc=1"), "output was: {:?}", out);
    assert!(!out.contains("panicked"), "output was: {:?}", out);
}

#[test]
fn background_job_with_failed_command_is_reaped() {
    let out = run_shell("/bin/false &\n/bin/sleep 0.3\njobs\nexit\n");
    assert!(out.contains("Done(1)"), "output was: {:?}", out);
}

fn run_strict_shell(input: &str) -> std::process::Output {
    let mut child = must(
        Command::new(env!("CARGO_BIN_EXE_eazyshell"))
            .env_remove("EAZYSHELL_PROFILE")
            .env_remove("EAZYSHELL_POLICY")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn(),
    );

    let Some(stdin) = child.stdin.as_mut() else {
        unreachable!();
    };
    must(stdin.write_all(input.as_bytes()));
    must(child.wait_with_output())
}

#[test]
fn strict_profile_blocks_milestone_1_attack_vectors() {
    let dir = std::env::temp_dir().join(format!("eazyshell_strict_short_{}", std::process::id()));
    must(std::fs::create_dir_all(&dir));
    let target = dir.join("short_cmd.txt");
    let script = format!(
        concat!(
            "echo \"$(bash 1>&2)\"\n",
            "/usr/bin/p?ng\n",
            "cat$u /etc$u/passwd$u\n",
            "echo ${{PATH:0:1}}\n",
            "> {}\n",
            "PATH=/tmp /bin/echo nope\n",
            "exit\n",
        ),
        target.display()
    );
    let output = run_strict_shell(&script);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains("nope"), "stdout was: {:?}", stdout);
    assert!(
        stderr.contains("shell: policy:"),
        "stderr was: {:?}",
        stderr
    );
    assert!(!target.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unknown_profile_fails_closed_at_startup() {
    let output = must(
        Command::new(env!("CARGO_BIN_EXE_eazyshell"))
            .env("EAZYSHELL_PROFILE", "unknown")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unknown profile"),
        "stderr was: {:?}",
        stderr
    );
}

static PROBE_COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);
static PROBE_BIN: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

fn probe_binary() -> &'static std::path::Path {
    PROBE_BIN.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("eazyshell_probe_dir_{}", std::process::id()));
        must(std::fs::create_dir_all(&dir));
        let src_path = dir.join("probe.rs");
        let bin_path = dir.join("probe");
        let source = r#"
use std::env;
use std::fs::File;
use std::io::Write;
use std::net::{TcpStream, UdpSocket};
use std::process::Command;

unsafe extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn getppid() -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
}

fn main() {
    let mut args = env::args();
    let _ = args.next();
    let Some(mode) = args.next() else {
        std::process::exit(2);
    };
    match mode.as_str() {
        "spawn-sh" => match Command::new("/bin/sh").arg("-c").arg("echo PWNED").status() {
            Ok(st) => std::process::exit(st.code().unwrap_or(1)),
            Err(_) => std::process::exit(42),
        },
        "write-file" => {
            let Some(path) = args.next() else {
                std::process::exit(2);
            };
            match File::create(&path) {
                Ok(mut f) => {
                    let _ = f.write_all(b"ok\n");
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("write-err:{:?}", e.kind());
                    std::process::exit(43);
                }
            }
        }
        "tcp-connect" => match TcpStream::connect("127.0.0.1:9") {
            Ok(_) => std::process::exit(0),
            Err(e) => {
                eprintln!("tcp-err:{:?}", e.kind());
                std::process::exit(44);
            }
        },
        "tcp6-connect" => match TcpStream::connect("[::1]:9") {
            Ok(_) => std::process::exit(0),
            Err(e) => {
                eprintln!("tcp6-err:{:?}", e.kind());
                std::process::exit(47);
            }
        },
        "udp-socket" => match UdpSocket::bind("127.0.0.1:0") {
            Ok(_) => std::process::exit(0),
            Err(e) => {
                eprintln!("udp-err:{:?}", e.kind());
                std::process::exit(45);
            }
        },
        "udp6-socket" => match UdpSocket::bind("[::1]:0") {
            Ok(_) => std::process::exit(0),
            Err(e) => {
                eprintln!("udp6-err:{:?}", e.kind());
                std::process::exit(48);
            }
        },
        "raw-socket" => {
            let fd = unsafe { socket(2, 3, 1) };
            if fd >= 0 {
                std::process::exit(0);
            }
            std::process::exit(46);
        }
        "kill-parent" => {
            let ppid = unsafe { getppid() };
            let rc = unsafe { kill(ppid, 15) };
            if rc == 0 {
                println!("KILLED_PARENT");
                std::process::exit(0);
            }
            eprintln!("kill-err");
            std::process::exit(42);
        }
        "status-check" => {
            let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
            for line in status.lines() {
                if line.starts_with("NoNewPrivs:")
                    || line.starts_with("CapInh:")
                    || line.starts_with("CapPrm:")
                    || line.starts_with("CapEff:")
                    || line.starts_with("CapAmb:")
                {
                    println!("{}", line);
                }
            }
            std::process::exit(0);
        }
        "fd-check" => {
            let Some(fd_str) = args.next() else {
                std::process::exit(2);
            };
            let fd: i32 = fd_str.parse().unwrap_or(-1);
            let res = unsafe { fcntl(fd, 1) };
            if res == -1 {
                println!("FD_CLOSED");
                std::process::exit(0);
            }
            println!("FD_OPEN:{}", res);
            std::process::exit(49);
        }
        _ => std::process::exit(3),
    }
}
"#;
        must(std::fs::write(&src_path, source));
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let status = must(
            Command::new(rustc)
                .arg("--edition")
                .arg("2024")
                .arg("-O")
                .arg("-o")
                .arg(&bin_path)
                .arg(&src_path)
                .status(),
        );
        assert!(status.success(), "failed to compile probe binary");
        bin_path
    })
}

fn run_with_policy_toml(toml: &str, script: &str) -> std::process::Output {
    let id = PROBE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let policy_path = std::env::temp_dir().join(format!(
        "eazyshell_policy_{}_{}.toml",
        std::process::id(),
        id
    ));
    must(std::fs::write(&policy_path, toml));
    let mut child = must(
        Command::new(env!("CARGO_BIN_EXE_eazyshell"))
            .env("EAZYSHELL_POLICY", &policy_path)
            .env_remove("EAZYSHELL_PROFILE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn(),
    );
    let Some(stdin) = child.stdin.as_mut() else {
        unreachable!();
    };
    must(stdin.write_all(script.as_bytes()));
    let output = must(child.wait_with_output());
    let _ = std::fs::remove_file(&policy_path);
    output
}

#[test]
fn sandbox_blocks_gtfobins_sh_spawn() {
    let probe = probe_binary();
    let toml = format!(
        r#"
name = "gtfobins-test"

[[exec.allow]]
path = "{}"
check_paths = false

[sandbox]
enabled = true
strict_landlock = true
allow_exec_child = false
"#,
        probe.display()
    );
    let script = format!("{} spawn-sh\necho RC=$?\nexit\n", probe.display());
    let output = run_with_policy_toml(&toml, &script);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains("PWNED"), "stdout was: {:?}", stdout);
    assert!(
        stdout.contains("RC="),
        "sandboxed probe did not run: stdout={:?} stderr={:?}",
        stdout,
        stderr
    );
    assert!(
        !stdout.contains("RC=0"),
        "stdout was: {:?} stderr={:?}",
        stdout,
        stderr
    );

    if let Ok(find_path) = std::fs::canonicalize("/usr/bin/find") {
        let find_toml = format!(
            r#"
name = "find-gtfobins"

[[exec.allow]]
path = "{}"
check_paths = false

[paths]
allow_all_reads = true

[sandbox]
enabled = true
strict_landlock = true
allow_exec_child = false
"#,
            find_path.display()
        );
        let find_script = format!(
            "{} /tmp -maxdepth 0 -exec /bin/sh -c \"echo PWNED\" \\;\necho RC=$?\nexit\n",
            find_path.display()
        );
        let find_out = run_with_policy_toml(&find_toml, &find_script);
        let find_stdout = String::from_utf8_lossy(&find_out.stdout);
        assert!(
            !find_stdout.contains("PWNED"),
            "find spawned /bin/sh: {:?}",
            find_stdout
        );
        assert!(
            find_stdout.contains("RC="),
            "find did not run: stdout={:?} stderr={:?}",
            find_stdout,
            String::from_utf8_lossy(&find_out.stderr)
        );
        assert!(
            !find_stdout.contains("RC=0"),
            "stdout was: {:?}",
            find_stdout
        );
    }
}

#[test]
fn sandbox_blocks_signals_to_processes_outside_the_domain() {
    let probe = probe_binary();
    let toml = format!(
        r#"
name = "signal-scope"

[[exec.allow]]
path = "{}"
check_paths = false

[sandbox]
enabled = true
strict_landlock = true
require_landlock_scope = true
allow_network = false
"#,
        probe.display()
    );
    let script = format!(
        "{} kill-parent\necho RC=$?\necho STILL_ALIVE\nexit\n",
        probe.display()
    );
    let output = run_with_policy_toml(&toml, &script);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("landlock scope setup failed") || stderr.contains("landlock create failed") {
        return;
    }
    assert!(
        !stdout.contains("KILLED_PARENT"),
        "sandboxed child signalled its parent: stdout={:?} stderr={:?}",
        stdout,
        stderr
    );
    assert!(
        stdout.contains("RC=42"),
        "signal was not denied with EPERM: stdout={:?} stderr={:?}",
        stdout,
        stderr
    );
    assert!(
        stdout.contains("STILL_ALIVE"),
        "parent shell did not survive: stdout={:?} stderr={:?}",
        stdout,
        stderr
    );
}

#[test]
fn sandbox_landlock_denies_unauthorized_filesystem_writes() {
    let probe = probe_binary();
    let base = std::env::temp_dir().join(format!("eazyshell_ll_write_{}", std::process::id()));
    let allowed = base.join("allowed");
    let forbidden = base.join("forbidden");
    must(std::fs::create_dir_all(&allowed));
    must(std::fs::create_dir_all(&forbidden));
    let allowed_canon = must(std::fs::canonicalize(&allowed));
    let ok_file = allowed_canon.join("ok.txt");
    let bad_file = forbidden.join("denied.txt");
    let _ = std::fs::remove_file(&ok_file);
    let _ = std::fs::remove_file(&bad_file);

    let toml = format!(
        r#"
name = "landlock-write"

[[exec.allow]]
path = "{}"
check_paths = false

[paths]
allow_all_reads = true
allow_all_writes = false
write_prefixes = ["{}"]

[sandbox]
enabled = true
strict_landlock = true
"#,
        probe.display(),
        allowed_canon.display()
    );

    let script = format!(
        "{} write-file {}\necho OKRC=$?\n{} write-file {}\necho BADRC=$?\nexit\n",
        probe.display(),
        ok_file.display(),
        probe.display(),
        bad_file.display()
    );
    let output = run_with_policy_toml(&toml, &script);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.contains("OKRC=0"),
        "allowed write failed: stdout={:?} stderr={:?}",
        stdout,
        stderr
    );
    assert!(
        stdout.contains("BADRC=43"),
        "forbidden write not denied: stdout={:?} stderr={:?}",
        stdout,
        stderr
    );
    assert!(
        stderr.contains("PermissionDenied"),
        "stderr was: {:?}",
        stderr
    );
    assert!(ok_file.exists());
    assert!(!bad_file.exists());

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn sandbox_denies_tcp_udp_raw_sockets_and_surfaces_sigsys() {
    let probe = probe_binary();
    let toml = format!(
        r#"
name = "net-deny"

[[exec.allow]]
path = "{}"
check_paths = false

[sandbox]
enabled = true
strict_landlock = true
allow_network = false
allow_raw_sockets = false
"#,
        probe.display()
    );

    for mode in ["tcp-connect", "udp-socket", "raw-socket"] {
        let script = format!("{} {}\necho RC=$?\nexit\n", probe.display(), mode);
        let output = run_with_policy_toml(&toml, &script);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let expected_sigsys = format!("RC={}", 128 + 31);
        assert!(
            stdout.contains(&expected_sigsys),
            "mode {} did not exit with SIGSYS (159): stdout={:?} stderr={:?}",
            mode,
            stdout,
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn sandbox_rejects_shebang_in_strict_and_allows_in_permissive() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("eazyshell_shebang_{}", std::process::id()));
    must(std::fs::create_dir_all(&dir));
    let script_path = dir.join("hello.sh");
    must(std::fs::write(&script_path, "#!/bin/sh\necho SHEBANG_OK\n"));
    let mut perms = must(std::fs::metadata(&script_path)).permissions();
    perms.set_mode(0o755);
    must(std::fs::set_permissions(&script_path, perms));

    let strict_toml = format!(
        r#"
name = "strict-shebang"

[[exec.allow]]
path = "{}"
check_paths = false

[sandbox]
enabled = true
strict_landlock = true
allow_shebang = false
"#,
        script_path.display()
    );
    let strict_out =
        run_with_policy_toml(&strict_toml, &format!("{}\nexit\n", script_path.display()));
    let strict_stdout = String::from_utf8_lossy(&strict_out.stdout);
    let strict_stderr = String::from_utf8_lossy(&strict_out.stderr);
    assert!(!strict_stdout.contains("SHEBANG_OK"));
    assert!(
        strict_stderr.contains("shebang script"),
        "stderr was: {:?}",
        strict_stderr
    );

    let perm_toml = r#"
name = "permissive-shebang"

[exec]
allow_all = true

[paths]
allow_all_reads = true
allow_all_writes = true

[sandbox]
enabled = true
strict_landlock = false
allow_shebang = true
allow_exec_child = true
"#;
    let perm_out = run_with_policy_toml(perm_toml, &format!("{}\nexit\n", script_path.display()));
    let perm_stdout = String::from_utf8_lossy(&perm_out.stdout);
    assert!(
        perm_stdout.contains("SHEBANG_OK"),
        "permissive shebang failed: stdout={:?} stderr={:?}",
        perm_stdout,
        String::from_utf8_lossy(&perm_out.stderr)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sandbox_degrades_gracefully_in_best_effort_profile() {
    let toml = r#"
name = "best-effort"

[exec]
allow_all = true

[paths]
allow_all_reads = true
allow_all_writes = true

[sandbox]
enabled = true
strict_landlock = false
require_landlock_net = false
require_landlock_scope = false
allow_exec_child = true
"#;
    let out = run_with_policy_toml(toml, "/bin/echo best-effort-ok\nexit\n");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("best-effort-ok"),
        "stdout={:?} stderr={:?}",
        stdout,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn sandbox_landlock_v4_denies_tcp_connect_when_supported() {
    let probe = probe_binary();
    let toml = format!(
        r#"
name = "landlock-v4-net"

[[exec.allow]]
path = "{}"
check_paths = false

[sandbox]
enabled = true
enable_landlock = true
enable_seccomp = false
strict_landlock = true
require_landlock_net = true
allow_network = false
"#,
        probe.display()
    );
    let output = run_with_policy_toml(
        &toml,
        &format!("{} tcp-connect\necho RC=$?\nexit\n", probe.display()),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("landlock net setup failed") || stderr.contains("landlock create failed") {
        return;
    }
    assert!(
        stdout.contains("RC=44"),
        "expected TCP connect failure from Landlock v4: stdout={:?} stderr={:?}",
        stdout,
        stderr
    );
    assert!(
        stderr.contains("PermissionDenied"),
        "expected PermissionDenied from Landlock v4: stdout={:?} stderr={:?}",
        stdout,
        stderr
    );
}

#[test]
fn command_substitution_variables_positions_and_multiple() {
    let out = run_shell(concat!(
        "v=alpha\n",
        "echo $(echo $v)\n",
        "$(echo echo) START_OK\n",
        "echo $(echo $v)-lead mid-$(echo $v)-end tail-$(echo $v)\n",
        "a=one; b=two; echo $(echo $a):$(echo $b):$(echo three)\n",
        "exit\n",
    ));
    assert!(out.contains("alpha\n"), "output was: {:?}", out);
    assert!(out.contains("START_OK"), "output was: {:?}", out);
    assert!(
        out.contains("alpha-lead mid-alpha-end tail-alpha"),
        "output was: {:?}",
        out
    );
    assert!(out.contains("one:two:three"), "output was: {:?}", out);
}

#[test]
fn command_substitution_multi_level_nesting_and_variables() {
    let out = run_shell(concat!(
        "x=L3\n",
        "echo $(echo L1 $(echo L2 $(echo $x)))\n",
        "echo $(echo \"a)b\")\n",
        "exit\n",
    ));
    assert!(out.contains("L1 L2 L3"), "output was: {:?}", out);
    assert!(out.contains("a)b"), "output was: {:?}", out);
}

#[test]
fn command_substitution_empty_spaces_and_newlines() {
    let out = run_shell(concat!(
        "echo \"E[$(echo -n \"\")]\"\n",
        "echo \"S[$(echo \"a   b\")]\"\n",
        "echo \"N[$(/bin/printf 'line1\\nline2\\n\\n')]\"\n",
        "echo UNQ=$(/bin/printf 'p\\nq\\n')\n",
        "exit\n",
    ));
    assert!(out.contains("E[]"), "output was: {:?}", out);
    assert!(out.contains("S[a   b]"), "output was: {:?}", out);
    assert!(out.contains("N[line1\nline2]"), "output was: {:?}", out);
    assert!(out.contains("UNQ=p q"), "output was: {:?}", out);
}

#[test]
fn command_substitution_undefined_vars_and_parent_isolation() {
    let out = run_shell(concat!(
        "echo \"U[$(echo $DEFINITELY_UNSET_SUB_VAR)]\"\n",
        "p=outer\n",
        "echo $(p=inner; q=sub; echo $p:$q)\n",
        "echo AFTER=$p:$q\n",
        "echo SUBEXIT=$(echo inside; exit 7; echo never)\n",
        "echo STILL_RUNNING\n",
        "exit\n",
    ));
    assert!(out.contains("U[]"), "output was: {:?}", out);
    assert!(out.contains("inner:sub"), "output was: {:?}", out);
    assert!(out.contains("AFTER=outer:"), "output was: {:?}", out);
    assert!(out.contains("SUBEXIT=inside"), "output was: {:?}", out);
    assert!(!out.contains("never"), "output was: {:?}", out);
    assert!(out.contains("STILL_RUNNING"), "output was: {:?}", out);
}

#[test]
fn command_substitution_edge_cases_and_continuations() {
    let dir = std::env::temp_dir().join(format!("eazyshell_cmdsub_edge_{}", std::process::id()));
    must(std::fs::create_dir_all(&dir));
    let sub_file = dir.join("note.txt");
    must(std::fs::write(&sub_file, "cwd-ok\n"));

    let script = format!(
        concat!(
            "g=hello\n",
            "echo $g-world ${{g}}-world $((1+2))-world\n",
            "echo $g$(echo :there) ${{g}}$(echo :here)\n",
            "echo $(echo \"$(echo \"a)b\")\")\n",
            "echo $(echo {{a,b}})\n",
            "echo \"NL[$(/bin/printf 'line1\\n\\nline2\\n\\n\\n')]\"\n",
            "echo \"ESC[\\$(/bin/echo NOT_RUN)]\" 'SQ[$(/bin/echo NOT_RUN)]'\n",
            "echo IFEXIT=$(if exit 0; then echo BAD_THEN; fi)\n",
            "echo SUBCWD=$(cd {}; /bin/cat note.txt)\n",
            "echo PARENT_RUNNING\n",
            "exit\n",
        ),
        dir.display()
    );
    let out = run_shell(&script);
    assert!(
        out.contains("hello-world hello-world 3-world"),
        "output was: {:?}",
        out
    );
    assert!(
        out.contains("hello:there hello:here"),
        "output was: {:?}",
        out
    );
    assert!(out.contains("a)b"), "output was: {:?}", out);
    assert!(out.contains("a b"), "output was: {:?}", out);
    assert!(out.contains("NL[line1\n\nline2]"), "output was: {:?}", out);
    assert!(
        out.contains("ESC[$(/bin/echo NOT_RUN)] SQ[$(/bin/echo NOT_RUN)]"),
        "output was: {:?}",
        out
    );
    assert!(!out.contains("ESC[NOT_RUN]"), "output was: {:?}", out);
    assert!(!out.contains("SQ[NOT_RUN]"), "output was: {:?}", out);
    assert!(!out.contains("BAD_THEN"), "output was: {:?}", out);
    assert!(out.contains("SUBCWD=cwd-ok"), "output was: {:?}", out);
    assert!(out.contains("PARENT_RUNNING"), "output was: {:?}", out);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sandbox_enforces_no_new_privs_zero_caps_ipv6_block_and_closes_fds() {
    use std::os::unix::io::AsRawFd;
    use std::os::unix::process::CommandExt;

    let probe = probe_binary();
    let status_toml = format!(
        r#"
name = "kernel-status-check"

[[exec.allow]]
path = "{}"
check_paths = false

[paths]
read_prefixes = ["/proc"]

[sandbox]
enabled = true
strict_landlock = true
allow_network = false
allow_raw_sockets = false
drop_caps = true
"#,
        probe.display()
    );
    let status_out = run_with_policy_toml(
        &status_toml,
        &format!("{} status-check\nexit\n", probe.display()),
    );
    let status_stdout = String::from_utf8_lossy(&status_out.stdout);
    assert!(
        status_stdout.contains("NoNewPrivs:\t1"),
        "NoNewPrivs not enabled: stdout={:?} stderr={:?}",
        status_stdout,
        String::from_utf8_lossy(&status_out.stderr)
    );
    for cap in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"] {
        let expected = format!("{}\t0000000000000000", cap);
        assert!(
            status_stdout.contains(&expected),
            "{} not zeroed: stdout={:?}",
            cap,
            status_stdout
        );
    }

    let toml = format!(
        r#"
name = "kernel-hardening-check"

[[exec.allow]]
path = "{}"
check_paths = false

[sandbox]
enabled = true
strict_landlock = true
allow_network = false
allow_raw_sockets = false
drop_caps = true
"#,
        probe.display()
    );
    let denied_status_out =
        run_with_policy_toml(&toml, &format!("{} status-check\nexit\n", probe.display()));
    assert!(
        !String::from_utf8_lossy(&denied_status_out.stdout).contains("NoNewPrivs:"),
        "proc read was unexpectedly allowed without /proc prefix"
    );

    for mode in ["tcp6-connect", "udp6-socket"] {
        let script = format!("{} {}\necho RC=$?\nexit\n", probe.display(), mode);
        let output = run_with_policy_toml(&toml, &script);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let expected_sigsys = format!("RC={}", 128 + 31);
        assert!(
            stdout.contains(&expected_sigsys),
            "mode {} did not exit with SIGSYS (159): stdout={:?} stderr={:?}",
            mode,
            stdout,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let id = PROBE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let policy_path = std::env::temp_dir().join(format!(
        "eazyshell_fd_policy_{}_{}.toml",
        std::process::id(),
        id
    ));
    must(std::fs::write(&policy_path, &toml));
    let leak_file = must(std::fs::File::open("/dev/null"));
    let leak_raw = leak_file.as_raw_fd();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_eazyshell"));
    cmd.env("EAZYSHELL_POLICY", &policy_path)
        .env_remove("EAZYSHELL_PROFILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(leak_raw, 7) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = must(cmd.spawn());
    let Some(stdin) = child.stdin.as_mut() else {
        unreachable!();
    };
    must(stdin.write_all(format!("{} fd-check 7\nexit\n", probe.display()).as_bytes()));
    let fd_out = must(child.wait_with_output());
    let _ = std::fs::remove_file(&policy_path);
    let fd_stdout = String::from_utf8_lossy(&fd_out.stdout);
    assert!(
        fd_stdout.contains("FD_CLOSED"),
        "child inherited fd 7: stdout={:?} stderr={:?}",
        fd_stdout,
        String::from_utf8_lossy(&fd_out.stderr)
    );
}
