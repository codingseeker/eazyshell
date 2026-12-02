#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use eazyshell::attest;
use eazyshell::error::ShellError;
use eazyshell::policy::Policy;
use eazyshell::shell::{Shell, eval_line_with_heredocs};

fn main() {
    let args: Vec<OsString> = std::env::args_os().collect();
    let first = args.get(1).and_then(|value| value.to_str());
    match first {
        Some("verify-log") => std::process::exit(verify_log_command(&args)),
        Some("check-policy") => std::process::exit(check_policy_command(&args)),
        Some("dump-profile") => std::process::exit(dump_profile_command(&args)),
        Some("ssh-serve") => std::process::exit(ssh_serve_command(&args)),
        Some("--version") | Some("-V") => {
            println!("eazyshell {}", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        }
        Some("--help") | Some("-h") => {
            print_main_usage();
            std::process::exit(0);
        }
        _ => run_shell_from_args(&args),
    }
}

fn print_main_usage() {
    println!("usage: eazyshell [--profile <strict|permissive> | --policy <file.toml>]");
    println!("       eazyshell verify-log --pubkey <key> <log.jsonl>");
    println!("       eazyshell check-policy <file.toml>");
    println!("       eazyshell dump-profile <strict|permissive>");
    #[cfg(feature = "ssh")]
    println!(
        "       eazyshell ssh-serve --authorized-keys <file> [--listen <addr>] [--host-key <key>] [--profile <strict|permissive> | --policy <file.toml>] [--audit-log <log.jsonl>] [--signing-key <key>]"
    );
    println!("       eazyshell --version | --help");
}

fn run_shell_from_args(args: &[OsString]) {
    let mut profile: Option<String> = None;
    let mut policy_path: Option<String> = None;
    let mut arguments = args.iter().skip(1);

    while let Some(argument) = arguments.next() {
        let text = argument.to_string_lossy();
        if text == "--profile" {
            let Some(value) = arguments.next() else {
                eprintln!("eazyshell: --profile requires strict or permissive");
                std::process::exit(2);
            };
            profile = Some(value.to_string_lossy().into_owned());
        } else if text == "--policy" {
            let Some(value) = arguments.next() else {
                eprintln!("eazyshell: --policy requires a TOML file");
                std::process::exit(2);
            };
            policy_path = Some(value.to_string_lossy().into_owned());
        } else {
            eprintln!("eazyshell: unknown argument '{}'", text);
            print_main_usage();
            std::process::exit(2);
        }
    }

    let shell_result = match (policy_path, profile) {
        (Some(path), _) => Policy::from_path(&path).and_then(Shell::from_policy),
        (None, Some(name)) => Policy::from_profile_name(&name).and_then(Shell::from_policy),
        (None, None) => Shell::from_environment(),
    };

    let mut shell = match shell_result {
        Ok(shell) => shell,
        Err(error) => {
            eprintln!("{}", error);
            std::process::exit(1);
        }
    };

    run_shell_loop(&mut shell);
}

fn check_policy_command(args: &[OsString]) -> i32 {
    let mut path: Option<String> = None;
    for argument in args.iter().skip(2) {
        let text = argument.to_string_lossy();
        if text == "--help" || text == "-h" {
            println!("usage: eazyshell check-policy <file.toml>");
            return 0;
        }
        if text.starts_with('-') || path.is_some() {
            eprintln!("check-policy: unexpected argument '{}'", text);
            return 2;
        }
        path = Some(text.into_owned());
    }
    let Some(policy_path) = path else {
        eprintln!("check-policy: missing <file.toml>");
        return 2;
    };
    match Policy::from_path(&policy_path) {
        Ok(policy) => {
            let cfg = policy.config();
            println!(
                "check-policy: OK name={} exec_allow_all={} sandbox_enabled={} strict_landlock={} seccomp={}",
                policy.name(),
                cfg.exec.allow_all,
                cfg.sandbox.enabled,
                cfg.sandbox.strict_landlock,
                cfg.sandbox.enable_seccomp
            );
            0
        }
        Err(error) => {
            eprintln!("check-policy: FAILED: {}", error);
            1
        }
    }
}

fn dump_profile_command(args: &[OsString]) -> i32 {
    let Some(profile) = args.get(2).and_then(|value| value.to_str()) else {
        eprintln!("usage: eazyshell dump-profile <strict|permissive>");
        return 2;
    };
    if args.len() > 3 {
        eprintln!("dump-profile: unexpected extra arguments");
        return 2;
    }
    match profile {
        "strict" => {
            print!("{}", Policy::strict_toml());
            0
        }
        "permissive" => {
            print!("{}", Policy::permissive_toml());
            0
        }
        other => {
            eprintln!("dump-profile: unknown profile '{}'", other);
            2
        }
    }
}

#[cfg(feature = "ssh")]
fn ssh_serve_command(args: &[OsString]) -> i32 {
    use eazyshell::ssh::{SshConfig, run_ssh_server};

    let mut listen_addr = "127.0.0.1:2222".to_string();
    let mut host_key_path: Option<PathBuf> = None;
    let mut authorized_keys_path: Option<PathBuf> = None;
    let mut policy_path: Option<String> = None;
    let mut profile_name: Option<String> = None;
    let mut audit_log_path: Option<PathBuf> = None;
    let mut signing_key_path: Option<PathBuf> = None;
    let mut server_id: Option<String> = None;

    let mut arguments = args.iter().skip(2);
    while let Some(argument) = arguments.next() {
        let text = argument.to_string_lossy();
        match text.as_ref() {
            "--help" | "-h" => {
                println!(
                    "usage: eazyshell ssh-serve --authorized-keys <file> [--listen <addr>] [--host-key <key>] [--profile <strict|permissive> | --policy <file.toml>] [--audit-log <log.jsonl>] [--signing-key <key>] [--banner <id>]"
                );
                return 0;
            }
            "--listen" => {
                let Some(value) = arguments.next() else {
                    eprintln!("ssh-serve: --listen requires an address");
                    return 2;
                };
                listen_addr = value.to_string_lossy().into_owned();
            }
            "--host-key" => {
                let Some(value) = arguments.next() else {
                    eprintln!("ssh-serve: --host-key requires a path");
                    return 2;
                };
                host_key_path = Some(PathBuf::from(value));
            }
            "--authorized-keys" => {
                let Some(value) = arguments.next() else {
                    eprintln!("ssh-serve: --authorized-keys requires a path");
                    return 2;
                };
                authorized_keys_path = Some(PathBuf::from(value));
            }
            "--policy" => {
                let Some(value) = arguments.next() else {
                    eprintln!("ssh-serve: --policy requires a path");
                    return 2;
                };
                policy_path = Some(value.to_string_lossy().into_owned());
            }
            "--profile" => {
                let Some(value) = arguments.next() else {
                    eprintln!("ssh-serve: --profile requires strict or permissive");
                    return 2;
                };
                profile_name = Some(value.to_string_lossy().into_owned());
            }
            "--audit-log" => {
                let Some(value) = arguments.next() else {
                    eprintln!("ssh-serve: --audit-log requires a path");
                    return 2;
                };
                audit_log_path = Some(PathBuf::from(value));
            }
            "--signing-key" => {
                let Some(value) = arguments.next() else {
                    eprintln!("ssh-serve: --signing-key requires a path");
                    return 2;
                };
                signing_key_path = Some(PathBuf::from(value));
            }
            "--banner" => {
                let Some(value) = arguments.next() else {
                    eprintln!("ssh-serve: --banner requires a string");
                    return 2;
                };
                server_id = Some(value.to_string_lossy().into_owned());
            }
            other => {
                eprintln!("ssh-serve: unknown argument '{}'", other);
                return 2;
            }
        }
    }

    let Some(authorized_keys_path) = authorized_keys_path else {
        eprintln!("ssh-serve: --authorized-keys is required");
        return 2;
    };

    let policy_result = match (policy_path, profile_name) {
        (Some(path), _) => Policy::from_path(&path),
        (None, Some(name)) => Policy::from_profile_name(&name),
        (None, None) => Policy::from_environment(),
    };
    let policy = match policy_result {
        Ok(policy) => policy,
        Err(error) => {
            eprintln!("{}", error);
            return 1;
        }
    };

    if let Err(error) = run_ssh_server(SshConfig {
        listen_addr,
        host_key_path,
        authorized_keys_path,
        policy,
        audit_log_path,
        signing_key_path,
        server_id,
    }) {
        eprintln!("{}", error);
        return 1;
    }
    0
}

#[cfg(not(feature = "ssh"))]
fn ssh_serve_command(_args: &[OsString]) -> i32 {
    eprintln!("ssh-serve requires building with `--features ssh`");
    2
}

fn verify_log_command(args: &[OsString]) -> i32 {
    let mut pubkey: Option<PathBuf> = None;
    let mut log: Option<PathBuf> = None;
    let mut arguments = args.iter().skip(2);

    while let Some(argument) = arguments.next() {
        let text = argument.to_string_lossy();
        if text == "--pubkey" {
            let Some(value) = arguments.next() else {
                eprintln!("verify-log: --pubkey requires a key file");
                return 2;
            };
            pubkey = Some(PathBuf::from(value));
        } else if text == "--help" || text == "-h" {
            print_verify_usage();
            return 0;
        } else if text.starts_with('-') {
            eprintln!("verify-log: unknown option '{}'", text);
            print_verify_usage();
            return 2;
        } else if log.is_none() {
            log = Some(PathBuf::from(argument));
        } else {
            eprintln!("verify-log: unexpected argument '{}'", text);
            print_verify_usage();
            return 2;
        }
    }

    let Some(log_path) = log else {
        eprintln!("verify-log: missing <log.jsonl>");
        print_verify_usage();
        return 2;
    };

    match attest::verify_log(&log_path, pubkey.as_deref()) {
        Ok(report) => {
            println!(
                "verify-log: OK entries={} checkpoints={} final={}",
                report.entries, report.checkpoints, report.final_hash
            );
            0
        }
        Err(error) => {
            eprintln!("verify-log: FAILED: {}", error);
            1
        }
    }
}

fn print_verify_usage() {
    eprintln!("usage: eazyshell verify-log --pubkey <key> <log.jsonl>");
}

fn run_shell_loop(shell: &mut Shell) {
    let stdin = io::stdin();
    let mut input = stdin.lock();

    loop {
        shell.reap_jobs();
        eprint!("eazyshell> ");
        if io::stderr().flush().is_err() {
            break;
        }

        let mut line = String::new();
        match input.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }

        if line.ends_with('\n') {
            line.pop();
            if line.ends_with('\r') {
                line.pop();
            }
        }

        if let Err(error) = shell.audit_raw_input(&line) {
            eprintln!("{}", error);
            shell.last_status = 1;
            break;
        }

        match eval_line_with_heredocs(&line, Some(&mut input), shell) {
            Ok(status) => shell.last_status = status,
            Err(error) => {
                eprintln!("{}", error);
                if matches!(&error, ShellError::Policy { .. })
                    && let Err(audit_error) =
                        shell.audit_denial(&line, "policy", &error.to_string())
                {
                    eprintln!("{}", audit_error);
                }
                shell.last_status = 1;
            }
        }

        if !shell.running {
            break;
        }
    }

    if let Err(error) = shell.audit_session_close() {
        eprintln!("{}", error);
        if shell.last_status == 0 {
            shell.last_status = 1;
        }
    }

    std::process::exit(shell.last_status);
}
