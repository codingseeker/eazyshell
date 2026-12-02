#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use eazyshell::ast::AstNode;
use eazyshell::attest;
use eazyshell::error::ShellError;
use eazyshell::executor;
use eazyshell::lexer::tokenize;
use eazyshell::parser;
use eazyshell::shell::Shell;

fn main() {
    let args: Vec<OsString> = std::env::args_os().collect();
    if args.get(1).and_then(|value| value.to_str()) == Some("verify-log") {
        std::process::exit(verify_log_command(&args));
    }
    run_shell();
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

fn run_shell() {
    let stdin = io::stdin();
    let mut input = stdin.lock();

    let mut shell = match Shell::from_environment() {
        Ok(shell) => shell,
        Err(error) => {
            eprintln!("{}", error);
            std::process::exit(1);
        }
    };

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

        match run_line(&line, &mut input, &mut shell) {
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

fn collect_heredocs(
    node: &AstNode,
    input: &mut dyn BufRead,
    shell: &mut Shell,
) -> Result<(), ShellError> {
    match node {
        AstNode::Command { command } => {
            if let Some(delim) = &command.heredoc_delim {
                shell
                    .pending_heredocs
                    .push_back(read_heredoc_body(delim, input)?);
            }
            Ok(())
        }
        AstNode::Pipeline { pipeline } => {
            for cmd in &pipeline.commands {
                if let Some(delim) = &cmd.heredoc_delim {
                    shell
                        .pending_heredocs
                        .push_back(read_heredoc_body(delim, input)?);
                }
            }
            Ok(())
        }
        AstNode::And { left, right } => {
            collect_heredocs(left, input, shell)?;
            collect_heredocs(right, input, shell)
        }
        AstNode::Or { left, right } => {
            collect_heredocs(left, input, shell)?;
            collect_heredocs(right, input, shell)
        }
        AstNode::Semicolon { left, right } => {
            collect_heredocs(left, input, shell)?;
            collect_heredocs(right, input, shell)
        }
        AstNode::Group { body } => collect_heredocs(body, input, shell),
        AstNode::Background { body } => collect_heredocs(body, input, shell),
        AstNode::If(s) => {
            collect_heredocs(&s.condition, input, shell)?;
            collect_heredocs(&s.then_body, input, shell)?;
            if let Some(else_body) = &s.else_body {
                collect_heredocs(else_body, input, shell)?;
            }
            Ok(())
        }
        AstNode::While(s) => {
            collect_heredocs(&s.condition, input, shell)?;
            collect_heredocs(&s.body, input, shell)
        }
        AstNode::For(s) => collect_heredocs(&s.body, input, shell),
    }
}

fn read_heredoc_body(delim: &str, input: &mut dyn BufRead) -> Result<String, ShellError> {
    let mut body = String::new();
    loop {
        let mut line = String::new();
        match input.read_line(&mut line) {
            Ok(0) => return Err(ShellError::eval("heredoc: unexpected end of input")),
            Ok(_) => {}
            Err(e) => return Err(ShellError::eval(format!("heredoc: {}", e))),
        }
        if line.ends_with('\n') {
            line.pop();
            if line.ends_with('\r') {
                line.pop();
            }
        }
        if line == delim {
            break;
        }
        body.push_str(&line);
        body.push('\n');
    }
    Ok(body)
}

fn run_line(line: &str, input: &mut dyn BufRead, shell: &mut Shell) -> Result<i32, ShellError> {
    let tokens = tokenize(line)?;
    let ast = parser::parse(&tokens)?;
    shell.audit_ast(&ast)?;
    shell.policy.check_ast(&ast)?;
    collect_heredocs(&ast, input, shell)?;
    executor::eval(&ast, shell)
}
