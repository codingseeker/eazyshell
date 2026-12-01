use std::ffi::OsString;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::process::{Command as ProcessCommand, Stdio};

use crate::ast::{AstNode, Command, Pipeline};
use crate::builtins::{is_builtin_name, run_builtin};
use crate::error::ShellError;
use crate::expansion::{expand_cmd_word, expand_word};
use crate::policy::AuthorizedCommand;
use crate::shell::{Shell, status_code};

pub fn eval(node: &AstNode, shell: &mut Shell) -> Result<i32, ShellError> {
    shell.policy.check_ast(node)?;
    eval_checked(node, shell)
}

fn eval_checked(node: &AstNode, shell: &mut Shell) -> Result<i32, ShellError> {
    shell.reap_jobs();
    let status = match node {
        AstNode::Command { command } => eval_command(command, shell)?,
        AstNode::Pipeline { pipeline } => eval_pipeline(pipeline, shell)?,
        AstNode::And { left, right } => {
            let left_status = eval_checked(left, shell)?;
            if left_status == 0 {
                eval_checked(right, shell)?
            } else {
                left_status
            }
        }
        AstNode::Or { left, right } => {
            let left_status = eval_checked(left, shell)?;
            if left_status != 0 {
                eval_checked(right, shell)?
            } else {
                left_status
            }
        }
        AstNode::Semicolon { left, right } => {
            eval_checked(left, shell)?;
            eval_checked(right, shell)?
        }
        AstNode::Background { body } => eval_background(body, shell)?,
        AstNode::Group { body } => eval_checked(body, shell)?,
        AstNode::If(s) => {
            let cond_status = eval_checked(&s.condition, shell)?;
            if cond_status == 0 {
                eval_checked(&s.then_body, shell)?
            } else if let Some(else_body) = &s.else_body {
                eval_checked(else_body, shell)?
            } else {
                cond_status
            }
        }
        AstNode::While(s) => {
            let mut last = 0;
            while eval_checked(&s.condition, shell)? == 0 {
                last = eval_checked(&s.body, shell)?;
            }
            last
        }
        AstNode::For(s) => {
            let vars = expand_wordlist(&s.wordlist, shell)?;
            let mut last = 0;
            for v in vars {
                shell.set_var(&s.var, &v)?;
                last = eval_checked(&s.body, shell)?;
                if !shell.running {
                    break;
                }
            }
            last
        }
    };
    shell.reap_jobs();
    shell.last_status = status;
    Ok(status)
}

fn expand_wordlist(raw: &[String], shell: &Shell) -> Result<Vec<String>, ShellError> {
    let mut out = Vec::new();
    for (i, word) in raw.iter().enumerate() {
        let fields = if i == 0 {
            expand_cmd_word(word, shell)?
        } else {
            expand_word(word, shell)?
        };
        for field in fields {
            out.push(field);
        }
    }
    Ok(out)
}

fn expand_argv(cmd: &Command, shell: &Shell) -> Result<Vec<String>, ShellError> {
    expand_wordlist(&cmd.argv, shell)
}

fn expand_target(raw: &str, shell: &Shell) -> Result<String, ShellError> {
    let fields = expand_word(raw, shell)?;
    match fields.first() {
        Some(f) => Ok(f.clone()),
        None => Ok(String::new()),
    }
}

fn open_input(raw: &str, shell: &Shell) -> Result<File, ShellError> {
    let path = expand_target(raw, shell)?;
    let authorized = shell.policy.authorize_read_target(&path)?;
    File::open(&authorized)
        .map_err(|e| ShellError::eval(format!("{}: {}", authorized.display(), e)))
}

fn open_output(raw: &str, append: bool, shell: &Shell) -> Result<File, ShellError> {
    let path = expand_target(raw, shell)?;
    let authorized = shell.policy.authorize_write_target(&path)?;
    open_output_path(&authorized, append)
}

fn open_output_path(path: &Path, append: bool) -> Result<File, ShellError> {
    let mut opts = File::options();
    opts.write(true);
    if append {
        opts.append(true);
    } else {
        opts.truncate(true);
    }
    opts.create(true);
    opts.open(path)
        .map_err(|e| ShellError::eval(format!("{}: {}", path.display(), e)))
}

fn configure_redirections(
    process: &mut ProcessCommand,
    cmd: &Command,
    shell: &mut Shell,
) -> Result<Option<String>, ShellError> {
    if let Some(src) = &cmd.infile {
        let file = open_input(src, shell)?;
        process.stdin(Stdio::from(file));
    }

    if let Some(dst) = &cmd.outfile {
        let file = open_output(dst, cmd.append_out, shell)?;
        process.stdout(Stdio::from(file));
    }

    let mut heredoc_body = None;
    if cmd.heredoc_delim.is_some() {
        heredoc_body = shell.pending_heredocs.pop_front();
        process.stdin(Stdio::piped());
    }

    Ok(heredoc_body)
}

fn spawn_child(
    process: &mut ProcessCommand,
    heredoc: Option<String>,
) -> Result<std::process::Child, ShellError> {
    let mut child = process
        .spawn()
        .map_err(|e| ShellError::eval(format!("failed to launch: {}", e)))?;
    if let Some(body) = heredoc
        && let Some(mut stdin) = child.stdin.take()
    {
        let _ = stdin.write_all(body.as_bytes());
        let _ = stdin.flush();
    }
    Ok(child)
}

fn build_process(command: &AuthorizedCommand, shell: &Shell) -> ProcessCommand {
    let mut process = ProcessCommand::new(command.executable());
    if let Some(args) = command.argv().get(1..) {
        process.args(args);
    }
    process.env_clear();
    for (name, value) in shell.process_env() {
        process.env(name, value);
    }
    process
}

fn eval_background(body: &AstNode, shell: &mut Shell) -> Result<i32, ShellError> {
    match body {
        AstNode::Command { command } => {
            if !cmd_has_redirection(command) {
                apply_assignments(&command.env_assigns, shell)?;
                let argv = expand_argv(command, shell)?;
                let name = match argv.first() {
                    Some(n) => n.clone(),
                    None => {
                        shell.last_status = 0;
                        return Ok(0);
                    }
                };
                if is_builtin_name(&name) {
                    let status = run_builtin(&name, &argv, shell);
                    shell.last_status = status;
                    return Ok(status);
                }
                let os_argv: Vec<OsString> = argv.iter().map(OsString::from).collect();
                let authorized = shell.policy.authorize_os_argv(&os_argv)?;
                return launch_background(&authorized, &argv, command, shell);
            }
            Err(ShellError::eval(
                "redirection on builtins not yet implemented",
            ))
        }
        AstNode::Pipeline { pipeline } => {
            if let Some(cmd) = pipeline.commands.first()
                && pipeline.commands.len() == 1
                && !cmd_has_redirection(cmd)
                && !is_builtin_name(cmd.argv.first().map(|s| s.as_str()).unwrap_or(""))
            {
                apply_assignments(&cmd.env_assigns, shell)?;
                let argv = expand_argv(cmd, shell)?;
                if argv.first().is_none() {
                    shell.last_status = 0;
                    return Ok(0);
                }
                let os_argv: Vec<OsString> = argv.iter().map(OsString::from).collect();
                let authorized = shell.policy.authorize_os_argv(&os_argv)?;
                return launch_background(&authorized, &argv, cmd, shell);
            }
            Err(ShellError::eval("background of pipeline not yet supported"))
        }
        _ => Err(ShellError::eval(
            "background of compound command not supported",
        )),
    }
}

fn launch_background(
    authorized: &AuthorizedCommand,
    argv: &[String],
    cmd: &Command,
    shell: &mut Shell,
) -> Result<i32, ShellError> {
    let mut process = build_process(authorized, shell);
    let heredoc = configure_redirections(&mut process, cmd, shell)?;
    let child = spawn_child(&mut process, heredoc)?;
    let pid = child.id();
    let cmdline = argv.join(" ");
    shell.add_job(child, cmdline);
    shell.last_bg_pid = Some(pid as i32);
    shell.last_status = 0;
    Ok(0)
}

fn cmd_has_redirection(cmd: &Command) -> bool {
    cmd.infile.is_some() || cmd.outfile.is_some() || cmd.heredoc_delim.is_some()
}

fn run_builtin_with_redirection(
    name: &str,
    argv: &[String],
    cmd: &Command,
    shell: &mut Shell,
) -> Result<i32, ShellError> {
    if !cmd_has_redirection(cmd) {
        let status = run_builtin(name, argv, shell);
        shell.last_status = status;
        return Ok(status);
    }
    Err(ShellError::eval(
        "redirection on builtins not yet implemented",
    ))
}

fn expand_assignments(
    env_assigns: &[String],
    shell: &Shell,
) -> Result<Vec<(String, String)>, ShellError> {
    let mut pairs = Vec::with_capacity(env_assigns.len());
    for raw in env_assigns {
        let Some((name, value_text)) = raw.split_once('=') else {
            continue;
        };
        let fields = expand_word(value_text, shell)?;
        let value = fields.join(" ");
        pairs.push((name.to_string(), value));
    }
    Ok(pairs)
}

fn validate_assignments(env_assigns: &[String], shell: &Shell) -> Result<(), ShellError> {
    for (name, value) in expand_assignments(env_assigns, shell)? {
        shell.policy.check_env_set(&name, &value)?;
    }
    Ok(())
}

fn apply_assignments(env_assigns: &[String], shell: &mut Shell) -> Result<(), ShellError> {
    for (name, value) in expand_assignments(env_assigns, shell)? {
        shell.set_var(&name, &value)?;
    }
    Ok(())
}

fn eval_command(cmd: &Command, shell: &mut Shell) -> Result<i32, ShellError> {
    if cmd.is_empty() {
        shell.last_status = 0;
        return Ok(0);
    }

    apply_assignments(&cmd.env_assigns, shell)?;

    let argv = expand_argv(cmd, shell)?;
    let name = match argv.first() {
        Some(n) => n.clone(),
        None => {
            if let Some(src) = &cmd.infile {
                open_input(src, shell)?;
            }
            if let Some(dst) = &cmd.outfile {
                open_output(dst, cmd.append_out, shell)?;
            }
            if cmd.heredoc_delim.is_some() {
                shell.pending_heredocs.pop_front();
            }
            shell.last_status = 0;
            return Ok(0);
        }
    };

    if is_builtin_name(&name) {
        return run_builtin_with_redirection(&name, &argv, cmd, shell);
    }

    let os_argv: Vec<OsString> = argv.iter().map(OsString::from).collect();
    let authorized = shell.policy.authorize_os_argv(&os_argv)?;
    let mut process = build_process(&authorized, shell);
    let heredoc = configure_redirections(&mut process, cmd, shell)?;
    let mut child = spawn_child(&mut process, heredoc)?;
    let status = child
        .wait()
        .map_err(|e| ShellError::eval(format!("{}", e)))?;
    let code = status_code(status);
    shell.last_status = code;
    Ok(code)
}

fn eval_pipeline(pipeline: &Pipeline, shell: &mut Shell) -> Result<i32, ShellError> {
    let mut authorized_commands: Vec<(AuthorizedCommand, &Command, Vec<String>)> = Vec::new();
    for (pos, cmd) in pipeline.commands.iter().enumerate() {
        if cmd.heredoc_delim.is_some() && pos > 0 {
            return Err(ShellError::eval(
                "heredoc on non-first pipeline command is not supported",
            ));
        }
        validate_assignments(&cmd.env_assigns, shell)?;
        let argv = expand_argv(cmd, shell)?;
        if let Some(name) = argv.first() {
            if is_builtin_name(name) {
                return Err(ShellError::eval("builtins in pipelines not yet supported"));
            }
            let os_argv: Vec<OsString> = argv.iter().map(OsString::from).collect();
            let authorized = shell.policy.authorize_os_argv(&os_argv)?;
            authorized_commands.push((authorized, cmd, argv));
        }
    }

    let n = authorized_commands.len();
    if n == 0 {
        return Ok(0);
    }
    if n == 1 {
        let Some((authorized, cmd, _)) = authorized_commands.first() else {
            return Ok(0);
        };
        let mut process = build_process(authorized, shell);
        let heredoc = configure_redirections(&mut process, cmd, shell)?;
        let mut child = spawn_child(&mut process, heredoc)?;
        let status = child
            .wait()
            .map_err(|e| ShellError::eval(format!("{}", e)))?;
        let code = status_code(status);
        shell.last_status = code;
        return Ok(code);
    }

    let mut processes: Vec<(ProcessCommand, Option<String>)> = Vec::with_capacity(n);
    for (authorized, cmd, _) in &authorized_commands {
        let mut process = build_process(authorized, shell);
        let heredoc = configure_redirections(&mut process, cmd, shell)?;
        processes.push((process, heredoc));
    }

    let total = processes.len();
    let mut children: Vec<std::process::Child> = Vec::with_capacity(total);
    let mut previous_stdout: Option<std::process::ChildStdout> = None;
    let mut spawn_error: Option<ShellError> = None;

    for (idx, (mut process, heredoc)) in processes.into_iter().enumerate() {
        if spawn_error.is_some() {
            break;
        }
        if let Some(stdout) = previous_stdout.take() {
            process.stdin(Stdio::from(stdout));
        }
        if idx + 1 < total {
            process.stdout(Stdio::piped());
        }
        let mut child = match process.spawn() {
            Ok(c) => c,
            Err(e) => {
                spawn_error = Some(ShellError::eval(format!("failed to launch: {}", e)));
                break;
            }
        };
        if let Some(body) = heredoc
            && let Some(mut stdin) = child.stdin.take()
        {
            let _ = stdin.write_all(body.as_bytes());
            let _ = stdin.flush();
        }
        previous_stdout = child.stdout.take();
        children.push(child);
    }

    let mut last_code = 0;
    for mut child in children {
        let status = child.wait();
        match status {
            Ok(st) => last_code = status_code(st),
            Err(e) => return Err(ShellError::eval(format!("{}", e))),
        }
    }

    if let Some(err) = spawn_error {
        return Err(err);
    }

    Ok(last_code)
}
