use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command as ProcessCommand, Stdio};

use crate::ast::{AstNode, Command, Pipeline};
use crate::builtins::{is_builtin_name, run_builtin};
use crate::error::ShellError;
use crate::expansion::{expand_cmd_word, expand_word};
use crate::policy::AuthorizedCommand;
use crate::sandbox;
use crate::shell::{Shell, exit_parts, status_code};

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
            if left_status == 0 && shell.running {
                eval_checked(right, shell)?
            } else {
                left_status
            }
        }
        AstNode::Or { left, right } => {
            let left_status = eval_checked(left, shell)?;
            if left_status != 0 && shell.running {
                eval_checked(right, shell)?
            } else {
                left_status
            }
        }
        AstNode::Semicolon { left, right } => {
            let left_status = eval_checked(left, shell)?;
            if !shell.running {
                left_status
            } else {
                eval_checked(right, shell)?
            }
        }
        AstNode::Background { body } => eval_background(body, shell)?,
        AstNode::Group { body } => eval_checked(body, shell)?,
        AstNode::If(s) => {
            let cond_status = eval_checked(&s.condition, shell)?;
            if !shell.running {
                cond_status
            } else if cond_status == 0 {
                eval_checked(&s.then_body, shell)?
            } else if let Some(else_body) = &s.else_body {
                eval_checked(else_body, shell)?
            } else {
                cond_status
            }
        }
        AstNode::While(s) => {
            let mut last = 0;
            while shell.running {
                let cond_status = eval_checked(&s.condition, shell)?;
                if !shell.running || cond_status != 0 {
                    break;
                }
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
    let target = match fields.first() {
        Some(f) => f.clone(),
        None => String::new(),
    };
    if !target.is_empty()
        && !Path::new(&target).is_absolute()
        && let Some(cwd) = &shell.subshell_cwd
    {
        return Ok(cwd.join(&target).to_string_lossy().into_owned());
    }
    Ok(target)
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
    open_output_path(
        &authorized,
        append,
        !shell.policy.config().paths.allow_all_writes,
    )
}

fn open_output_path(path: &Path, append: bool, no_follow: bool) -> Result<File, ShellError> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut opts = File::options();
    opts.write(true);
    if append {
        opts.append(true);
    } else {
        opts.truncate(true);
    }
    opts.create(true);
    if no_follow {
        opts.custom_flags(libc::O_NOFOLLOW);
    }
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

fn build_process(
    command: &AuthorizedCommand,
    shell: &Shell,
) -> Result<(ProcessCommand, String), ShellError> {
    let binary = sandbox::open_validated_binary(command, &shell.policy)?;
    let digest = binary.sha256.clone();
    let env = shell.process_env();
    let mut prepared = sandbox::prepare_sandbox(
        &shell.policy,
        binary,
        command.executable(),
        command.argv(),
        &env,
    )?;
    let mut process = ProcessCommand::new(command.executable());
    if let Some(args) = command.argv().get(1..) {
        process.args(args);
    }
    if let Some(cwd) = &shell.subshell_cwd {
        process.current_dir(cwd);
    }
    process.env_clear();
    for (name, value) in env {
        process.env(name, value);
    }
    unsafe {
        process.pre_exec(move || prepared.apply_pre_exec());
    }
    Ok((process, digest))
}

fn spawn_audited(
    process: &mut ProcessCommand,
    heredoc: Option<String>,
    command: &AuthorizedCommand,
    digest: &str,
    shell: &Shell,
) -> Result<std::process::Child, ShellError> {
    let child = match spawn_child(process, heredoc) {
        Ok(child) => child,
        Err(error) => {
            shell.audit_spawn_failure(command, digest, &error.to_string())?;
            return Err(error);
        }
    };
    shell.audit_spawn(child.id(), command, digest)?;
    Ok(child)
}

fn run_foreground_process(
    mut process: ProcessCommand,
    command: &AuthorizedCommand,
    digest: &str,
    heredoc: Option<String>,
    capture_stdout: bool,
    shell: &mut Shell,
) -> Result<i32, ShellError> {
    if capture_stdout {
        process.stdout(Stdio::piped());
        let child = spawn_audited(&mut process, heredoc, command, digest, shell)?;
        let pid = child.id();
        let output = child
            .wait_with_output()
            .map_err(|e| ShellError::eval(format!("{}", e)))?;
        let (code, signal) = exit_parts(output.status);
        shell.audit_exit(pid, code, signal)?;
        shell.write_stdout(&output.stdout);
        let code = status_code(output.status);
        shell.last_status = code;
        return Ok(code);
    }
    let mut child = spawn_audited(&mut process, heredoc, command, digest, shell)?;
    let pid = child.id();
    let status = child
        .wait()
        .map_err(|e| ShellError::eval(format!("{}", e)))?;
    let (code, signal) = exit_parts(status);
    shell.audit_exit(pid, code, signal)?;
    let code = status_code(status);
    shell.last_status = code;
    Ok(code)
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
                if argv.is_empty() {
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
    let (mut process, digest) = build_process(authorized, shell)?;
    shell.audit_expanded(authorized, &digest)?;
    let heredoc = configure_redirections(&mut process, cmd, shell)?;
    let child = spawn_audited(&mut process, heredoc, authorized, &digest, shell)?;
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
    let (mut process, digest) = build_process(&authorized, shell)?;
    shell.audit_expanded(&authorized, &digest)?;
    let heredoc = configure_redirections(&mut process, cmd, shell)?;
    let capture_stdout = shell.is_capturing_stdout() && cmd.outfile.is_none();
    run_foreground_process(
        process,
        &authorized,
        &digest,
        heredoc,
        capture_stdout,
        shell,
    )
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
        let (mut process, digest) = build_process(authorized, shell)?;
        shell.audit_expanded(authorized, &digest)?;
        let heredoc = configure_redirections(&mut process, cmd, shell)?;
        let capture_stdout = shell.is_capturing_stdout() && cmd.outfile.is_none();
        return run_foreground_process(
            process,
            authorized,
            &digest,
            heredoc,
            capture_stdout,
            shell,
        );
    }

    let capture_last = shell.is_capturing_stdout()
        && authorized_commands
            .last()
            .is_some_and(|(_, cmd, _)| cmd.outfile.is_none());

    let mut processes: Vec<(ProcessCommand, Option<String>, &AuthorizedCommand, String)> =
        Vec::with_capacity(n);
    for (authorized, cmd, _) in &authorized_commands {
        let (mut process, digest) = build_process(authorized, shell)?;
        shell.audit_expanded(authorized, &digest)?;
        let heredoc = configure_redirections(&mut process, cmd, shell)?;
        processes.push((process, heredoc, authorized, digest));
    }

    let total = processes.len();
    let mut children: Vec<std::process::Child> = Vec::with_capacity(total);
    let mut previous_stdout: Option<std::process::ChildStdout> = None;
    let mut spawn_error: Option<ShellError> = None;

    for (idx, (mut process, heredoc, authorized, digest)) in processes.into_iter().enumerate() {
        if spawn_error.is_some() {
            break;
        }
        if let Some(stdout) = previous_stdout.take() {
            process.stdin(Stdio::from(stdout));
        }
        if idx + 1 < total || capture_last {
            process.stdout(Stdio::piped());
        }
        let mut child = match process.spawn() {
            Ok(c) => c,
            Err(e) => {
                let error = ShellError::eval(format!("failed to launch: {}", e));
                shell.audit_spawn_failure(authorized, &digest, &error.to_string())?;
                spawn_error = Some(error);
                break;
            }
        };
        shell.audit_spawn(child.id(), authorized, &digest)?;
        if let Some(body) = heredoc
            && let Some(mut stdin) = child.stdin.take()
        {
            let _ = stdin.write_all(body.as_bytes());
            let _ = stdin.flush();
        }
        previous_stdout = child.stdout.take();
        children.push(child);
    }

    if capture_last && let Some(mut last_stdout) = previous_stdout.take() {
        let mut captured = Vec::new();
        let _ = last_stdout.read_to_end(&mut captured);
        shell.write_stdout(&captured);
    }

    let mut last_code = 0;
    for mut child in children {
        let pid = child.id();
        let status = child.wait();
        match status {
            Ok(st) => {
                let (code, signal) = exit_parts(st);
                shell.audit_exit(pid, code, signal)?;
                last_code = status_code(st);
            }
            Err(e) => return Err(ShellError::eval(format!("{}", e))),
        }
    }

    if let Some(err) = spawn_error {
        return Err(err);
    }

    Ok(last_code)
}
