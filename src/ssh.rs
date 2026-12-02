use std::collections::HashMap;
use std::io::Cursor;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{PrivateKey, PublicKey};
use russh::server::{self, Msg, Server as _, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, Pty};
use tokio::net::TcpListener;

use crate::error::ShellError;
use crate::policy::Policy;
use crate::shell::{Shell, eval_line_with_heredocs};
use crate::telemetry::Telemetry;

pub struct SshConfig {
    pub listen_addr: String,
    pub host_key_path: Option<PathBuf>,
    pub authorized_keys_path: PathBuf,
    pub policy: Policy,
    pub audit_log_path: Option<PathBuf>,
    pub signing_key_path: Option<PathBuf>,
    pub server_id: Option<String>,
}

struct ChannelSession {
    shell: Shell,
    line_buf: String,
    pty: bool,
    closed: bool,
}

impl ChannelSession {
    fn new(policy: Policy, telemetry: Option<Arc<Mutex<Telemetry>>>) -> Self {
        let mut shell = Shell::with_policy_and_telemetry(policy, telemetry);
        shell.enable_stdout_capture();
        ChannelSession {
            shell,
            line_buf: String::new(),
            pty: false,
            closed: false,
        }
    }
}

#[derive(Clone)]
pub struct BastionServer {
    policy: Policy,
    authorized_keys: Arc<Vec<PublicKey>>,
    telemetry: Option<Arc<Mutex<Telemetry>>>,
}

impl BastionServer {
    pub fn new(
        policy: Policy,
        authorized_keys: Vec<PublicKey>,
        telemetry: Option<Arc<Mutex<Telemetry>>>,
    ) -> Self {
        BastionServer {
            policy,
            authorized_keys: Arc::new(authorized_keys),
            telemetry,
        }
    }
}

pub struct BastionHandler {
    policy: Policy,
    authorized_keys: Arc<Vec<PublicKey>>,
    telemetry: Option<Arc<Mutex<Telemetry>>>,
    channels: HashMap<ChannelId, ChannelSession>,
}

impl server::Server for BastionServer {
    type Handler = BastionHandler;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        BastionHandler {
            policy: self.policy.clone(),
            authorized_keys: Arc::clone(&self.authorized_keys),
            telemetry: self.telemetry.clone(),
            channels: HashMap::new(),
        }
    }

    fn handle_session_error(&mut self, error: <Self::Handler as russh::server::Handler>::Error) {
        eprintln!("ssh session error: {}", error);
    }
}

impl server::Handler for BastionHandler {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<server::Auth, Self::Error> {
        Ok(server::Auth::reject())
    }

    async fn auth_password(
        &mut self,
        _user: &str,
        _password: &str,
    ) -> Result<server::Auth, Self::Error> {
        Ok(server::Auth::reject())
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<server::Auth, Self::Error> {
        if self
            .authorized_keys
            .iter()
            .any(|allowed| allowed.key_data() == key.public_key.key_data())
        {
            Ok(server::Auth::Accept)
        } else {
            Ok(server::Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(
            channel.id(),
            ChannelSession::new(self.policy.clone(), self.telemetry.clone()),
        );
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(state) = self.channels.get_mut(&channel) {
            state.pty = true;
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        _variable_name: &str,
        _variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        _single_connection: bool,
        _x11_auth_protocol: &str,
        _x11_auth_cookie: &str,
        _x11_screen_number: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        _name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn agent_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        session.channel_failure(channel)?;
        Ok(false)
    }

    async fn tcpip_forward(
        &mut self,
        _address: &str,
        _port: &mut u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.channels.contains_key(&channel) {
            session.channel_success(channel)?;
            session.data(channel, "eazyshell> ".as_bytes().to_vec())?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(state) = self.channels.get_mut(&channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        session.channel_success(channel)?;
        let script = String::from_utf8_lossy(data).into_owned();
        let (stdout, stderr, status) = execute_script(&mut state.shell, &script);
        if !stdout.is_empty() {
            session.data(channel, stdout)?;
        }
        if !stderr.is_empty() {
            session.extended_data(channel, 1, stderr)?;
        }
        state.closed = true;
        session.exit_status_request(channel, status_to_u32(status))?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(state) = self.channels.get_mut(&channel) else {
            return Ok(());
        };
        if state.closed {
            return Ok(());
        }
        for &byte in data {
            if byte == 0x03 {
                state.line_buf.clear();
                let prompt = if state.pty { "^C\r\neazyshell> " } else { "" };
                if !prompt.is_empty() {
                    session.data(channel, prompt.as_bytes().to_vec())?;
                }
                continue;
            }
            if byte == 0x04 && state.line_buf.is_empty() {
                state.closed = true;
                let status = state.shell.last_status;
                session.exit_status_request(channel, status_to_u32(status))?;
                session.eof(channel)?;
                session.close(channel)?;
                return Ok(());
            }
            if byte == 0x7f || byte == 0x08 {
                if state.line_buf.pop().is_some() && state.pty {
                    session.data(channel, b"\x08 \x08".to_vec())?;
                }
                continue;
            }
            if byte == b'\r' || byte == b'\n' {
                if state.pty {
                    session.data(channel, b"\r\n".to_vec())?;
                }
                let line = std::mem::take(&mut state.line_buf);
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    let (stdout, stderr, status) = execute_single_line(&mut state.shell, trimmed);
                    if !stdout.is_empty() {
                        let out = if state.pty {
                            format_pty_bytes(&stdout)
                        } else {
                            stdout
                        };
                        session.data(channel, out)?;
                    }
                    if !stderr.is_empty() {
                        let err = if state.pty {
                            format_pty_bytes(&stderr)
                        } else {
                            stderr
                        };
                        session.extended_data(channel, 1, err)?;
                    }
                    state.shell.last_status = status;
                }
                if !state.shell.running {
                    state.closed = true;
                    let status = state.shell.last_status;
                    session.exit_status_request(channel, status_to_u32(status))?;
                    session.eof(channel)?;
                    session.close(channel)?;
                    return Ok(());
                }
                session.data(channel, "eazyshell> ".as_bytes().to_vec())?;
                continue;
            }
            if byte.is_ascii() && !byte.is_ascii_control() {
                state.line_buf.push(byte as char);
                if state.pty {
                    session.data(channel, vec![byte])?;
                }
            }
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(state) = self.channels.get_mut(&channel)
            && !state.closed
        {
            if !state.line_buf.trim().is_empty() {
                let line = std::mem::take(&mut state.line_buf);
                let (stdout, stderr, status) = execute_single_line(&mut state.shell, line.trim());
                if !stdout.is_empty() {
                    session.data(channel, stdout)?;
                }
                if !stderr.is_empty() {
                    session.extended_data(channel, 1, stderr)?;
                }
                state.shell.last_status = status;
            }
            state.closed = true;
            let status = state.shell.last_status;
            session.exit_status_request(channel, status_to_u32(status))?;
            session.eof(channel)?;
            session.close(channel)?;
        }
        Ok(())
    }
}

fn status_to_u32(status: i32) -> u32 {
    u32::try_from(status).unwrap_or(1)
}

fn format_pty_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        if b == b'\n' {
            out.push(b'\r');
        }
        out.push(b);
    }
    out
}

fn execute_single_line(shell: &mut Shell, line: &str) -> (Vec<u8>, Vec<u8>, i32) {
    let mut empty = Cursor::new(Vec::<u8>::new());
    execute_line_with_reader(shell, line, &mut empty)
}

fn execute_script(shell: &mut Shell, script: &str) -> (Vec<u8>, Vec<u8>, i32) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut cursor = Cursor::new(script.as_bytes().to_vec());
    let mut status = 0;

    loop {
        use std::io::BufRead;
        let mut line = String::new();
        match cursor.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) => {
                stderr.extend_from_slice(format!("{}\n", error).as_bytes());
                status = 1;
                break;
            }
        }
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        if line.trim().is_empty() {
            continue;
        }
        let (out, err, code) = execute_line_with_reader(shell, &line, &mut cursor);
        stdout.extend_from_slice(&out);
        stderr.extend_from_slice(&err);
        status = code;
        if !shell.running {
            break;
        }
    }

    (stdout, stderr, status)
}

fn execute_line_with_reader(
    shell: &mut Shell,
    line: &str,
    reader: &mut dyn std::io::BufRead,
) -> (Vec<u8>, Vec<u8>, i32) {
    shell.reap_jobs();
    if let Err(error) = shell.audit_raw_input(line) {
        return (Vec::new(), format!("{}\n", error).into_bytes(), 1);
    }
    let mut stderr = Vec::new();
    let status = match eval_line_with_heredocs(line, Some(reader), shell) {
        Ok(code) => {
            shell.last_status = code;
            code
        }
        Err(error) => {
            stderr.extend_from_slice(format!("{}\n", error).as_bytes());
            if matches!(&error, ShellError::Policy { .. })
                && let Err(audit_error) = shell.audit_denial(line, "policy", &error.to_string())
            {
                stderr.extend_from_slice(format!("{}\n", audit_error).as_bytes());
            }
            shell.last_status = 1;
            1
        }
    };
    let stdout = shell.drain_captured_stdout();
    (stdout, stderr, status)
}

pub fn parse_authorized_keys(text: &str) -> Result<Vec<PublicKey>, ShellError> {
    let mut keys = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let key = PublicKey::from_openssh(trimmed).map_err(|error| {
            ShellError::policy(format!(
                "invalid authorized_keys entry on line {}: {}",
                idx + 1,
                error
            ))
        })?;
        keys.push(key);
    }
    if keys.is_empty() {
        return Err(ShellError::policy(
            "authorized_keys contains no valid public keys",
        ));
    }
    Ok(keys)
}

pub fn load_authorized_keys(path: &Path) -> Result<Vec<PublicKey>, ShellError> {
    let text = std::fs::read_to_string(path).map_err(|error| {
        ShellError::policy(format!(
            "cannot read authorized_keys '{}': {}",
            path.display(),
            error
        ))
    })?;
    parse_authorized_keys(&text)
}

pub fn generate_ephemeral_host_key() -> Result<PrivateKey, ShellError> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)
        .map_err(|error| ShellError::eval(format!("cannot obtain OS randomness: {}", error)))?;
    let pair = Ed25519Keypair::from_seed(&seed);
    Ok(PrivateKey::from(pair))
}

pub fn load_or_generate_host_key(path: Option<&Path>) -> Result<PrivateKey, ShellError> {
    match path {
        Some(file) => russh::keys::load_secret_key(file, None).map_err(|error| {
            ShellError::policy(format!(
                "cannot load SSH host key '{}': {}",
                file.display(),
                error
            ))
        }),
        None => generate_ephemeral_host_key(),
    }
}

pub fn run_ssh_server(config: SshConfig) -> Result<(), ShellError> {
    let authorized_keys = load_authorized_keys(&config.authorized_keys_path)?;
    let host_key = load_or_generate_host_key(config.host_key_path.as_deref())?;
    let telemetry = match &config.audit_log_path {
        Some(log_path) => Some(Arc::new(Mutex::new(Telemetry::from_paths(
            config.policy.name(),
            log_path,
            config.signing_key_path.as_deref(),
        )?))),
        None => Telemetry::from_env(config.policy.name())?.map(|item| Arc::new(Mutex::new(item))),
    };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| ShellError::eval(format!("cannot start SSH runtime: {}", error)))?;

    let result = runtime.block_on(async {
        let mut server_config = russh::server::Config {
            keys: vec![host_key],
            auth_rejection_time: std::time::Duration::from_secs(1),
            auth_rejection_time_initial: Some(std::time::Duration::from_secs(0)),
            methods: russh::MethodSet::from(&[russh::MethodKind::PublicKey][..]),
            ..Default::default()
        };
        if let Some(banner) = config.server_id {
            server_config.server_id = russh::SshId::Standard(std::borrow::Cow::Owned(banner));
        }
        let listener = TcpListener::bind(&config.listen_addr)
            .await
            .map_err(|error| {
                ShellError::eval(format!(
                    "cannot bind SSH listener '{}': {}",
                    config.listen_addr, error
                ))
            })?;
        let mut server = BastionServer::new(config.policy, authorized_keys, telemetry.clone());
        eprintln!("eazyshell ssh-serve listening on {}", config.listen_addr);
        server
            .run_on_socket(Arc::new(server_config), &listener)
            .await
            .map_err(|error| ShellError::eval(format!("SSH server error: {}", error)))
    });

    if let Some(t) = telemetry
        && let Ok(mut guard) = t.lock()
    {
        let _ = guard.log_session_close();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::ChannelMsg;
    use russh::client;
    use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};

    struct TestClient;

    impl client::Handler for TestClient {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _server_public_key: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    fn random_ed25519_key() -> PrivateKey {
        match generate_ephemeral_host_key() {
            Ok(k) => k,
            Err(e) => unreachable!("failed to generate key: {}", e),
        }
    }

    #[test]
    fn parse_authorized_keys_rejects_empty_and_invalid() {
        assert!(parse_authorized_keys("\n# comment\n").is_err());
        assert!(parse_authorized_keys("not-a-valid-key").is_err());

        let key = random_ed25519_key();
        let line = match key.public_key().to_openssh() {
            Ok(text) => text,
            Err(e) => unreachable!("to_openssh failed: {}", e),
        };
        let parsed = match parse_authorized_keys(&format!("# header\n{}\n", line)) {
            Ok(items) => items,
            Err(e) => unreachable!("parse failed: {}", e),
        };
        assert_eq!(parsed.len(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ssh_bastion_enforces_key_auth_policy_and_telemetry() {
        let host_key = random_ed25519_key();
        let allowed_key = random_ed25519_key();
        let rogue_key = random_ed25519_key();

        let temp_dir = std::env::temp_dir().join(format!("eazyshell_ssh_{}", std::process::id()));
        if let Err(e) = std::fs::create_dir_all(&temp_dir) {
            unreachable!("create_dir_all failed: {}", e);
        }
        let log_path = temp_dir.join("ssh_audit.jsonl");
        let pub_path = temp_dir.join("ssh_audit.jsonl.pub");

        let policy_toml = r#"
name = "ssh-strict"

[[exec.allow]]
path = "/bin/echo"
check_paths = false

[[exec.allow]]
path = "/usr/bin/echo"
check_paths = false

[sandbox]
enabled = true
strict_landlock = false
allow_exec_child = false
"#;
        let policy = match Policy::from_toml_str(policy_toml) {
            Ok(p) => p,
            Err(e) => unreachable!("policy error: {}", e),
        };
        let telemetry = match Telemetry::from_paths(policy.name(), &log_path, None) {
            Ok(t) => Arc::new(Mutex::new(t)),
            Err(e) => unreachable!("telemetry error: {}", e),
        };

        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => unreachable!("bind failed: {}", e),
        };
        let addr = match listener.local_addr() {
            Ok(a) => a,
            Err(e) => unreachable!("local_addr failed: {}", e),
        };

        let server_cfg = Arc::new(russh::server::Config {
            keys: vec![host_key],
            auth_rejection_time: std::time::Duration::from_millis(50),
            auth_rejection_time_initial: Some(std::time::Duration::from_millis(0)),
            methods: russh::MethodSet::from(&[russh::MethodKind::PublicKey][..]),
            ..Default::default()
        });
        let mut srv = BastionServer::new(
            policy,
            vec![allowed_key.public_key().clone()],
            Some(Arc::clone(&telemetry)),
        );
        let server_task = tokio::spawn(async move {
            let _ = srv.run_on_socket(server_cfg, &listener).await;
        });

        let client_cfg = Arc::new(client::Config::default());
        let mut rogue_session =
            match client::connect(Arc::clone(&client_cfg), addr, TestClient).await {
                Ok(s) => s,
                Err(e) => unreachable!("connect failed: {}", e),
            };
        let rogue_auth = rogue_session
            .authenticate_publickey(
                "bastion",
                PrivateKeyWithHashAlg::new(Arc::new(rogue_key), None),
            )
            .await;
        assert!(matches!(rogue_auth, Ok(res) if !res.success()));

        let mut session = match client::connect(Arc::clone(&client_cfg), addr, TestClient).await {
            Ok(s) => s,
            Err(e) => unreachable!("connect failed: {}", e),
        };
        let auth = match session
            .authenticate_publickey(
                "bastion",
                PrivateKeyWithHashAlg::new(Arc::new(allowed_key), None),
            )
            .await
        {
            Ok(res) => res,
            Err(e) => unreachable!("auth failed: {}", e),
        };
        assert!(auth.success());

        let mut ch1 = match session.channel_open_session().await {
            Ok(c) => c,
            Err(e) => unreachable!("channel open failed: {}", e),
        };
        if let Err(e) = ch1.exec(true, "/bin/echo ssh-ok").await {
            unreachable!("exec failed: {}", e);
        }
        let mut out1 = Vec::new();
        let mut code1 = None;
        while let Some(msg) = ch1.wait().await {
            match msg {
                ChannelMsg::Data { data } => out1.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => code1 = Some(exit_status),
                _ => {}
            }
        }
        assert_eq!(code1, Some(0));
        assert_eq!(String::from_utf8_lossy(&out1), "ssh-ok\n");

        let mut ch2 = match session.channel_open_session().await {
            Ok(c) => c,
            Err(e) => unreachable!("channel open failed: {}", e),
        };
        if let Err(e) = ch2.exec(true, "echo $(id)").await {
            unreachable!("exec failed: {}", e);
        }
        let mut err2 = Vec::new();
        let mut code2 = None;
        while let Some(msg) = ch2.wait().await {
            match msg {
                ChannelMsg::ExtendedData { data, .. } => err2.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => code2 = Some(exit_status),
                _ => {}
            }
        }
        assert_eq!(code2, Some(1));
        assert!(String::from_utf8_lossy(&err2).contains("policy:"));

        let _ = session
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;
        server_task.abort();

        if let Ok(mut guard) = telemetry.lock()
            && let Err(e) = guard.log_session_close()
        {
            unreachable!("session_close failed: {}", e);
        }

        let report = match crate::attest::verify_log(&log_path, Some(&pub_path)) {
            Ok(r) => r,
            Err(e) => unreachable!("verify_log failed: {}", e),
        };
        assert!(report.entries >= 6);
        let log_text = match std::fs::read_to_string(&log_path) {
            Ok(t) => t,
            Err(e) => unreachable!("read_to_string failed: {}", e),
        };
        assert!(log_text.contains("policy_denial"));
        assert!(log_text.contains("ssh-ok"));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
