use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use blake3::Hasher;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Map, Value};

use crate::error::ShellError;

const HASH_LEN: usize = 32;
const GENESIS_HASH: [u8; HASH_LEN] = [0u8; HASH_LEN];

pub struct AuditChain {
    file: File,
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
    key_id: String,
    prev_hash: [u8; HASH_LEN],
    count: u64,
}

pub struct VerifyReport {
    pub entries: u64,
    pub checkpoints: u64,
    pub final_hash: String,
}

impl AuditChain {
    pub fn open(log_path: &Path, key_path: Option<&Path>) -> Result<Self, ShellError> {
        let signing_key = match key_path {
            Some(path) => load_signing_key(path)?,
            None => generate_signing_key()?,
        };
        let verifying_key = signing_key.verifying_key();
        let key_id = key_id_for(&verifying_key);
        write_public_key(log_path, &verifying_key)?;

        let (prev_hash, _) = read_tail_hash(log_path)?;
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(log_path)
            .map_err(|error| {
                ShellError::eval(format!(
                    "cannot open audit log '{}': {}",
                    log_path.display(),
                    error
                ))
            })?;

        Ok(AuditChain {
            file,
            signing_key,
            verifying_key,
            key_id,
            prev_hash,
            count: count_entries(log_path)?,
        })
    }

    pub fn append(&mut self, payload: &Value) -> Result<[u8; HASH_LEN], ShellError> {
        let canonical = serde_json::to_vec(payload)
            .map_err(|error| ShellError::eval(format!("cannot encode audit event: {}", error)))?;
        let mut hasher = Hasher::new();
        hasher.update(&self.prev_hash);
        hasher.update(&canonical);
        let entry_hash = *hasher.finalize().as_bytes();
        let signature = self.signing_key.sign(entry_hash.as_slice());

        let mut record = Map::new();
        record.insert("payload".to_string(), payload.clone());
        record.insert(
            "prev_hash".to_string(),
            Value::String(hex::encode(self.prev_hash)),
        );
        record.insert(
            "entry_hash".to_string(),
            Value::String(hex::encode(entry_hash)),
        );
        record.insert(
            "signature".to_string(),
            Value::String(hex::encode(signature.to_bytes())),
        );
        record.insert("key_id".to_string(), Value::String(self.key_id.clone()));

        let line = serde_json::to_string(&Value::Object(record))
            .map_err(|error| ShellError::eval(format!("cannot encode audit record: {}", error)))?;
        self.file
            .write_all(line.as_bytes())
            .and_then(|_| self.file.write_all(b"\n"))
            .and_then(|_| self.file.flush())
            .map_err(|error| ShellError::eval(format!("cannot write audit log: {}", error)))?;

        self.prev_hash = entry_hash;
        self.count = self.count.saturating_add(1);
        Ok(entry_hash)
    }

    pub fn sync(&self) -> Result<(), ShellError> {
        self.file
            .sync_data()
            .map_err(|error| ShellError::eval(format!("cannot sync audit log: {}", error)))
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn last_hash_hex(&self) -> String {
        hex::encode(self.prev_hash)
    }

    pub fn pubkey_hex(&self) -> String {
        hex::encode(self.verifying_key.to_bytes())
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }
}

pub fn verify_log(log_path: &Path, pubkey_path: Option<&Path>) -> Result<VerifyReport, ShellError> {
    let key_path =
        pubkey_path.ok_or_else(|| ShellError::eval("verify-log requires --pubkey <key>"))?;
    let verifying_key = load_verifying_key(key_path)?;
    let expected_key_id = key_id_for(&verifying_key);
    let file = File::open(log_path).map_err(|error| {
        ShellError::eval(format!(
            "cannot open audit log '{}': {}",
            log_path.display(),
            error
        ))
    })?;
    let reader = BufReader::new(file);

    let mut expected_prev = GENESIS_HASH;
    let mut entries: u64 = 0;
    let mut checkpoints: u64 = 0;
    let mut final_hash = GENESIS_HASH;
    let mut saw_close = false;
    let mut last_kind = String::new();

    for (index, line) in reader.lines().enumerate() {
        let line_number = index.saturating_add(1);
        let line = line.map_err(|error| {
            ShellError::eval(format!(
                "cannot read audit log line {}: {}",
                line_number, error
            ))
        })?;
        if line.trim().is_empty() {
            continue;
        }
        let record: Value = serde_json::from_str(&line).map_err(|error| {
            ShellError::eval(format!(
                "entry {} is not valid JSON: {}",
                line_number, error
            ))
        })?;
        let object = record.as_object().ok_or_else(|| {
            ShellError::eval(format!("entry {} is not a JSON object", line_number))
        })?;

        let payload = object
            .get("payload")
            .ok_or_else(|| ShellError::eval(format!("entry {} lacks payload", line_number)))?;
        let prev_hex = object
            .get("prev_hash")
            .and_then(Value::as_str)
            .ok_or_else(|| ShellError::eval(format!("entry {} lacks prev_hash", line_number)))?;
        let entry_hex = object
            .get("entry_hash")
            .and_then(Value::as_str)
            .ok_or_else(|| ShellError::eval(format!("entry {} lacks entry_hash", line_number)))?;
        let signature_hex = object
            .get("signature")
            .and_then(Value::as_str)
            .ok_or_else(|| ShellError::eval(format!("entry {} lacks signature", line_number)))?;
        let key_id = object
            .get("key_id")
            .and_then(Value::as_str)
            .ok_or_else(|| ShellError::eval(format!("entry {} lacks key_id", line_number)))?;

        if key_id != expected_key_id {
            return Err(ShellError::eval(format!(
                "entry {} uses key '{}' but verifying key is '{}'",
                line_number, key_id, expected_key_id
            )));
        }

        let prev_hash = decode_hash(prev_hex, line_number, "prev_hash")?;
        let stored_hash = decode_hash(entry_hex, line_number, "entry_hash")?;

        if prev_hash != expected_prev {
            let reason = if entries == 0 {
                "genesis hash mismatch"
            } else {
                "chain link mismatch: entry was deleted, reordered, or modified"
            };
            return Err(ShellError::eval(format!(
                "entry {}: {}",
                line_number, reason
            )));
        }

        let canonical = serde_json::to_vec(payload).map_err(|error| {
            ShellError::eval(format!(
                "entry {} payload cannot be canonicalized: {}",
                line_number, error
            ))
        })?;
        let mut hasher = Hasher::new();
        hasher.update(&prev_hash);
        hasher.update(&canonical);
        let computed = *hasher.finalize().as_bytes();
        if computed != stored_hash {
            return Err(ShellError::eval(format!(
                "entry {}: payload hash mismatch",
                line_number
            )));
        }

        let signature_bytes = hex::decode(signature_hex).map_err(|_| {
            ShellError::eval(format!("entry {}: signature is not valid hex", line_number))
        })?;
        let signature_array: [u8; 64] = signature_bytes.as_slice().try_into().map_err(|_| {
            ShellError::eval(format!("entry {}: signature has wrong length", line_number))
        })?;
        let signature = Signature::from_bytes(&signature_array);
        verifying_key
            .verify_strict(stored_hash.as_slice(), &signature)
            .map_err(|_| {
                ShellError::eval(format!(
                    "entry {}: Ed25519 signature is invalid",
                    line_number
                ))
            })?;

        let event_kind = payload
            .get("unmapped")
            .and_then(|value| value.get("event_kind"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if event_kind == "checkpoint" {
            checkpoints = checkpoints.saturating_add(1);
        }
        if event_kind == "session_close" {
            saw_close = true;
        }
        last_kind = event_kind.to_string();

        entries = entries.saturating_add(1);
        expected_prev = stored_hash;
        final_hash = stored_hash;
    }

    if entries == 0 {
        return Err(ShellError::eval("audit log is empty"));
    }
    if !saw_close {
        return Err(ShellError::eval(
            "audit log is truncated: final session_close entry is missing",
        ));
    }
    if last_kind != "session_close" {
        return Err(ShellError::eval(
            "audit log is truncated: entries follow the final session_close event",
        ));
    }

    Ok(VerifyReport {
        entries,
        checkpoints,
        final_hash: hex::encode(final_hash),
    })
}

fn read_tail_hash(path: &Path) -> Result<([u8; HASH_LEN], bool), ShellError> {
    if !path.exists() {
        return Ok((GENESIS_HASH, false));
    }
    let file = File::open(path).map_err(|error| {
        ShellError::eval(format!(
            "cannot read existing audit log '{}': {}",
            path.display(),
            error
        ))
    })?;
    let reader = BufReader::new(file);
    let mut tail: Option<[u8; HASH_LEN]> = None;
    for (index, line) in reader.lines().enumerate() {
        let line_number = index.saturating_add(1);
        let line = line.map_err(|error| {
            ShellError::eval(format!(
                "cannot read audit log line {}: {}",
                line_number, error
            ))
        })?;
        if line.trim().is_empty() {
            continue;
        }
        let record: Value = serde_json::from_str(&line).map_err(|error| {
            ShellError::eval(format!(
                "existing audit log entry {} is invalid: {}",
                line_number, error
            ))
        })?;
        let entry_hex = record
            .get("entry_hash")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ShellError::eval(format!(
                    "existing audit log entry {} lacks entry_hash",
                    line_number
                ))
            })?;
        tail = Some(decode_hash(entry_hex, line_number, "entry_hash")?);
    }
    Ok((tail.unwrap_or(GENESIS_HASH), tail.is_some()))
}

fn count_entries(path: &Path) -> Result<u64, ShellError> {
    if !path.exists() {
        return Ok(0);
    }
    let file = File::open(path).map_err(|error| {
        ShellError::eval(format!(
            "cannot count audit log '{}': {}",
            path.display(),
            error
        ))
    })?;
    let reader = BufReader::new(file);
    let mut count = 0u64;
    for line in reader.lines() {
        let line =
            line.map_err(|error| ShellError::eval(format!("cannot read audit log: {}", error)))?;
        if !line.trim().is_empty() {
            count = count.saturating_add(1);
        }
    }
    Ok(count)
}

fn load_signing_key(path: &Path) -> Result<SigningKey, ShellError> {
    let bytes = read_key_file(path)?;
    let seed = parse_key_bytes(&bytes)?;
    Ok(SigningKey::from_bytes(&seed))
}

fn load_verifying_key(path: &Path) -> Result<VerifyingKey, ShellError> {
    let bytes = read_key_file(path)?;
    let key = parse_key_bytes(&bytes)?;
    VerifyingKey::from_bytes(&key)
        .map_err(|error| ShellError::eval(format!("invalid Ed25519 public key: {}", error)))
}

fn read_key_file(path: &Path) -> Result<Vec<u8>, ShellError> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|mut file| file.read_to_end(&mut bytes))
        .map_err(|error| {
            ShellError::eval(format!("cannot read key '{}': {}", path.display(), error))
        })?;
    Ok(bytes)
}

fn parse_key_bytes(bytes: &[u8]) -> Result<[u8; 32], ShellError> {
    if bytes.len() == 32 {
        return bytes
            .try_into()
            .map_err(|_| ShellError::eval("key has wrong length"));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| ShellError::eval("key file is neither 32 raw bytes nor hex"))?;
    let trimmed = text.trim();
    if trimmed.len() != 64 {
        return Err(ShellError::eval(
            "Ed25519 key must be 32 raw bytes or 64 hex characters",
        ));
    }
    let decoded =
        hex::decode(trimmed).map_err(|_| ShellError::eval("Ed25519 key is not valid hex"))?;
    decoded
        .as_slice()
        .try_into()
        .map_err(|_| ShellError::eval("decoded Ed25519 key has wrong length"))
}

fn generate_signing_key() -> Result<SigningKey, ShellError> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)
        .map_err(|error| ShellError::eval(format!("cannot obtain OS randomness: {}", error)))?;
    Ok(SigningKey::from_bytes(&seed))
}

fn key_id_for(key: &VerifyingKey) -> String {
    let digest = blake3::hash(&key.to_bytes());
    let encoded = hex::encode(digest.as_bytes());
    encoded.get(..16).unwrap_or("0000000000000000").to_string()
}

fn write_public_key(log_path: &Path, key: &VerifyingKey) -> Result<(), ShellError> {
    let pub_path = public_key_path(log_path);
    let encoded = hex::encode(key.to_bytes());
    if pub_path.exists() {
        let existing = read_key_file(&pub_path)?;
        let existing_key = parse_key_bytes(&existing)?;
        if existing_key != key.to_bytes() {
            return Err(ShellError::eval(format!(
                "audit log '{}' is bound to a different signing key",
                log_path.display()
            )));
        }
        return Ok(());
    }
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o644)
        .open(&pub_path)
        .map_err(|error| {
            ShellError::eval(format!(
                "cannot write public key '{}': {}",
                pub_path.display(),
                error
            ))
        })?;
    file.write_all(encoded.as_bytes())
        .and_then(|_| file.write_all(b"\n"))
        .and_then(|_| file.flush())
        .map_err(|error| {
            ShellError::eval(format!(
                "cannot write public key '{}': {}",
                pub_path.display(),
                error
            ))
        })
}

fn public_key_path(log_path: &Path) -> PathBuf {
    let mut name = log_path.as_os_str().to_os_string();
    name.push(".pub");
    PathBuf::from(name)
}

fn decode_hash(text: &str, line_number: usize, field: &str) -> Result<[u8; HASH_LEN], ShellError> {
    let bytes = hex::decode(text).map_err(|_| {
        ShellError::eval(format!("entry {}: {} is not valid hex", line_number, field))
    })?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| ShellError::eval(format!("entry {}: {} has wrong length", line_number, field)))
}
