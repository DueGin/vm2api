use crate::config::AccountConfig;
use crate::error::KernelError;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::OnceLock;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

pub const BRAND_DENY: &[&str] = &["vm2api", "crag", "cage", "agy", "proxy", "slot"];
const HOST_PREFIXES: &[&str] = &[
    "ws-cedar",
    "dev-river",
    "node-meadow",
    "ws-summit",
    "dev-harbor",
    "node-forest",
];

pub struct SlotSeed(Zeroizing<Vec<u8>>);

impl SlotSeed {
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, KernelError> {
        if bytes.len() < 16 {
            return Err(KernelError::bad_request(
                "slot_seed must contain at least 16 bytes",
            ));
        }
        Ok(Self(Zeroizing::new(bytes)))
    }

    pub fn from_hex_or_raw(raw: &str) -> Result<Self, KernelError> {
        let trimmed = raw.trim();
        if trimmed.len() >= 32
            && trimmed.len().is_multiple_of(2)
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            if let Ok(decoded) = hex::decode(trimmed) {
                return Self::from_bytes(decoded);
            }
        }
        Self::from_bytes(trimmed.as_bytes().to_vec())
    }

    fn derive(&self, domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        hmac_derive(self.0.as_slice(), domain, parts)
    }
}

fn hmac_derive(key: &[u8], domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(domain);
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

pub fn derive_installation_id(slot_seed: &[u8], account_id: &str) -> String {
    let mut bytes = hmac_derive(
        slot_seed,
        b"vm2api:open-agy:installation-id:v1:",
        &[account_id.as_bytes()],
    );
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(bytes[..16].try_into().expect("fixed UUID slice")).to_string()
}

/// Derives a 32-hex Linux `/etc/machine-id` value bound to `(slot_seed, account_id)`.
pub fn derive_machine_id(slot_seed: &[u8], account_id: &str) -> String {
    let bytes = hmac_derive(
        slot_seed,
        b"vm2api:open-agy:machine-id:v1:",
        &[account_id.as_bytes()],
    );
    hex::encode(&bytes[..16])
}

pub fn derive_hostname(slot_seed: &[u8], account_id: &str) -> String {
    let bytes = hmac_derive(
        slot_seed,
        b"vm2api:open-agy:hostname:v1:",
        &[account_id.as_bytes()],
    );
    let idx = u32::from_be_bytes(bytes[0..4].try_into().expect("fixed 4-byte slice")) as usize;
    let prefix = HOST_PREFIXES[idx % HOST_PREFIXES.len()];
    let hostname = format!("{prefix}-{}", hex::encode(&bytes[4..7]));
    assert!(
        !BRAND_DENY
            .iter()
            .any(|word| hostname.to_ascii_lowercase().contains(word))
    );
    hostname
}

pub fn derive_scoped_session_id(
    slot_seed: &[u8],
    account_id: &str,
    raw_conversation_id: &str,
    reset_epoch: u64,
) -> String {
    let epoch = reset_epoch.to_be_bytes();
    hex::encode(hmac_derive(
        slot_seed,
        b"vm2api:open-agy:session:v1:",
        &[
            account_id.as_bytes(),
            b"\0",
            raw_conversation_id.as_bytes(),
            b"\0",
            &epoch,
        ],
    ))
}

/// Derives a one-way domain-separated session salt from a root `slot_seed`, matching
/// Python `scripts/gemini-host.py::derive_open_agy_fingerprint`.
pub fn derive_session_salt(slot_seed: &[u8], account_id: &str) -> String {
    hex::encode(hmac_derive(
        slot_seed,
        b"vm2api:open-agy:session-salt:v1:",
        &[account_id.as_bytes()],
    ))
}

fn process_ephemeral_salt() -> &'static [u8; 32] {
    static EPHEMERAL: OnceLock<[u8; 32]> = OnceLock::new();
    EPHEMERAL.get_or_init(|| {
        let mut buf = [0u8; 32];
        getrandom::getrandom(&mut buf).expect("CSPRNG unavailable");
        buf
    })
}

/// Derives an account-scoped conversation key using `account.session_salt` (preferred,
/// never exposing root `slot_seed` inside sandboxes), then `account.slot_seed`, and
/// finally a process-wide 32-byte CSPRNG ephemeral secret (never observable metadata).
pub fn scoped_conversation_key(
    account: &AccountConfig,
    raw_conversation_id: &str,
    reset_epoch: u64,
) -> String {
    let key_source = account.session_salt.as_ref().or(account.slot_seed.as_ref());
    if let Some(secret) = key_source {
        if let Ok(parsed) = SlotSeed::from_hex_or_raw(secret.expose()) {
            let epoch = reset_epoch.to_be_bytes();
            return hex::encode(parsed.derive(
                b"vm2api:open-agy:session:v1:",
                &[
                    account.account_id.as_bytes(),
                    b"\0",
                    raw_conversation_id.as_bytes(),
                    b"\0",
                    &epoch,
                ],
            ));
        }
    }
    derive_scoped_session_id(
        process_ephemeral_salt(),
        &account.account_id,
        raw_conversation_id,
        reset_epoch,
    )
}

pub fn validate_timezone(value: &str) -> bool {
    if value.is_empty()
        || value.len() > 128
        || value.starts_with('/')
        || value
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return false;
    }
    value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"_+-/.".contains(&byte))
}

pub fn validate_locale(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.@-".contains(&byte))
}

/// Ensures `<gemini_dir>/<app_data_dir>/installation_id` is deterministically seeded
/// before launching `agy`, when `installation_id` or `slot_seed` is configured.
pub fn seed_account_installation_id(account: &AccountConfig) -> Result<Option<String>, KernelError> {
    let derived = account
        .slot_seed
        .as_ref()
        .and_then(|seed| SlotSeed::from_hex_or_raw(seed.expose()).ok())
        .map(|seed| derive_installation_id(seed.0.as_slice(), &account.account_id));
    let configured = account.installation_id.as_deref().filter(|s| !s.trim().is_empty());
    let Some(fallback_derived) = derived.as_deref().or(configured) else {
        return Ok(None);
    };
    let app_dir = account.gemini_dir().join(&account.app_data_dir);
    let written = ensure_installation_id(&app_dir, configured, fallback_derived)?;
    Ok(Some(written))
}

pub fn ensure_installation_id(
    app_data_dir: &Path,
    configured: Option<&str>,
    derived: &str,
) -> Result<String, KernelError> {
    fs::create_dir_all(app_data_dir).map_err(|e| {
        KernelError::bad_request(format!("cannot create agy app data directory: {e}"))
    })?;
    let metadata = fs::symlink_metadata(app_data_dir).map_err(|e| {
        KernelError::bad_request(format!("cannot inspect agy app data directory: {e}"))
    })?;
    let euid = unsafe { libc::geteuid() };
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.mode() & 0o022 != 0
        || (metadata.uid() != euid && metadata.uid() != 0)
    {
        return Err(KernelError::bad_request("agy app data directory is unsafe"));
    }
    let path = app_data_dir.join("installation_id");
    let desired = configured.unwrap_or(derived);
    if !valid_uuid(desired) {
        return Err(KernelError::bad_request("installation_id must be a UUID"));
    }
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(mut file) => {
            let metadata = file.metadata().map_err(|e| {
                KernelError::bad_request(format!("cannot inspect installation_id: {e}"))
            })?;
            if !metadata.is_file()
                || metadata.mode() & 0o022 != 0
                || metadata.len() > 128
                || (metadata.uid() != euid && metadata.uid() != 0)
            {
                return Err(KernelError::bad_request("installation_id file is unsafe"));
            }
            let mut existing = String::new();
            file.read_to_string(&mut existing).map_err(|e| {
                KernelError::bad_request(format!("cannot read installation_id: {e}"))
            })?;
            let existing = existing.trim();
            if !valid_uuid(existing) {
                return Err(KernelError::bad_request("installation_id file is invalid"));
            }
            if existing == desired {
                if metadata.mode() & 0o077 != 0 && metadata.uid() == euid {
                    file.set_permissions(fs::Permissions::from_mode(0o600))
                        .map_err(|e| {
                            KernelError::bad_request(format!("cannot tighten installation_id: {e}"))
                        })?;
                }
                return Ok(existing.to_owned());
            }
            if configured.is_none() {
                return Err(KernelError::bad_request(
                    "existing installation_id does not match derived identity",
                ));
            }
            atomic_replace(&path, desired)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => create_new(&path, desired)?,
        Err(error) => {
            return Err(KernelError::bad_request(format!(
                "cannot safely open installation_id: {error}"
            )));
        }
    }
    Ok(desired.to_owned())
}

fn valid_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|uuid| uuid.get_version_num() == 4)
}

fn create_new(path: &Path, value: &str) -> Result<(), KernelError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| KernelError::bad_request(format!("cannot create installation_id: {e}")))?;
    file.write_all(value.as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|e| KernelError::bad_request(format!("cannot write installation_id: {e}")))?;
    Ok(())
}

fn atomic_replace(path: &Path, value: &str) -> Result<(), KernelError> {
    let parent = path
        .parent()
        .ok_or_else(|| KernelError::bad_request("installation_id has no parent directory"))?;
    let temp = parent.join(format!(
        ".installation_id.{}.{}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temp)?;
        file.write_all(value.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        Ok::<(), std::io::Error>(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result.map_err(|e| KernelError::bad_request(format!("cannot align installation_id: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_stable_scoped_and_valid() {
        let seed = b"a long deterministic test seed";
        let install = derive_installation_id(seed, "account-a");
        assert_eq!(derive_installation_id(seed, "account-a"), install);
        assert_ne!(install, derive_installation_id(seed, "account-b"));
        assert_eq!(
            uuid::Uuid::parse_str(&install).unwrap().get_version_num(),
            4
        );
        let machine_id = derive_machine_id(seed, "account-a");
        assert_eq!(machine_id.len(), 32);
        assert!(machine_id.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(machine_id, derive_machine_id(seed, "account-b"));
        let host = derive_hostname(seed, "account-a");
        for denied in BRAND_DENY {
            assert!(!host.to_ascii_lowercase().contains(denied));
        }
        assert_ne!(
            derive_scoped_session_id(seed, "account-a", "c", 0),
            derive_scoped_session_id(seed, "account-b", "c", 0)
        );
        assert_ne!(
            derive_scoped_session_id(seed, "account-a", "c", 0),
            derive_scoped_session_id(seed, "account-a", "c", 1)
        );
    }

    #[test]
    fn matches_python_gemini_host_canonical_vector() {
        let seed = hex::decode(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        let env_id = "gemini-aaaaaaaaaaaaaaaaaaaaaaaa";
        assert_eq!(
            derive_installation_id(&seed, env_id),
            "88cb80fd-3f8c-498b-8cae-e1d4d5e047a5"
        );
        assert_eq!(
            derive_machine_id(&seed, env_id),
            "dd24257de021cce55e67703ae2d40377"
        );
        assert_eq!(derive_hostname(&seed, env_id), "node-meadow-cbb924");
    }

    #[test]
    fn accepts_and_tightens_0644_installation_id_created_by_agy() {
        let dir = std::env::temp_dir().join(format!(
            "agy-fp-install-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let desired = "12345678-1234-4234-8234-123456789abc";
        let path = dir.join("installation_id");
        fs::write(&path, format!("{desired}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        let out = ensure_installation_id(&dir, Some(desired), desired).unwrap();
        assert_eq!(out, desired);
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);

        // Mismatched 0644 UUID created by `agy` before first turn is atomically replaced at 0600.
        let other = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        fs::write(&path, other).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let out = ensure_installation_id(&dir, Some(desired), desired).unwrap();
        assert_eq!(out, desired);
        assert_eq!(fs::read_to_string(&path).unwrap(), desired);
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);

        // Group-writable 0664 file is still rejected as unsafe.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o664)).unwrap();
        let err = ensure_installation_id(&dir, Some(desired), desired).unwrap_err();
        assert!(err.message.contains("installation_id file is unsafe"));

        let _ = fs::remove_dir_all(&dir);
    }
}
