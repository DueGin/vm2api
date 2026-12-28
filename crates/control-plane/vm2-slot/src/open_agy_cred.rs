//! The Google credential files of a Docker Open AGY slot
//! (`vms/<id>/cli-home/.gemini/antigravity-cli/`).
//!
//! `agy` and `kin-agy-kernel` pick one of two layouts: the presence of the session marker selects
//! the unified token file, whatever it contains. So one layout is written at a time and the other
//! one's files are removed. The directory belongs to the guest: every step works on a pinned
//! directory descriptor and never follows a link the guest could have put there.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{Error, ErrorKind, Read as _, Result, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use crate::env::SlotEnv;
use crate::jscompat_local::json::JsValue;
use crate::runfiles::{ensure_open_agy_child_dir, ensure_open_agy_dir};

const TOKEN: &CStr = c"antigravity-oauth-token";
const UNIFIED: &CStr = c"antigravity-oauth-token-unified";
const MARKER: &CStr = c"antigravity-oauth-token-unified-session";
/// `isolation.rs` refuses a larger credential file.
pub const MAX_CREDENTIAL_BYTES: usize = 65_536;

/// One credential as it is on disk.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredCredential {
    pub unified: bool,
    pub body: String,
}

impl std::fmt::Debug for StoredCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredCredential")
            .field("unified", &self.unified)
            .finish_non_exhaustive()
    }
}

struct CredentialDir {
    dir: File,
    owner: Option<(u32, u32)>,
}

impl CredentialDir {
    /// Open (creating what is missing) the slot's credential directory, `0700` and slot owned.
    fn open(project_root: &str, vm: &JsValue, env: &SlotEnv) -> Result<Self> {
        let id = vm.get("id").and_then(JsValue::as_str).unwrap_or_default();
        if !crate::vm_file::is_valid_vm_id(id) {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "invalid Open AGY slot id",
            ));
        }
        let owner = if crate::util::running_as_root() {
            let ids = crate::owner::slot_runtime_owner(vm, env).ids();
            Some(ids.ok_or_else(|| Error::other("invalid Open AGY runtime uid/gid"))?)
        } else {
            None
        };
        let home = crate::naming::slot_paths(project_root, id, vm, env).home_dir;
        let home = ensure_open_agy_dir(Path::new(&home), 0o700, owner)?;
        let gemini = ensure_open_agy_child_dir(&home, c".gemini", owner)?;
        let dir = ensure_open_agy_child_dir(&gemini, c"antigravity-cli", owner)?;
        Ok(Self { dir, owner })
    }

    fn open_file(&self, name: &CStr, flags: libc::c_int) -> Result<File> {
        // SAFETY: the directory descriptor and the NUL-terminated name outlive the call; a
        // successful descriptor is owned by the returned `File` only.
        let fd = unsafe {
            libc::openat(
                self.dir.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// `true` when the entry existed.
    fn remove(&self, name: &CStr) -> Result<bool> {
        // SAFETY: as in `open_file`.
        if unsafe { libc::unlinkat(self.dir.as_raw_fd(), name.as_ptr(), 0) } == 0 {
            return Ok(true);
        }
        match Error::last_os_error() {
            e if e.kind() == ErrorKind::NotFound => Ok(false),
            e => Err(e),
        }
    }

    /// Replace `name` atomically: the content, owner and mode are final before it appears.
    fn write(&self, name: &CStr, body: &[u8]) -> Result<()> {
        let tmp = CString::new(format!(
            "{}.{}.tmp",
            name.to_string_lossy(),
            crate::util::random_hex(16)?
        ))?;
        let mut file = self.open_file(&tmp, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
        let written = (|| {
            file.write_all(body)?;
            if let Some((uid, gid)) = self.owner {
                std::os::unix::fs::fchown(&file, Some(uid), Some(gid))?;
            }
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            file.sync_all()?;
            let dir = self.dir.as_raw_fd();
            // SAFETY: as in `open_file`.
            if unsafe { libc::renameat(dir, tmp.as_ptr(), dir, name.as_ptr()) } < 0 {
                return Err(Error::last_os_error());
            }
            Ok(())
        })();
        if written.is_err() {
            let _ = self.remove(&tmp);
        }
        written
    }

    fn read(&self, name: &CStr) -> Result<Option<String>> {
        let file = match self.open_file(name, libc::O_RDONLY) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        if !meta.is_file() || meta.mode() & 0o077 != 0 {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "unsafe Open AGY credential file",
            ));
        }
        let mut body = String::new();
        file.take(MAX_CREDENTIAL_BYTES as u64 + 1)
            .read_to_string(&mut body)?;
        if body.len() > MAX_CREDENTIAL_BYTES {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "Open AGY credential exceeds size limit",
            ));
        }
        Ok(Some(body))
    }

    fn exists(&self, name: &CStr) -> bool {
        // SAFETY: as in `open_file`; `stat` is only written to.
        unsafe {
            let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            libc::fstatat(
                self.dir.as_raw_fd(),
                name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            ) == 0
        }
    }
}

/// Store `body` as the slot's only credential.
pub fn write_credential(
    project_root: &str,
    vm: &JsValue,
    env: &SlotEnv,
    unified: bool,
    body: &str,
) -> Result<()> {
    if body.len() > MAX_CREDENTIAL_BYTES {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "Open AGY credential exceeds size limit",
        ));
    }
    let dir = CredentialDir::open(project_root, vm, env)?;
    if unified {
        dir.write(UNIFIED, body.as_bytes())?;
        dir.write(MARKER, b"")?;
        dir.remove(TOKEN)?;
    } else {
        dir.write(TOKEN, body.as_bytes())?;
        // The marker goes first: with it, the removed file would still be the selected one.
        dir.remove(MARKER)?;
        dir.remove(UNIFIED)?;
    }
    Ok(())
}

/// The credential `agy` would use, `None` when the slot has none.
pub fn read_credential(
    project_root: &str,
    vm: &JsValue,
    env: &SlotEnv,
) -> Result<Option<StoredCredential>> {
    let dir = CredentialDir::open(project_root, vm, env)?;
    let unified = dir.exists(MARKER) || !dir.exists(TOKEN);
    let body = dir.read(if unified { UNIFIED } else { TOKEN })?;
    Ok(body
        .filter(|body| !body.trim().is_empty())
        .map(|body| StoredCredential { unified, body }))
}

/// Remove every credential file of the slot; returns the names that were there.
pub fn clear_credential(
    project_root: &str,
    vm: &JsValue,
    env: &SlotEnv,
) -> Result<Vec<&'static str>> {
    let dir = CredentialDir::open(project_root, vm, env)?;
    let mut removed = Vec::new();
    for name in [MARKER, UNIFIED, TOKEN] {
        if dir.remove(name)? {
            removed.push(name.to_str().expect("ASCII name"));
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Slot {
        root: PathBuf,
        vm: JsValue,
    }

    impl Slot {
        fn new() -> Self {
            let name = format!("vm2-agy-cred-{}", crate::util::random_hex(8).unwrap());
            let vm = serde_json::json!({"id": "vm-7", "platform": "google"});
            Self {
                root: std::env::temp_dir().join(name),
                vm: crate::json_bridge::from_serde(&vm),
            }
        }
        fn root(&self) -> &str {
            self.root.to_str().unwrap()
        }
        fn dir(&self) -> PathBuf {
            self.root
                .join("vms/vm-7/cli-home/.gemini/antigravity-cli")
        }
        fn files(&self) -> Vec<String> {
            let mut names: Vec<_> = std::fs::read_dir(self.dir())
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for Slot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn only_the_last_written_layout_stays() {
        let slot = Slot::new();
        let env = SlotEnv::empty();
        assert_eq!(read_credential(slot.root(), &slot.vm, &env).unwrap(), None);
        for (unified, files) in [
            (false, vec!["antigravity-oauth-token"]),
            (
                true,
                vec![
                    "antigravity-oauth-token-unified",
                    "antigravity-oauth-token-unified-session",
                ],
            ),
            (false, vec!["antigravity-oauth-token"]),
        ] {
            let body = format!(r#"{{"refresh_token":"rt-{unified}"}}"#);
            write_credential(slot.root(), &slot.vm, &env, unified, &body).unwrap();
            assert_eq!(slot.files(), files);
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            for name in files {
                assert_eq!(mode(&slot.dir().join(name)), 0o600);
            }
            assert_eq!(mode(&slot.dir()), 0o700);
            assert_eq!(mode(slot.dir().parent().unwrap()), 0o700);
            let read = read_credential(slot.root(), &slot.vm, &env).unwrap();
            assert_eq!(read, Some(StoredCredential { unified, body }));
        }
        assert_eq!(
            clear_credential(slot.root(), &slot.vm, &env).unwrap(),
            ["antigravity-oauth-token"]
        );
        assert!(slot.files().is_empty());
        assert!(
            clear_credential(slot.root(), &slot.vm, &env)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn links_planted_by_the_guest_are_never_followed() {
        let slot = Slot::new();
        let env = SlotEnv::empty();
        let outside = slot.root.join("outside");
        std::fs::create_dir_all(slot.dir()).unwrap();
        std::fs::write(&outside, "keep").unwrap();
        std::os::unix::fs::symlink(&outside, slot.dir().join("antigravity-oauth-token")).unwrap();
        assert!(read_credential(slot.root(), &slot.vm, &env).is_err());
        write_credential(slot.root(), &slot.vm, &env, false, "{}").unwrap();
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep");

        let gemini = slot.dir().parent().unwrap().to_path_buf();
        std::fs::remove_dir_all(&gemini).unwrap();
        std::os::unix::fs::symlink(&slot.root, &gemini).unwrap();
        assert!(write_credential(slot.root(), &slot.vm, &env, false, "{}").is_err());
        assert!(!slot.root.join("antigravity-cli").exists());
    }
}
