//! A packaged Concord pins the library to the SHA-256 it was built with, as FlClash's Helper pins
//! the Core it starts with privileges: a library swapped in beside the Core must not run in it.
//! The bytes are checked, then loaded from where nobody else can change them: an anonymous
//! memfd on Linux, elsewhere a directory made new for this process that only it may write.

use std::fs;
use std::io::{self, Write as _};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::LoadError;

/// `CONCORD_TSNET_SHA256` when Concord was built: `build.rs` sets it for a `CONCORD_TSNET_REQUIRED`
/// build, to nothing where the library cannot be swapped; else the host, whose empty value
/// `build.rs` refuses. Unset in development, where the library loads unchecked.
const PINNED: Option<&str> = pin(option_env!("CONCORD_TSNET_SHA256"));

const fn pin(variable: Option<&str>) -> Option<&str> {
    match variable {
        Some(pin) if !pin.is_empty() => Some(pin),
        _ => None,
    }
}
#[cfg(any(not(target_os = "linux"), test))]
const STAGE_PREFIX: &str = "concord-tsnet-";

pub(crate) enum Opened {
    Loaded(libloading::Library),
    /// Nothing loadable at this path; the next candidate may have it.
    Missing(String),
}

pub(crate) fn open(path: &Path, elevated: bool) -> Result<Opened, LoadError> {
    let Some(pinned) = PINNED else {
        // SAFETY: the library is Concord's own Go build; loading runs the Go runtime's
        // initialisers, which start its threads and touch no state of this process.
        return Ok(match unsafe { libloading::Library::new(path) } {
            Ok(lib) => Opened::Loaded(lib),
            Err(err) => Opened::Missing(format!("{}: {err}", path.display())),
        });
    };
    let bytes = match read_file(path) {
        Ok(bytes) => bytes,
        Err(err) => return Ok(Opened::Missing(format!("{}: {err}", path.display()))),
    };
    check(path, &bytes, pinned, elevated)?;
    load(&bytes)
        .map(Opened::Loaded)
        .map_err(|err| LoadError::Stage(err.to_string()))
}

fn read_file(path: &Path) -> io::Result<Vec<u8>> {
    use std::io::Read as _;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let mut file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Elevated, it keeps the hash it found to itself: the file may be one only root may read.
fn check(path: &Path, bytes: &[u8], pinned: &'static str, elevated: bool) -> Result<(), LoadError> {
    let found: String = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if found.eq_ignore_ascii_case(pinned) {
        return Ok(());
    }
    Err(LoadError::Mismatch {
        path: path.display().to_string(),
        found: (!elevated).then_some(found),
        pinned,
    })
}

#[cfg(target_os = "linux")]
fn load(bytes: &[u8]) -> io::Result<libloading::Library> {
    use std::os::fd::{AsRawFd, FromRawFd};
    // SAFETY: a valid NUL-terminated name and flags; the result is checked below.
    let fd = unsafe { libc::memfd_create(c"concord-tsnet".as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just created and nothing else owns it.
    let mut file = unsafe { fs::File::from_raw_fd(fd) };
    file.write_all(bytes)?;
    let path = format!("/proc/self/fd/{}", file.as_raw_fd());
    // SAFETY: as in `open`; the bytes are the checked library, which nobody else can reach.
    unsafe { libloading::Library::new(path) }.map_err(io::Error::other)
}

#[cfg(not(target_os = "linux"))]
fn load(bytes: &[u8]) -> io::Result<libloading::Library> {
    let root = stage_root(concord_platform::is_setuid_elevated())?;
    let copy = stage(bytes, &root)?;
    // SAFETY: as in `open`; the copy is the checked library in a directory only this process's
    // user may write.
    let lib = unsafe { libloading::Library::new(&copy) }.map_err(io::Error::other)?;
    remove_stale(&root, copy.parent());
    Ok(lib)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn stage_root(elevated: bool) -> io::Result<std::path::PathBuf> {
    if elevated {
        trusted_root(&own_temp_dir()?)
    } else {
        Ok(std::env::temp_dir())
    }
}

#[cfg(windows)]
fn stage_root(_elevated: bool) -> io::Result<std::path::PathBuf> {
    Ok(std::env::temp_dir())
}

/// Kept per user under `/var/folders`, not taken from the environment the caller set.
#[cfg(target_vendor = "apple")]
fn own_temp_dir() -> io::Result<std::path::PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let mut buf = vec![0u8; 1024];
    // SAFETY: `buf` is writable for its whole length, which is passed with it.
    let len = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    if len > buf.len() {
        return Err(io::Error::other(
            "the temporary directory's path is too long",
        ));
    }
    buf.truncate(len - 1);
    Ok(std::ffi::OsString::from_vec(buf).into())
}

#[cfg(all(unix, not(any(target_os = "linux", target_vendor = "apple"))))]
fn own_temp_dir() -> io::Result<std::path::PathBuf> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "no directory to stage the library in that only this user may change",
    ))
}

/// Refused unless root or this user owns each level, so nobody else can replace what is staged.
#[cfg(all(unix, any(not(target_os = "linux"), test)))]
fn trusted_root(dir: &Path) -> io::Result<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    let resolved = fs::canonicalize(dir)?;
    for dir in resolved.ancestors() {
        let meta = fs::metadata(dir)?;
        if (meta.uid() != 0 && meta.uid() != euid) || meta.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} may be changed by other users", dir.display()),
            ));
        }
    }
    Ok(resolved)
}

/// Writes the checked bytes into a directory made new for this process under `temp`.
#[cfg(any(not(target_os = "linux"), test))]
fn stage(bytes: &[u8], temp: &Path) -> io::Result<std::path::PathBuf> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    let dir = temp.join(format!("{STAGE_PREFIX}{}-{stamp}", std::process::id()));
    private_dir(&dir)?;
    let copy = dir.join(crate::LIBRARY_NAME);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o500);
    }
    options.open(&copy)?.write_all(bytes)?;
    Ok(copy)
}

/// Copies other starts left, once this one loaded its own (`keep`). A copy another process
/// staged and has yet to load goes too, and that process then fails to load: it takes two
/// processes loading for the first time at once. A copy another process has loaded stays
/// mapped on Unix; on Windows it cannot be removed and goes at a later start.
#[cfg(any(not(target_os = "linux"), test))]
fn remove_stale(temp: &Path, keep: Option<&Path>) {
    let Ok(entries) = fs::read_dir(temp) else {
        return;
    };
    for entry in entries.flatten() {
        let ours = entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(STAGE_PREFIX));
        if ours && Some(entry.path().as_path()) != keep && owned(&entry.path()) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

#[cfg(all(unix, any(not(target_os = "linux"), test)))]
fn owned(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions.
    fs::symlink_metadata(path)
        .is_ok_and(|meta| meta.is_dir() && meta.uid() == unsafe { libc::geteuid() })
}

#[cfg(all(unix, any(not(target_os = "linux"), test)))]
fn private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(dir)
}

#[cfg(any(windows, test))]
fn is_matching_windows_owner(owner_sid: &str, current_sid: &str, elevated: bool) -> bool {
    const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
    owner_sid.eq_ignore_ascii_case(current_sid)
        || (elevated && owner_sid.eq_ignore_ascii_case(ADMINISTRATORS_SID))
}

#[cfg(windows)]
fn dir_owner_sid(path: &Path) -> io::Result<Option<String>> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL,
    };

    struct LocalMem(*mut c_void);
    impl Drop for LocalMem {
        fn drop(&mut self) {
            // SAFETY: pointer came from Win32 `GetSecurityInfo` or `ConvertSidToStringSidW`.
            unsafe {
                LocalFree(self.0);
            }
        }
    }

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: `wide` is NUL-terminated; handle is validated before wrapping in `OwnedHandle`.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a valid freshly opened handle from `CreateFileW`.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };

    let mut owner: PSID = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `handle` is open; `owner` points into `descriptor`, which `_sd` frees on drop.
    let status = unsafe {
        GetSecurityInfo(
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    let _sd = LocalMem(descriptor);
    if status != ERROR_SUCCESS || owner.is_null() {
        return Ok(None);
    }

    let mut sid_wide: *mut u16 = null_mut();
    // SAFETY: `owner` is a valid SID inside `descriptor`; `sid_wide` is freed via `_sid_mem`.
    let ok = unsafe { ConvertSidToStringSidW(owner, &mut sid_wide) };
    if ok == 0 || sid_wide.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _sid_mem = LocalMem(sid_wide.cast());
    // SAFETY: `ConvertSidToStringSidW` writes a NUL-terminated UTF-16 string.
    let slice = unsafe {
        let mut len = 0usize;
        while *sid_wide.add(len) != 0 {
            len += 1;
        }
        std::slice::from_raw_parts(sid_wide, len)
    };
    Ok(Some(String::from_utf16_lossy(slice)))
}

#[cfg(windows)]
fn owned(path: &Path) -> bool {
    if !fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir()) {
        return false;
    }
    let Ok(current_sid) = concord_platform::HomeDir::current_windows_sid() else {
        return false;
    };
    let Ok(Some(owner_sid)) = dir_owner_sid(path) else {
        return false;
    };
    is_matching_windows_owner(
        &owner_sid,
        &current_sid,
        concord_platform::HomeDir::process_is_elevated(),
    )
}

/// A protected DACL for SYSTEM, Administrators and the directory's owner, inherited by the copy:
/// the rights FlClash's Helper requires of its own install directory.
#[cfg(windows)]
fn private_dir(dir: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

    let sddl: Vec<u16> = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)\0"
        .encode_utf16()
        .collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `sddl` is NUL-terminated and `descriptor` receives a LocalAlloc'd descriptor,
    // freed below.
    let parsed = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if parsed == 0 {
        return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: `wide` is NUL-terminated and `attributes` points to a live descriptor.
    let made = unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) };
    let err = io::Error::last_os_error();
    // SAFETY: `descriptor` came from the conversion above and is not used after this.
    unsafe { LocalFree(descriptor) };
    if made == 0 { Err(err) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_build_script_leaves_empty_is_no_pin() {
        assert_eq!(pin(Some("")), None);
        assert_eq!(pin(None), None);
        assert_eq!(pin(Some("ab")), Some("ab"));
    }

    #[test]
    fn a_library_that_does_not_match_its_pin_is_refused() {
        let bytes = b"not the library";
        let pin = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert!(matches!(
            check(Path::new("lib"), bytes, pin, false),
            Err(LoadError::Mismatch { found: Some(_), .. })
        ));
        assert!(matches!(
            check(Path::new("lib"), bytes, pin, true),
            Err(LoadError::Mismatch { found: None, .. })
        ));
        assert!(check(Path::new("lib"), b"", pin, true).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn only_a_regular_file_is_read_as_the_library() {
        use std::os::unix::fs::symlink;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let temp = tempfile::tempdir().unwrap();
        let fifo = temp.path().join("fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.unwrap().success());
        let fifo_link = temp.path().join("fifo-link");
        symlink(&fifo, &fifo_link).unwrap();
        assert!(read_file(&fifo).is_err());
        assert!(read_file(&fifo_link).is_err());
        assert!(read_file(temp.path()).is_err());

        let file = temp.path().join("lib");
        fs::write(&file, b"library").unwrap();
        let file_link = temp.path().join("file-link");
        symlink(&file, &file_link).unwrap();
        assert_eq!(read_file(&file).unwrap(), b"library");
        assert_eq!(read_file(&file_link).unwrap(), b"library");

        let target = temp.path().join("swap");
        let stage_link = temp.path().join("swap-next");
        symlink(&file, &target).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let swapper = {
            let stop = stop.clone();
            let (file, fifo, target, stage_link) = (file, fifo, target.clone(), stage_link);
            std::thread::spawn(move || {
                let mut to_fifo = true;
                while !stop.load(Ordering::Relaxed) {
                    let _ = fs::remove_file(&stage_link);
                    let src = if to_fifo { &fifo } else { &file };
                    if symlink(src, &stage_link).is_ok() {
                        let _ = fs::rename(&stage_link, &target);
                    }
                    to_fifo = !to_fifo;
                }
            })
        };
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let reader = {
            let target = target.clone();
            std::thread::spawn(move || {
                for _ in 0..400 {
                    if let Ok(bytes) = read_file(&target) {
                        assert_eq!(bytes, b"library");
                    }
                }
                let _ = done_tx.send(());
            })
        };
        let finished = done_rx.recv_timeout(Duration::from_secs(2)).is_ok();
        stop.store(true, Ordering::Relaxed);
        let _ = swapper.join();
        if finished {
            reader.join().unwrap();
        }
        assert!(finished, "read_file blocked on a path swapped to a FIFO");
    }

    #[test]
    fn a_copy_lands_in_a_fresh_private_directory_and_old_ones_go_once_it_is_loaded() {
        let temp = tempfile::tempdir().unwrap();
        let stale = temp.path().join(format!("{STAGE_PREFIX}1"));
        fs::create_dir(&stale).unwrap();
        fs::write(stale.join(crate::LIBRARY_NAME), b"old").unwrap();
        let unrelated = temp.path().join("other");
        fs::create_dir(&unrelated).unwrap();

        let copy = stage(b"library", temp.path()).unwrap();
        assert_eq!(fs::read(&copy).unwrap(), b"library");
        assert!(stale.exists(), "a copy goes only once this one is loaded");
        remove_stale(temp.path(), copy.parent());
        assert!(!stale.exists() && unrelated.exists() && copy.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(copy.parent().unwrap())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(dir_mode & 0o777, 0o700);
            let file_mode = fs::metadata(&copy).unwrap().permissions().mode();
            assert_eq!(file_mode & 0o777, 0o500);
        }
        let again = stage(b"again", temp.path()).unwrap();
        assert!(copy.exists(), "staging leaves another start's copy alone");
        remove_stale(temp.path(), again.parent());
        assert!(!copy.exists() && again.exists());
    }

    #[cfg(unix)]
    #[test]
    fn an_elevated_copy_is_staged_only_where_nobody_else_may_write_it_or_above_it() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |dir: &Path, mode| fs::set_permissions(dir, fs::Permissions::from_mode(mode));
        let temp = tempfile::tempdir().unwrap();
        let open = temp.path().join("open");
        let inner = open.join("inner");
        fs::create_dir_all(&inner).unwrap();
        mode(&open, 0o777).unwrap();
        mode(&inner, 0o700).unwrap();
        let open_canonical = fs::canonicalize(&open).unwrap().display().to_string();
        for refused in [&open, &inner] {
            let err = trusted_root(refused).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(
                err.to_string(),
                format!("{open_canonical} may be changed by other users"),
            );
        }
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn only_root_acting_for_a_user_stages_outside_tmpdir_not_setgid_or_another_user() {
        assert!(!concord_platform::is_setuid_elevated());
        let own = fs::canonicalize(own_temp_dir().unwrap()).unwrap();
        let tmp = std::env::temp_dir();
        assert_eq!(
            stage_root(concord_platform::is_setuid_elevated_for(0, 501)).unwrap(),
            own
        );
        for (euid, uid) in [(0, 0), (502, 501), (501, 501)] {
            assert_eq!(
                stage_root(concord_platform::is_setuid_elevated_for(euid, uid)).unwrap(),
                tmp,
                "euid={euid}, uid={uid}",
            );
        }
    }

    #[test]
    fn windows_owner_matching_rejects_foreign_users_even_when_elevated() {
        const SYSTEM: &str = "S-1-5-18";
        const ADMINS: &str = "S-1-5-32-544";
        const ALICE: &str = "S-1-5-21-1-2-3-1001";
        const BOB: &str = "S-1-5-21-1-2-3-1002";

        assert!(is_matching_windows_owner(ALICE, ALICE, false));
        assert!(is_matching_windows_owner(
            &ALICE.to_ascii_lowercase(),
            ALICE,
            false
        ));
        assert!(!is_matching_windows_owner(BOB, ALICE, false));
        assert!(!is_matching_windows_owner(ADMINS, ALICE, false));

        assert!(is_matching_windows_owner(SYSTEM, SYSTEM, true));
        assert!(is_matching_windows_owner(ADMINS, SYSTEM, true));
        assert!(!is_matching_windows_owner(ALICE, SYSTEM, true));
    }

    #[cfg(windows)]
    #[test]
    fn owned_accepts_own_temp_dir_and_rejects_files() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("not-a-dir");
        fs::write(&file, b"x").unwrap();
        assert!(owned(temp.path()));
        assert!(!owned(&file));
    }
}
