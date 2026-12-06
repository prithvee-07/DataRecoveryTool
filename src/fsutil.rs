//! Centralized filesystem policy: hardened opening and descriptor-anchored
//! destination operations shared by scan, manifest handling, and export
//! (PRODUCTION.md: "Centralize safe file opening and publication"). **Added in
//! Task 4.** Linux only (see `docs/PRODUCT.md`).
//!
//! The staging, publication, and cleanup primitives operate through a verified
//! directory descriptor using `openat`/`linkat`/`unlinkat`, so they are not
//! vulnerable to a path component being swapped between checks and use
//! (`SECURITY.md`, Destination). Publication is an atomic no-replace `linkat`,
//! which fails rather than overwriting an existing entry (including a symlink or
//! hard link) at the target name.

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::raw::{c_char, c_int, c_uint};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// How many unique staging names to try before giving up.
const STAGING_ATTEMPTS: u32 = 8;

// Linux open flags (asm-generic values; x86_64/aarch64/riscv/…).
const O_RDWR: c_int = 0o2;
const O_CREAT: c_int = 0o100;
const O_EXCL: c_int = 0o200;
const O_NONBLOCK: c_int = 0o4000;
const O_DIRECTORY: c_int = 0o200000;
const O_NOFOLLOW: c_int = 0o400000;
const O_CLOEXEC: c_int = 0o2000000;

// The libc symbols below are provided by the C runtime linked into every Rust
// binary; declaring them directly avoids a third-party dependency for Task 1's
// zero-dependency scaffold. A security reviewer may prefer a vetted syscall
// crate (libc/rustix) once dependencies are introduced.
extern "C" {
    fn openat(dirfd: c_int, pathname: *const c_char, flags: c_int, ...) -> c_int;
    fn linkat(
        olddirfd: c_int,
        oldpath: *const c_char,
        newdirfd: c_int,
        newpath: *const c_char,
        flags: c_int,
    ) -> c_int;
    fn unlinkat(dirfd: c_int, pathname: *const c_char, flags: c_int) -> c_int;
    fn geteuid() -> c_uint;
}

/// The effective user ID of the current process.
pub(crate) fn euid() -> u32 {
    // SAFETY: `geteuid` takes no arguments, cannot fail, and has no side effects.
    unsafe { geteuid() }
}

/// Open a regular file read-only, rejecting all symlinked components
/// (`O_NOFOLLOW`) and avoiding a block on a FIFO (`O_NONBLOCK`), then confirm it
/// is a regular file via the opened descriptor.
pub(crate) fn open_regular_readonly(path: &Path) -> io::Result<File> {
    let (parent, name) = path
        .parent()
        .zip(path.file_name())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "expected a file path"))?;
    let directory = open_directory(parent)?;
    let file = open_component(&directory, name.as_bytes(), 0)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

/// Walk from the root or current directory without following symlinks.
pub(crate) fn open_directory(path: &Path) -> io::Result<File> {
    let mut directory = OpenOptions::new()
        .read(true)
        .custom_flags(O_DIRECTORY)
        .open(if path.is_absolute() { "/" } else { "." })?;
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(_) | Component::ParentDir => {
                directory =
                    open_component(&directory, component.as_os_str().as_bytes(), O_DIRECTORY)?;
            }
            Component::Prefix(_) => unreachable!("Linux paths have no prefix"),
        }
    }
    Ok(directory)
}

fn open_component(directory: &File, name: &[u8], flags: c_int) -> io::Result<File> {
    let name = CString::new(name)?;
    let flags = flags | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
    // SAFETY: Both arguments remain live through openat, and flags cannot create a file.
    let fd = unsafe { openat(directory.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a fresh owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Create a private staging file inside `dir` with the exclusive, no-follow
/// flags required for safe publication. The file is opened read-write (so the
/// caller can verify its bytes without reopening) with mode `0600`.
pub(crate) fn create_staging(dir: &File, name: &str) -> io::Result<File> {
    let cname = cstring(name)?;
    let flags = O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC;
    // SAFETY: `dir` owns a valid directory descriptor for its whole borrow;
    // `cname` is a valid NUL-terminated C string that outlives the call. The
    // returned fd is wrapped in a `File` that takes sole ownership of it.
    let fd = unsafe { openat(dir.as_raw_fd(), cname.as_ptr(), flags, 0o600 as c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh, owned descriptor returned by `openat` above.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Publish `staging_name` as `final_name` within `dir` using an atomic
/// no-replace hard link. Fails with [`io::ErrorKind::AlreadyExists`] if an entry
/// already exists at `final_name`.
pub(crate) fn publish_no_replace(
    dir: &File,
    staging_name: &str,
    final_name: &str,
) -> io::Result<()> {
    let from = cstring(staging_name)?;
    let to = cstring(final_name)?;
    let dirfd = dir.as_raw_fd();
    // SAFETY: `dirfd` is valid for the borrow of `dir`; `from`/`to` are valid
    // NUL-terminated C strings that outlive the call.
    let rc = unsafe { linkat(dirfd, from.as_ptr(), dirfd, to.as_ptr(), 0) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Remove `name` from `dir` (used to clean up staging files). Anchored to the
/// directory descriptor so it can never resolve to another directory's entry.
pub(crate) fn remove_staging(dir: &File, name: &str) -> io::Result<()> {
    let cname = cstring(name)?;
    // SAFETY: `dir` owns a valid descriptor for its borrow; `cname` is a valid
    // NUL-terminated C string that outlives the call.
    let rc = unsafe { unlinkat(dir.as_raw_fd(), cname.as_ptr(), 0) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Flush a directory's entries to stable storage.
pub(crate) fn fsync_dir(dir: &File) -> io::Result<()> {
    dir.sync_all()
}

fn cstring(name: &str) -> io::Result<CString> {
    CString::new(name).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "path component contains a NUL byte",
        )
    })
}

/// Create a private staging file in `dir` under a unique, unpredictable name,
/// retrying on the (unlikely) event of a name collision. Returns the open file
/// and its name within the directory.
pub(crate) fn create_staging_unique(dir: &File) -> io::Result<(File, String)> {
    for _ in 0..STAGING_ATTEMPTS {
        let name = staging_name();
        match create_staging(dir, &name) {
            Ok(file) => return Ok((file, name)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not create a unique staging file",
    ))
}

fn staging_name() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!(".data-recovery.tmp.{}.{nanos}.{n}", std::process::id())
}

/// Removes a staging file on drop unless [`StagingGuard::disarm`]ed, so a handled
/// failure never leaves an incomplete file behind.
pub(crate) struct StagingGuard<'a> {
    dir: &'a File,
    name: String,
    armed: bool,
}

impl<'a> StagingGuard<'a> {
    pub(crate) fn new(dir: &'a File, name: String) -> Self {
        StagingGuard {
            dir,
            name,
            armed: true,
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = remove_staging(self.dir, &self.name);
        }
    }
}
