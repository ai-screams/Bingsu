/// macOS tests: a small HFS+ disk image attached at `<dir>/mount`, with
/// ownership off (`hdiutil attach -owners off`) or remounted `noexec`
/// (`mount -u`, the user's own mount), detached on drop.
#[cfg(all(test, target_os = "macos"))]
pub struct TestVolume {
    pub mount: std::path::PathBuf,
}

#[cfg(all(test, target_os = "macos"))]
impl TestVolume {
    pub fn new(dir: &std::path::Path, owners: bool, noexec: bool) -> Self {
        let _spawn = test_inherited_fd_lock();
        let image = dir.join("volume.dmg");
        let mount = dir.join("mount");
        std::fs::create_dir_all(&mount).unwrap();
        let run = |args: &[&std::ffi::OsStr]| {
            let out = std::process::Command::new(args[0])
                .args(&args[1..])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let o = std::ffi::OsStr::new;
        run(&[
            o("/usr/bin/hdiutil"),
            o("create"),
            o("-quiet"),
            o("-size"),
            o("4m"),
            o("-fs"),
            o("HFS+"),
            o("-volname"),
            o("bingsu-test"),
            image.as_os_str(),
        ]);
        run(&[
            o("/usr/bin/hdiutil"),
            o("attach"),
            o("-quiet"),
            o("-nobrowse"),
            o("-noautoopen"),
            o("-owners"),
            o(if owners { "on" } else { "off" }),
            o("-mountpoint"),
            mount.as_os_str(),
            image.as_os_str(),
        ]);
        if noexec {
            run(&[
                o("/sbin/mount"),
                o("-u"),
                o("-o"),
                o("noexec,nobrowse"),
                mount.as_os_str(),
            ]);
        }
        Self { mount }
    }
}

#[cfg(all(test, target_os = "macos"))]
impl Drop for TestVolume {
    fn drop(&mut self) {
        let _spawn = test_inherited_fd_lock();
        let _ = std::process::Command::new("/usr/bin/hdiutil")
            .args(["detach", "-quiet", "-force"])
            .arg(&self.mount)
            .output();
    }
}

/// Sets (`on`) or removes a file capability on `path` (root only):
/// `vfs_cap_data` revision 2 with CAP_NET_RAW (13) permitted, not effective.
#[cfg(all(test, target_os = "linux"))]
pub fn test_set_file_capability(path: &std::path::Path, on: bool) {
    use std::os::unix::ffi::OsStrExt as _;
    let mut cap = [0u8; 20];
    cap[..4].copy_from_slice(&0x0200_0000u32.to_le_bytes());
    cap[4..8].copy_from_slice(&(1u32 << 13).to_le_bytes());
    let name = c"security.capability";
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let rc = if on {
        // SAFETY: NUL-terminated names and a buffer of the given length.
        unsafe {
            libc::setxattr(
                path.as_ptr(),
                name.as_ptr(),
                cap.as_ptr().cast(),
                cap.len(),
                0,
            )
        }
    } else {
        // SAFETY: NUL-terminated names.
        unsafe { libc::removexattr(path.as_ptr(), name.as_ptr()) }
    };
    assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
}

/// Serialize all child-spawning tests with fixtures owning close-only locks.
#[cfg(test)]
pub fn test_inherited_fd_lock() -> std::sync::MutexGuard<'static, ()> {
    // Even Command/posix_spawn can retain another thread's CLOEXEC descriptors
    // between fork and exec. Hold this for the whole test, before creating any
    // fixtures, until children are reaped and close-only locks are dropped.
    // Isolated --exact child tests have their own process-local mutex.
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Each open descriptor of `pid` and its kind ("vnode", "socket", "pipe",
/// or "other"), by number, from the kernel's table (tests). A spawned
/// child's table is final when `posix_spawn` returns: XNU returns after the
/// new image is in place.
#[cfg(all(test, target_os = "macos"))]
pub fn test_fd_table(pid: libc::pid_t) -> Vec<(i32, &'static str)> {
    let mut table = [libc::proc_fdinfo {
        proc_fd: -1,
        proc_fdtype: 0,
    }; 64];
    let size = std::mem::size_of_val(&table) as libc::c_int;
    // SAFETY: `table` is writable for `size` bytes.
    let n = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDLISTFDS,
            0,
            table.as_mut_ptr().cast(),
            size,
        )
    };
    // A full buffer may have cut the table short.
    assert!(n > 0 && n < size, "{n}");
    let count = n as usize / std::mem::size_of::<libc::proc_fdinfo>();
    let mut seen: Vec<_> = table[..count]
        .iter()
        .map(|f| {
            let kind = match f.proc_fdtype as libc::c_int {
                libc::PROX_FDTYPE_VNODE => "vnode",
                libc::PROX_FDTYPE_SOCKET => "socket",
                libc::PROX_FDTYPE_PIPE => "pipe",
                _ => "other",
            };
            (f.proc_fd, kind)
        })
        .collect();
    seen.sort_unstable();
    seen
}

/// The folder `pid` runs in, from the kernel (tests).
#[cfg(all(test, target_os = "macos"))]
pub fn test_cwd(pid: libc::pid_t) -> String {
    // SAFETY: a zeroed proc_vnodepathinfo is a valid out-parameter.
    let mut info: libc::proc_vnodepathinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of_val(&info) as libc::c_int;
    // SAFETY: `info` is writable for `size` bytes.
    let n = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDVNODEPATHINFO,
            0,
            (&mut info as *mut libc::proc_vnodepathinfo).cast(),
            size,
        )
    };
    assert_eq!(n, size);
    let path: Vec<u8> = info
        .pvi_cdir
        .vip_path
        .iter()
        .flatten()
        .map(|&c| c as u8)
        .take_while(|&c| c != 0)
        .collect();
    String::from_utf8_lossy(&path).into_owned()
}

/// A descriptor without close-on-exec at `at` or above, as another thread
/// or the shell may leave one in the helper (tests; hold
/// `test_inherited_fd_lock` while it is open).
#[cfg(all(test, target_os = "macos"))]
pub fn test_inheritable_fd(at: i32) -> std::os::fd::OwnedFd {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    // SAFETY: NUL-terminated fixed path; the descriptor is owned at once.
    let null = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    assert!(null >= 0, "{}", std::io::Error::last_os_error());
    // SAFETY: a fresh descriptor nothing else owns.
    let null = unsafe { OwnedFd::from_raw_fd(null) };
    // SAFETY: `null` is open; F_DUPFD leaves the copy inheritable.
    let fd = unsafe { libc::fcntl(null.as_raw_fd(), libc::F_DUPFD, at) };
    assert!(fd >= at, "{fd}");
    // SAFETY: a fresh duplicate nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: a flag query on an open descriptor.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    assert_eq!(flags, 0, "the descriptor must be inheritable");
    fd
}

/// Keep inherited descriptors alive before exec without running Rust in the
/// child of a multithreaded test process. SIGKILL also skips all destructors.
#[cfg(test)]
pub struct PausedFork(libc::pid_t);
#[cfg(test)]
impl PausedFork {
    pub fn new() -> Self {
        // SAFETY: the child calls only async-signal-safe pause; it never
        // allocates, unwinds, or returns to the test harness after fork.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
        if pid == 0 {
            loop {
                // SAFETY: pause has no pointer arguments or preconditions.
                unsafe { libc::pause() };
            }
        }
        Self(pid)
    }
}
#[cfg(test)]
impl Drop for PausedFork {
    fn drop(&mut self) {
        // SAFETY: this guard owns the live, unreaped child PID.
        assert_eq!(unsafe { libc::kill(self.0, libc::SIGKILL) }, 0);
        loop {
            // SAFETY: null status is allowed; this guard alone reaps the child.
            let rc = unsafe { libc::waitpid(self.0, std::ptr::null_mut(), 0) };
            if rc == self.0 {
                break;
            }
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EINTR)
            );
        }
    }
}
