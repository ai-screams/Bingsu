//! One relay spawn for the command supervisor. The relay's permit and exec frame
//! are written into an empty channel (a pipe; on macOS a socket pair) before
//! the spawn, so a relay that never reads cannot hold the supervisor. The relay always gets descriptors 0, 1
//! and 2 from the spawn actions, whatever the supervisor holds there: 0 is
//! `/dev/null`, 1 the stdout pipe, 2 the status pipe, 3 its input; nothing
//! else crosses (the supervisor's own descriptors are close-on-exec, and
//! macOS spawns with `POSIX_SPAWN_CLOEXEC_DEFAULT`). The environment is empty
//! and the spawn happens in "/"; the relay enters the unit's folder.
use super::collector_process::{OwnedChild, now_ns, pipe};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io,
    os::fd::{AsRawFd, FromRawFd},
};

/// A running relay and the supervisor's ends of its pipes.
pub(crate) struct Spawned {
    pub child: OwnedChild,
    /// Non-blocking read end of the relay's (then the target's) stdout.
    pub stdout: File,
    /// Non-blocking read end of the relay's status pipe: a byte is the
    /// relay's refusal code, end of file without one means the target was
    /// executed (the write end is close-on-exec in the relay).
    pub status: File,
}

fn check(rc: i32) -> io::Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(rc))
    }
}

/// A one-way channel between the helper, the supervisor and the relay,
/// `(read, write)`, both close-on-exec. On Linux a pipe. On macOS a Unix
/// stream socket pair: a pipe there can be as small as 512 bytes when the
/// kernel is short of pipe memory, and then `poll` reports a full pipe as
/// writable (XNU counts at least 16 KiB of room for `POLLOUT`) while every
/// write fails with EAGAIN, so a writer that waits in `poll` spins until its
/// deadline. A socket's `POLLOUT` is exact. An end that closes reads as on a
/// pipe: `POLLIN`/`POLLHUP` and end of file for the reader, `EPIPE` for the
/// writer.
pub(crate) fn channel() -> io::Result<(File, File)> {
    #[cfg(not(target_os = "macos"))]
    return pipe();
    #[cfg(target_os = "macos")]
    {
        let mut fds = [-1; 2];
        // SAFETY: two writable ints for the new descriptors.
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: both descriptors are newly owned and transferred once.
        let read = unsafe { File::from_raw_fd(fds[0]) };
        // SAFETY: the second newly owned descriptor.
        let write = unsafe { File::from_raw_fd(fds[1]) };
        for file in [&read, &write] {
            // SAFETY: live private fd; no unrelated open-file description is changed.
            if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok((read, write))
    }
}

/// The channel for a relay's input (`channel`). On macOS the write end's
/// send buffer is set to `INPUT_BUFFER`: the input is written whole before
/// the relay starts, so it must fit. A refused buffer size is left as the
/// kernel's, so an input that does not fit is refused, never waited for.
fn input_ends() -> io::Result<(File, File)> {
    #[cfg(not(target_os = "macos"))]
    return channel();
    #[cfg(target_os = "macos")]
    {
        let (read, write) = channel()?;
        // SAFETY: the write end made above; reads `INPUT_BUFFER` for its size.
        let _ = unsafe {
            libc::setsockopt(
                write.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&INPUT_BUFFER as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        Ok((read, write))
    }
}

/// The send buffer of the input socket on macOS: twice the largest input, for
/// the kernel's per-message overhead.
#[cfg(target_os = "macos")]
const INPUT_BUFFER: libc::c_int = 2 * bingsu_core::handoff::RELAY_INPUT_MAX as libc::c_int;

/// Spawns `exe` with `args` (argv[0] included) in "/", `input` on
/// descriptor 3. `input` must fit one write into the empty input channel
/// (`input_ends`); a shorter write is an error and nothing is spawned. The relay enters the unit's
/// folder itself: a chdir here would run in the spawn and hold the
/// supervisor on a stopped mount.
///
/// With `cgroup` (Linux, the atomic path) the relay starts inside that
/// cgroup through `clone3(CLONE_INTO_CGROUP)`, so what it forks starts
/// inside it too; only a descendant that cooperates stays there (one may
/// move itself to another cgroup it can write). On any error nothing was
/// spawned.
pub(crate) fn spawn(
    exe: &CStr,
    args: &[Vec<u8>],
    input: &[u8],
    expires_ns: u64,
    go: &dyn Fn() -> bool,
    cgroup: Option<std::os::fd::BorrowedFd<'_>>,
) -> io::Result<Spawned> {
    #[cfg(test)]
    PREPARE.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook();
        }
    });
    let (input_read, input_write) = input_ends()?;
    super::collector_process::nonblocking(&input_write)?;
    // SAFETY: `input` is readable for its length; the pipe is empty.
    let n = unsafe { libc::write(input_write.as_raw_fd(), input.as_ptr().cast(), input.len()) };
    if usize::try_from(n).ok() != Some(input.len()) {
        return Err(io::Error::other(
            "relay input did not fit the input channel",
        ));
    }
    drop(input_write);
    let (stdout, stdout_write) = pipe()?;
    let (status, status_write) = pipe()?;
    super::collector_process::nonblocking(&stdout)?;
    super::collector_process::nonblocking(&status)?;
    // The supervisor's own descriptors are close-on-exec, so nothing but
    // these crosses.
    #[cfg(target_os = "linux")]
    if let Some(cgroup) = cgroup {
        let child = clone_into(
            exe,
            args,
            &[(&stdout_write, 1), (&status_write, 2), (&input_read, 3)],
            Some(cgroup),
            expires_ns,
            go,
        )?;
        return Ok(Spawned {
            child,
            stdout,
            status,
        });
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cgroup;
    // The best-effort path: the relay leads its own process group, so its
    // reap's `killpg` reaches what the target forks without a new session.
    let (child, _) = spawn_with(
        exe,
        args,
        &[(0, libc::O_RDONLY)],
        &[(&stdout_write, 1), (&status_write, 2), (&input_read, 3)],
        c"/",
        false,
        true,
        expires_ns,
        go,
    )?;
    Ok(Spawned {
        child,
        stdout,
        status,
    })
}

/// The supervisor itself, from the helper (`args`: the binary and
/// `__command-v1`): 0 to 2 `/dev/null`, then the grant pipe's read end, the
/// result pipe's write end and the lock copy at 3, 4 and 5, and on the
/// atomic path the session's cgroup parent at 6, in folder "/".
/// Every other helper descriptor is closed.
pub(crate) fn spawn_supervisor(
    exe: &CStr,
    args: &[Vec<u8>],
    grant: &File,
    results: &File,
    lock: &File,
    cgroup: Option<&File>,
    expires_ns: u64,
) -> io::Result<OwnedChild> {
    let mut dups = vec![(grant, 3), (results, 4), (lock, 5)];
    dups.extend(cgroup.map(|c| (c, 6)));
    spawn_with(
        exe,
        args,
        &[
            (0, libc::O_RDONLY),
            (1, libc::O_WRONLY),
            (2, libc::O_WRONLY),
        ],
        &dups,
        c"/",
        true,
        false,
        expires_ns,
        &|| true,
    )
    .map(|(child, _)| child)
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    /// Per clone3 call, in order: an errno to fail with instead (tests only).
    pub(crate) static CLONE3_ERRORS: std::cell::RefCell<std::collections::VecDeque<Option<i32>>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

#[cfg(test)]
thread_local! {
    /// Runs at the start of a relay spawn's preparation (tests only).
    pub(crate) static PREPARE: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

/// One `posix_spawn` with an empty environment and default signals: `nulls`
/// open `/dev/null` at a number, `dups` move a source to a number (sources
/// are first moved above every target), the child starts in `cwd`. With
/// `close_rest` (Linux) every other open descriptor is closed in the child;
/// macOS always spawns with `POSIX_SPAWN_CLOEXEC_DEFAULT`. With `own_group`
/// (a best-effort relay) the child leads a new process group, which its
/// reap ends with `killpg` (OwnedChild::reap; there is no cgroup).
#[allow(clippy::too_many_arguments, reason = "one spawn's fixed inputs")]
fn spawn_with(
    exe: &CStr,
    args: &[Vec<u8>],
    nulls: &[(i32, i32)],
    dups: &[(&File, i32)],
    cwd: &CStr,
    close_rest: bool,
    own_group: bool,
    expires_ns: u64,
    go: &dyn Fn() -> bool,
) -> io::Result<(OwnedChild, Option<u64>)> {
    let words = args
        .iter()
        .map(|w| CString::new(w.as_slice()))
        .collect::<Result<Vec<_>, _>>()?;
    let mut argv: Vec<_> = words.iter().map(|w| w.as_ptr().cast_mut()).collect();
    argv.push(std::ptr::null_mut());
    let mut copies = Vec::new();
    for (file, _) in dups {
        // SAFETY: duplicates a live source above every target number.
        let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh duplicate nothing else owns.
        copies.push(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) });
    }
    // SAFETY: C objects initialized by the corresponding APIs below.
    let mut actions = unsafe { std::mem::zeroed() };
    // SAFETY: writable action storage.
    check(unsafe { libc::posix_spawn_file_actions_init(&mut actions) })?;
    // SAFETY: writable attribute storage.
    let mut attr = unsafe { std::mem::zeroed() };
    // SAFETY: writable attribute storage.
    if let Err(e) = check(unsafe { libc::posix_spawnattr_init(&mut attr) }) {
        // SAFETY: initialized actions, no longer used.
        unsafe { libc::posix_spawn_file_actions_destroy(&mut actions) };
        return Err(e);
    }
    let result = (|| {
        // SAFETY: writable mask storage.
        let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
        // SAFETY: writable mask.
        if unsafe { libc::sigemptyset(&mut mask) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: initialized empty mask resets inherited blocked signals.
        check(unsafe { libc::posix_spawnattr_setsigmask(&mut attr, &mask) })?;
        // SAFETY: writable mask.
        if unsafe { libc::sigfillset(&mut mask) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: every signal to its default in the child.
        check(unsafe { libc::posix_spawnattr_setsigdefault(&mut attr, &mask) })?;
        let flags = libc::POSIX_SPAWN_SETSIGMASK | libc::POSIX_SPAWN_SETSIGDEF;
        #[cfg(target_os = "macos")]
        let flags = flags | libc::POSIX_SPAWN_CLOEXEC_DEFAULT;
        let flags = if own_group {
            // SAFETY: initialized attributes; group 0 is the child's own pid.
            check(unsafe { libc::posix_spawnattr_setpgroup(&mut attr, 0) })?;
            flags | libc::POSIX_SPAWN_SETPGROUP
        } else {
            flags
        };
        // SAFETY: supported child-only flags.
        check(unsafe { libc::posix_spawnattr_setflags(&mut attr, flags as libc::c_short) })?;
        for &(fd, mode) in nulls {
            // SAFETY: fixed path and initialized actions.
            check(unsafe {
                libc::posix_spawn_file_actions_addopen(
                    &mut actions,
                    fd,
                    c"/dev/null".as_ptr(),
                    mode,
                    0,
                )
            })?;
        }
        for (source, (_, target)) in copies.iter().zip(dups) {
            // SAFETY: sources sit above every target, so no dup2 overwrites one.
            check(unsafe {
                libc::posix_spawn_file_actions_adddup2(&mut actions, source.as_raw_fd(), *target)
            })?;
        }
        #[cfg(target_os = "linux")]
        if close_rest {
            let keep = nulls
                .len()
                .max(dups.iter().map(|d| d.1 as usize + 1).max().unwrap_or(0));
            for entry in std::fs::read_dir("/proc/self/fd")? {
                let fd: i32 = entry?
                    .file_name()
                    .to_str()
                    .ok_or_else(|| io::Error::other("fd census"))?
                    .parse()
                    .map_err(io::Error::other)?;
                if fd >= keep as i32 {
                    // SAFETY: kernel-observed descriptor and initialized actions.
                    check(unsafe { libc::posix_spawn_file_actions_addclose(&mut actions, fd) })?;
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = close_rest;
        // SAFETY: NUL-terminated folder, applied in the child before exec.
        check(unsafe { libc::posix_spawn_file_actions_addchdir_np(&mut actions, cwd.as_ptr()) })?;
        // The caller's last word, after every preparation step: false (the
        // helper is gone) spawns nothing.
        if !go() {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        let mut pid = 0;
        let spawn_enter = now_ns().ok();
        // SAFETY: initialized objects and live NUL-terminated arrays; empty environment.
        check(unsafe {
            libc::posix_spawn(
                &mut pid,
                exe.as_ptr(),
                &actions,
                &attr,
                argv.as_ptr(),
                [std::ptr::null_mut()].as_ptr(),
            )
        })?;
        let child = OwnedChild::attach(pid, expires_ns)?;
        let child = if own_group {
            child.leads_group()
        } else {
            child
        };
        Ok((child, spawn_enter))
    })();
    // SAFETY: initialized actions, no longer used.
    unsafe { libc::posix_spawn_file_actions_destroy(&mut actions) };
    // SAFETY: initialized attributes, no longer used.
    unsafe { libc::posix_spawnattr_destroy(&mut attr) };
    result
}

/// The relay's status code when the spawned process could not even exec
/// the relay (`clone3` path; posix_spawn reports that itself). The relay's
/// own codes are 120 to 123.
#[cfg(target_os = "linux")]
pub(crate) const SPAWN_FAILED: u8 = 124;

/// `struct clone_args` up to `cgroup` (CLONE_ARGS_SIZE_VER2, Linux 5.7).
#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}
#[cfg(target_os = "linux")]
const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

/// `clone3(CLONE_PIDFD [| CLONE_INTO_CGROUP])` with fork semantics, then in
/// the child only `dup2`, `chdir("/")` and `execve` with an empty
/// environment: everything they use is made before the call, and nothing
/// in the child allocates or locks. Signals need no reset here: the relay
/// resets every disposition and the mask itself (`relay.rs` reset_signals).
/// `/dev/null` is descriptor 0. An exec failure writes [`SPAWN_FAILED`] to
/// the status pipe (target 2), so it never reads as an executed target.
#[cfg(target_os = "linux")]
fn clone_into(
    exe: &CStr,
    args: &[Vec<u8>],
    dups: &[(&File, i32)],
    cgroup: Option<std::os::fd::BorrowedFd<'_>>,
    expires_ns: u64,
    go: &dyn Fn() -> bool,
) -> io::Result<OwnedChild> {
    use std::os::fd::{AsRawFd as _, OwnedFd};
    let words = args
        .iter()
        .map(|w| CString::new(w.as_slice()))
        .collect::<Result<Vec<_>, _>>()?;
    let mut argv: Vec<*const libc::c_char> = words.iter().map(|w| w.as_ptr()).collect();
    argv.push(std::ptr::null());
    let envp: [*const libc::c_char; 1] = [std::ptr::null()];
    // SAFETY: fixed path; the descriptor is owned below.
    let null = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if null < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh descriptor nothing else owns.
    let null = unsafe { OwnedFd::from_raw_fd(null) };
    // Sources above every target, so no dup2 overwrites one.
    let mut moves = Vec::new();
    for (fd, target) in
        std::iter::once((null.as_raw_fd(), 0)).chain(dups.iter().map(|(f, t)| (f.as_raw_fd(), *t)))
    {
        // SAFETY: duplicates a live source above every target number.
        let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 10) };
        if copy < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh duplicate nothing else owns.
        moves.push((unsafe { OwnedFd::from_raw_fd(copy) }, target));
    }
    let raw: Vec<(i32, i32)> = moves.iter().map(|(f, t)| (f.as_raw_fd(), *t)).collect();
    let status = raw.iter().find(|m| m.1 == 2).map_or(-1, |m| m.0);
    let mut pidfd: i32 = -1;
    let mut a = CloneArgs {
        flags: libc::CLONE_PIDFD as u64,
        pidfd: std::ptr::addr_of_mut!(pidfd) as u64,
        exit_signal: libc::SIGCHLD as u64,
        ..CloneArgs::default()
    };
    if let Some(cg) = cgroup {
        a.flags |= CLONE_INTO_CGROUP;
        a.cgroup = cg.as_raw_fd() as u64;
    }
    if !go() {
        return Err(io::Error::from(io::ErrorKind::Interrupted));
    }
    #[cfg(test)]
    if let Some(errno) = CLONE3_ERRORS.with(|q| q.borrow_mut().pop_front()).flatten() {
        return Err(io::Error::from_raw_os_error(errno));
    }
    // SAFETY: a valid clone_args of its size; without CLONE_VM the child is
    // a copy and runs only async-signal-safe calls on prepared data.
    let pid = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            std::ptr::addr_of_mut!(a),
            std::mem::size_of::<CloneArgs>(),
        )
    };
    if pid == 0 {
        // SAFETY: the child of clone3; prepared arrays and descriptors.
        unsafe { exec_child(&raw, status, exe, &argv, &envp) }
    }
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: clone3 stored a new pidfd that nothing else owns.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
    Ok(OwnedChild::adopt(pid as libc::pid_t, pidfd, expires_ns))
}

/// # Safety
/// Only in the child of [`clone_into`]: no allocation, no lock.
#[cfg(target_os = "linux")]
unsafe fn exec_child(
    moves: &[(i32, i32)],
    status: i32,
    exe: &CStr,
    argv: &[*const libc::c_char],
    envp: &[*const libc::c_char],
) -> ! {
    // No test for a dup2 failure: both numbers are open and the target is
    // below the descriptor limit, so it cannot be made to fail; it reports a
    // spawn failure (fail closed), the same class as the C1 fcntl branch.
    for &(from, to) in moves {
        // SAFETY: both numbers are open in this child.
        if unsafe { libc::dup2(from, to) } < 0 {
            // SAFETY: still the child of clone_into.
            unsafe { spawn_failed(status) }
        }
    }
    // A copy of the whole caller: any descriptor open there without
    // close-on-exec (another thread's, at this instant) would cross. Every
    // number above 3 goes, as the supervisor's own spawn does (close_rest);
    // from here the status pipe is fd 2. close_range is in every kernel the
    // atomic path runs on (5.9; the path needs 5.14). No test for its
    // failure: it cannot fail on that range; it reports a spawn failure.
    // SAFETY: closes only this child's descriptors.
    if unsafe { libc::syscall(libc::SYS_close_range, 4u32, u32::MAX, 0u32) } != 0 {
        // SAFETY: still the child of clone_into.
        unsafe { spawn_failed(2) }
    }
    // SAFETY: NUL-terminated fixed path.
    if unsafe { libc::chdir(c"/".as_ptr()) } == 0 {
        // SAFETY: NUL-terminated path and NULL-terminated arrays made before clone3.
        unsafe { libc::execve(exe.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
    }
    // SAFETY: still the child of clone_into.
    unsafe { spawn_failed(2) }
}

/// # Safety
/// Only in the child of [`clone_into`].
#[cfg(target_os = "linux")]
unsafe fn spawn_failed(status: i32) -> ! {
    let code = [SPAWN_FAILED];
    // SAFETY: one byte from a live buffer to the status pipe's source copy.
    unsafe { libc::write(status, code.as_ptr().cast(), 1) };
    // SAFETY: ends the child without running the parent's exit handlers.
    unsafe { libc::_exit(127) }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;

/// The supervisor's and the relay's descriptor tables on macOS, where
/// `POSIX_SPAWN_CLOEXEC_DEFAULT` alone keeps out what the caller holds
/// without close-on-exec. The tables come from the kernel
/// (`sys::test_fd_table`).
#[cfg(all(test, target_os = "macos"))]
mod macos_tests;

/// C2 timings with the real binaries (Linux): `BINGSU_BIN` names a built
/// `bingsu`. Run with `--ignored --nocapture`; it prints, never asserts.
#[cfg(all(test, target_os = "linux"))]
mod timing;

#[cfg(test)]
mod input_channel;
