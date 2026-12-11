// F_SETFL on a kqueue sets O_NONBLOCK and then fails (ENOTTY from the
// file's FIONBIO): the notice writes nothing and still puts the flags
// back. 이것을 실패시키는 것: 켜기가 실패하면 되돌리지 않고 나가는 것(O_NONBLOCK이 남음).
#[cfg(target_os = "macos")]
#[test]
fn a_failed_switch_still_puts_the_flags_back() {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    // SAFETY: kqueue takes no arguments; a new descriptor or -1.
    let raw = unsafe { libc::kqueue() };
    assert!(raw >= 0);
    // SAFETY: `raw` is a new descriptor this test alone owns.
    let kq = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: `kq` is open; F_GETFL only reads its status flags.
    let before = unsafe { libc::fcntl(kq.as_raw_fd(), libc::F_GETFL) };
    assert!(before >= 0 && before & libc::O_NONBLOCK == 0);
    // The shape this test needs: the switch fails with the flag set.
    // SAFETY: as above; F_SETFL adds O_NONBLOCK.
    let set = unsafe { libc::fcntl(kq.as_raw_fd(), libc::F_SETFL, before | libc::O_NONBLOCK) };
    // SAFETY: as above.
    let during = unsafe { libc::fcntl(kq.as_raw_fd(), libc::F_GETFL) };
    assert!(
        set < 0 && during & libc::O_NONBLOCK != 0,
        "{set} {during:#x}"
    );
    // SAFETY: as above; the flags F_GETFL read, which this fails to put
    // back as well, with the flags back.
    unsafe { libc::fcntl(kq.as_raw_fd(), libc::F_SETFL, before) };
    super::notice_on(kq.as_raw_fd(), b"x");
    // SAFETY: as above.
    let after = unsafe { libc::fcntl(kq.as_raw_fd(), libc::F_GETFL) };
    assert_eq!(after, before);
}

// The deadline's notice goes out without waiting, and stderr's open file
// description, which the process shares with its parent (here a pipe this
// test holds a copy of), is left blocking as it came.
// 이것을 실패시키는 것: 알림 뒤 O_NONBLOCK을 되돌리지 않는 것(셸의 터미널이 non-blocking으로 남음).
#[test]
fn the_deadline_notice_leaves_stderr_as_it_was() {
    let _inherited_fds = crate::commands::sys::test_inherited_fd_lock();
    use std::io::Read;
    use std::os::fd::AsRawFd;
    let (mut reader, writer) = std::io::pipe().unwrap();
    let shared = writer.try_clone().unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "commands::ctx::tests::deadline_child",
            "--ignored",
            "--nocapture",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(shared)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(3));
    // SAFETY: `writer` is open; F_GETFL only reads its status flags.
    let flags = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0);
    assert_eq!(flags & libc::O_NONBLOCK, 0, "stderr left non-blocking");
    drop(writer);
    let mut said = String::new();
    reader.read_to_string(&mut said).unwrap();
    assert!(said.contains("bingsu: test deadline\n"), "{said}");
}
