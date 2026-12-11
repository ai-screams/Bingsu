use super::*;
use std::io::{Error, ErrorKind};

// 이것을 실패시키는 것: `tcsetattr`가 EINTR로 끊겼을 때 다시 시도하지 않는 것(터미널이 raw로 남음), 다른
// 오류에서 계속 시도하는 것, 계속 끊기면 끝없이 시도하는 것, 성공을 실패로 알리는 것.
#[test]
fn restoring_retries_an_interrupted_call() {
    let mut n = 0;
    assert!(restore_with(|| {
        n += 1;
        if n < 3 {
            Err(Error::from(ErrorKind::Interrupted))
        } else {
            Ok(())
        }
    }));
    assert_eq!(n, 3);
    let mut n = 0;
    assert!(!restore_with(|| {
        n += 1;
        Err(Error::from_raw_os_error(libc::EINVAL))
    }));
    assert_eq!(n, 1);
    let mut n = 0;
    assert!(!restore_with(|| {
        n += 1;
        Err(Error::from(ErrorKind::Interrupted))
    }));
    assert_eq!(n, RESTORE_TRIES);
}

// 이것을 실패시키는 것: 응답을 받은 뒤에 온 정지 요청(신호)을 무시하고 응답을 쓰는 것.
#[test]
fn a_stop_request_wins_over_an_answer() {
    let answer = || Answer::Reply(b"x".to_vec());
    assert_eq!(settle(answer(), true), Answer::Cancelled);
    assert_eq!(settle(Answer::Silent, true), Answer::Cancelled);
    assert_eq!(settle(answer(), false), answer());
    assert_eq!(settle(Answer::Silent, false), Answer::Silent);
}

// 이것을 실패시키는 것: 읽을 수 있다는데 0바이트(끊긴 터미널)를 끝으로 보지 않고 마감까지 되풀이하는 것,
// 응답 앞에 친 글자 속에서 응답을 못 찾는 것, 0x03을 취소로 치지 않는 것, 입력 상한을 넘겨도 계속 읽는 것.
#[test]
fn reading_a_reply_ends_on_hang_up_cancel_answer_and_flood() {
    // A hung-up terminal is readable and gives nothing: one read, then silence.
    let mut reads = 0;
    let mut waits = 0;
    let got = read_reply(
        ReplyEnd::Osc(b"11;"),
        || {
            waits += 1;
            waits < 6
        },
        |_| {
            reads += 1;
            Ok(0)
        },
    );
    assert_eq!(got, Answer::Silent);
    assert_eq!(reads, 1);
    // Typed-ahead input, then the answer in two pieces.
    let mut pieces: Vec<&[u8]> = vec![b"ls\r\x1b]11;rgb:00", b"00/0000/0000\x07"];
    let got = read_reply(
        ReplyEnd::Osc(b"11;"),
        || true,
        |b| {
            let p = pieces.remove(0);
            b[..p.len()].copy_from_slice(p);
            Ok(p.len())
        },
    );
    assert_eq!(
        got,
        Answer::Reply(b"\x1b]11;rgb:0000/0000/0000\x07".to_vec())
    );
    // Ctrl-C.
    let got = read_reply(
        ReplyEnd::Osc(b"11;"),
        || true,
        |b| {
            b[0] = 0x03;
            Ok(1)
        },
    );
    assert_eq!(got, Answer::Cancelled);
    // Input that never makes an answer stops at the cap.
    let mut total = 0;
    let got = read_reply(
        ReplyEnd::Osc(b"11;"),
        || true,
        |b| {
            b.fill(b'x');
            total += b.len();
            // Bounded, so that a loop without the cap ends in an error.
            if total > 100 * ReplyEnd::Osc(b"11;").input_cap() {
                return Err(Error::from_raw_os_error(libc::EIO));
            }
            Ok(b.len())
        },
    );
    assert_eq!(got, Answer::Silent);
    assert!(total <= ReplyEnd::Osc(b"11;").input_cap() + 64, "{total}");
    // Time ran out.
    assert_eq!(
        read_reply(ReplyEnd::Osc(b"11;"), || false, |_| Ok(0)),
        Answer::Silent
    );
}

// OSC 11 replies found as `osc11::find_reply` finds them: the generic
// finder replaced it for `bingsu setup`.
// 이것을 실패시키는 것: 앞 글자를 건너뛰지 않는 것, BEL이나 ESC \ 하나만 끝으로 보는 것, 첫 도입부가 아닌
// 곳부터 읽는 것, 끝나지 않은 응답을 돌려주는 것.
#[test]
fn the_osc_finder_agrees_with_the_osc_11_finder() {
    let cases: &[&[u8]] = &[
        b"\x1b]11;rgb:0000/0000/0000\x07",
        b"\x1b]11;rgb:ffff/ffff/ffff\x1b\\",
        b"ls\r\x1b]11;rgb:1e1e/1e1e/2e2e\x1b\\tail",
        b"\x1b]11;rgb:00",
        b"\x1b]11;\x1b]11;rgb:1/2/3\x07",
        b"\x1b]10;rgb:1/2/3\x07\x1b]11;rgb:4/5/6\x07",
        b"\x1b]11;\\x\x07",
        b"\x1b]11;\x1b\x07",
        b"\x1b]1",
        b"",
        b"\x9d11;rgb:1/2/3\x9c",
    ];
    for &case in cases {
        assert_eq!(
            find_answer(case, ReplyEnd::Osc(b"11;")),
            bingsu_core::color::osc11::find_reply(case),
            "{case:?}"
        );
    }
}

// 이것을 실패시키는 것: 다른 최종 바이트의 CSI(화살표 키 ESC [ A)를 응답으로 받는 것, 앞의 다른 OSC를
// 받는 것(접두를 보지 않음), 끝나지 않은 CSI를 돌려주는 것, 8비트 CSI(0x9b)를 받는 것.
#[test]
fn finders_skip_other_sequences() {
    let csi = ReplyEnd::Csi(b'R');
    assert_eq!(find_answer(b"\x1b[12;40R", csi), Some(&b"\x1b[12;40R"[..]));
    assert_eq!(
        find_answer(b"\x1b[Ax\x1b[1;5D\x1b[3;7R", csi),
        Some(&b"\x1b[3;7R"[..])
    );
    assert_eq!(find_answer(b"\x1b[12;4", csi), None);
    assert_eq!(find_answer(b"\x1b[\x1b[2;2R", csi), Some(&b"\x1b[2;2R"[..]));
    assert_eq!(find_answer(b"\x9b2;2R", csi), None);
    assert_eq!(find_answer(b"\x1b[ R", csi), Some(&b"\x1b[ R"[..]));
    let osc = ReplyEnd::Osc(b"11;");
    assert_eq!(
        find_answer(b"\x1b[5;1R\x1b]10;rgb:1/1/1\x07\x1b]11;rgb:2/2/2\x07", osc),
        Some(&b"\x1b]11;rgb:2/2/2\x07"[..])
    );
}

// 이것을 실패시키는 것: 응답 길이 상한을 보지 않는 것, 두 종류의 상한을 바꿔 쓰는 것.
#[test]
fn a_reply_over_its_cap_is_no_reply() {
    let mut long_csi = b"\x1b[".to_vec();
    long_csi.resize(CSI_REPLY_MAX - 1, b'1');
    long_csi.push(b'R');
    let mut too_long_csi = long_csi.clone();
    too_long_csi.insert(2, b'1');
    let mut long_osc = b"\x1b]11;".to_vec();
    long_osc.resize(REPLY_MAX - 1, b'0');
    long_osc.push(0x07);
    let mut too_long_osc = long_osc.clone();
    too_long_osc.insert(5, b'0');
    for (end, reply, fits) in [
        (ReplyEnd::Csi(b'R'), &long_csi, true),
        (ReplyEnd::Csi(b'R'), &too_long_csi, false),
        (ReplyEnd::Osc(b"11;"), &long_osc, true),
        (ReplyEnd::Osc(b"11;"), &too_long_osc, false),
    ] {
        let mut sent = 0;
        let got = read_reply(
            end,
            || true,
            |b| {
                let n = (reply.len() - sent).min(b.len());
                b[..n].copy_from_slice(&reply[sent..sent + n]);
                sent += n;
                Ok(n)
            },
        );
        let want = if fits {
            Answer::Reply(reply.clone())
        } else {
            Answer::Silent
        };
        assert_eq!(got, want, "{end:?} {}", reply.len());
    }
}

// 이것을 실패시키는 것: EINTR을 받고 정지 표시를 보지 않고 막힌 쓰기를 다시 하는 것, 부분 쓰기 뒤 나머지를
// 쓰지 않는 것, 정지 표시가 없는데 EINTR에서 그만두는 것.
#[test]
fn an_interrupted_write_checks_the_stop_flag() {
    // The flag is process-wide: this test is the only one that sets it.
    STOP.store(false, Ordering::SeqCst);
    let mut calls = 0;
    let got = write_checked(
        |b| {
            calls += 1;
            match calls {
                1 => Ok(b.len() - 2),
                2 => Err(Error::from(ErrorKind::Interrupted)),
                _ => {
                    assert_eq!(b.len(), 2, "only the rest is written");
                    Ok(b.len())
                }
            }
        },
        || true,
        b"abcdef",
    );
    assert!(matches!(got, Ok(Sent::All)));
    assert_eq!(calls, 3);
    // A stop request during an interrupted write ends it.
    let mut calls = 0;
    let got = write_checked(
        |_| {
            calls += 1;
            STOP.store(true, Ordering::SeqCst);
            // Bounded, so that a loop that ignores the flag ends in an error.
            if calls > 3 {
                return Err(Error::from_raw_os_error(libc::EIO));
            }
            Err(Error::from(ErrorKind::Interrupted))
        },
        || true,
        b"abc",
    );
    STOP.store(false, Ordering::SeqCst);
    assert!(matches!(got, Ok(Sent::Stopped { partial: false })));
    assert_eq!(calls, 1);
    // 이것을 실패시키는 것: 일부를 쓴 뒤의 오류(Ok(0), EIO)를 partial false로 알리는 것(반쪽 escape를 끊지
    // 않음), 아무것도 못 쓴 오류를 true로 알리는 것.
    let got = write_checked(|_| Err(Error::from_raw_os_error(libc::EIO)), || true, b"x");
    assert!(matches!(got, Err(Failed { partial: false, .. })), "{got:?}");
    for after in [Ok(0), Err(Error::from_raw_os_error(libc::EIO))] {
        let mut after = Some(after);
        let mut calls = 0;
        let got = write_checked(
            |b| {
                calls += 1;
                if calls == 1 {
                    Ok(b.len() - 4)
                } else {
                    after.take().unwrap()
                }
            },
            || true,
            b"\x1b]11;?\x1b\\",
        );
        assert!(matches!(got, Err(Failed { partial: true, .. })), "{got:?}");
    }
    // 이것을 실패시키는 것: 터미널이 지금 받지 않을 때(WouldBlock) 기다리지 않고 오류로 끝내는 것, 기다림이
    // 마감으로 끝났는데 계속 쓰는 것, 마감과 정지 요청을 바꿔 알리는 것.
    let (mut calls, mut waits) = (0, 0);
    let got = write_checked(
        |b| {
            calls += 1;
            if calls == 1 {
                Err(Error::from(ErrorKind::WouldBlock))
            } else {
                Ok(b.len())
            }
        },
        || {
            waits += 1;
            true
        },
        b"abc",
    );
    assert!(matches!(got, Ok(Sent::All)));
    assert_eq!((calls, waits), (2, 1));
    for stop in [false, true] {
        let mut calls = 0;
        let got = write_checked(
            |_| {
                calls += 1;
                // Bounded, so that a loop that ignores the deadline ends in an error.
                if calls > 3 {
                    return Err(Error::from_raw_os_error(libc::EIO));
                }
                Err(Error::from(ErrorKind::WouldBlock))
            },
            || {
                STOP.store(stop, Ordering::SeqCst);
                false
            },
            b"abc",
        );
        STOP.store(false, Ordering::SeqCst);
        let want = if stop {
            Sent::Stopped { partial: false }
        } else {
            Sent::TimedOut { partial: false }
        };
        assert!(matches!(got, Ok(s) if s == want), "{got:?}");
        assert_eq!(calls, 1);
    }
    // 이것을 실패시키는 것: 일부를 쓴 뒤 마감·정지로 끝났는데 partial을 false로 알리는 것(반쪽 escape를 끊지
    // 않음), 아무것도 쓰지 못했는데 true로 알리는 것(쓰지 않은 요청 뒤에 CAN을 보냄; 바로 위의 false 칸).
    for (stop, interrupted) in [(false, false), (true, false), (true, true)] {
        let mut calls = 0;
        let got = write_checked(
            |b| {
                calls += 1;
                match calls {
                    1 => Ok(b.len() - 4),
                    2 if interrupted => {
                        STOP.store(true, Ordering::SeqCst);
                        Err(Error::from(ErrorKind::Interrupted))
                    }
                    2 => Err(Error::from(ErrorKind::WouldBlock)),
                    _ => Err(Error::from_raw_os_error(libc::EIO)),
                }
            },
            || {
                STOP.store(stop, Ordering::SeqCst);
                false
            },
            b"\x1b]11;?\x1b\\",
        );
        STOP.store(false, Ordering::SeqCst);
        let want = if stop {
            Sent::Stopped { partial: true }
        } else {
            Sent::TimedOut { partial: true }
        };
        assert!(matches!(got, Ok(s) if s == want), "{got:?}");
        assert_eq!(calls, 2);
    }
}

/// Real pseudo-terminals: a parent test plays the terminal on the master
/// side, and an ignored child test (`tty::tests::<name>`) takes the slave
/// as its controlling terminal and asks through `Tty`. The child prints
/// `ANSWER ...` lines, which the parent compares.
pub(super) mod pty {
    use super::super::*;
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::process::{Child, Command, Stdio};

    const CPR: &[u8] = b"\x1b[6n";
    const OSC11: &[u8] = b"\x1b]11;?\x1b\\";
    const WAIT: Duration = Duration::from_secs(5);

    pub(in crate::commands::tty) struct Pty {
        /// Other spawning tests wait, so no other child inherits this
        /// terminal's descriptors (held until `finish` reaps the child).
        _spawns: std::sync::MutexGuard<'static, ()>,
        master: Option<File>,
        /// The test's own copy of the slave: the terminal's mode stays
        /// readable after the child ends (a last close would reset it).
        /// macOS revokes the slave when the child, the session's
        /// controlling process, ends; there the master reads the same
        /// mode.
        slave: OwnedFd,
        /// The slave's mode before the child started.
        mode_before: Vec<u8>,
        pub(in crate::commands::tty) child: Child,
        /// What the child wrote and `expect` has not matched yet.
        unread: Vec<u8>,
        /// Everything the child wrote.
        pub(in crate::commands::tty) all: Vec<u8>,
    }

    /// Starts the child test `name` on a new pseudo-terminal of `cols`
    /// columns (0: unknown).
    pub(super) fn start(name: &str, cols: u16) -> Pty {
        start_test(
            &format!("commands::tty::tests::pty::{name}"),
            cols,
            24,
            &[],
            false,
        )
    }

    /// The signals a full-screen session handles.
    pub(in crate::commands::tty) const SESSION_SIGNALS: [libc::c_int; 6] = [
        libc::SIGINT,
        libc::SIGTERM,
        libc::SIGHUP,
        libc::SIGTSTP,
        libc::SIGCONT,
        libc::SIGWINCH,
    ];

    /// Makes `cmd`'s process start with `SESSION_SIGNALS` blocked, so
    /// the test harness's own threads never take them; the child test
    /// lets them through on its own thread (a bingsu with one thread).
    pub(in crate::commands::tty) fn masked(cmd: &mut Command) -> &mut Command {
        use std::os::unix::process::CommandExt;
        let block = || {
            // SAFETY: an all-zero `sigset_t` is valid storage for sigemptyset.
            let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
            // SAFETY: `set` is a valid set.
            unsafe { libc::sigemptyset(&mut set) };
            for sig in SESSION_SIGNALS {
                // SAFETY: as above.
                unsafe { libc::sigaddset(&mut set, sig) };
            }
            // SAFETY: `set` is valid; the old mask is not wanted. The mask
            // is kept across exec.
            if unsafe { libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        };
        // SAFETY: the closure runs in the child between fork and exec and
        // calls only async-signal-safe functions on its own memory.
        unsafe { cmd.pre_exec(block) }
    }

    /// Starts the child test at `path` on a new pseudo-terminal of
    /// `cols` columns and `rows` rows, with `env` added to its
    /// environment.
    #[allow(
        clippy::unnecessary_mut_passed,
        reason = "openpty takes the window size as *mut on macOS and *const on Linux"
    )]
    pub(in crate::commands::tty) fn start_test(
        path: &str,
        cols: u16,
        rows: u16,
        env: &[(&str, &str)],
        mask: bool,
    ) -> Pty {
        let spawns = crate::commands::sys::test_inherited_fd_lock();
        let (mut master, mut slave) = (-1, -1);
        // SAFETY: an all-zero `winsize` is valid; the columns are set below.
        let mut size: libc::winsize = unsafe { std::mem::zeroed() };
        size.ws_col = cols;
        size.ws_row = rows;
        assert_eq!(
            // SAFETY: two writable descriptor outputs; default termios.
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut size,
                )
            },
            0
        );
        // openpty sets no close-on-exec: without it the child would hold
        // the master too, and closing it here would not hang up.
        for fd in [master, slave] {
            // SAFETY: the descriptors openpty just made.
            let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
            assert_eq!(rc, 0);
        }
        // SAFETY: a new descriptor, owned once from here on.
        let master = unsafe { File::from_raw_fd(master) };
        // SAFETY: as above.
        let slave = unsafe { OwnedFd::from_raw_fd(slave) };
        assert_eq!(
            // SAFETY: the test owns the master's description.
            unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) },
            0
        );
        let keep = slave.try_clone().unwrap();
        let mode_before = mode_of(if cfg!(target_os = "macos") {
            master.as_raw_fd()
        } else {
            keep.as_raw_fd()
        });
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--exact",
            path,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .envs(env.iter().copied())
        .stdin(Stdio::from(slave))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        if mask {
            masked(&mut cmd);
        }
        let child = cmd.spawn().unwrap();
        Pty {
            _spawns: spawns,
            master: Some(master),
            slave: keep,
            mode_before,
            child,
            unread: Vec::new(),
            all: Vec::new(),
        }
    }

    impl Pty {
        /// Reads what the child wrote for up to `d`; `true` once `stop`
        /// says so of what is unread.
        pub(in crate::commands::tty) fn pump(
            &mut self,
            d: Duration,
            stop: impl Fn(&[u8]) -> bool,
        ) -> bool {
            let until = Instant::now() + d;
            let mut buf = [0u8; 256];
            loop {
                if stop(&self.unread) {
                    return true;
                }
                let Some(mut m) = self.master.as_ref() else {
                    return false;
                };
                match m.read(&mut buf) {
                    Ok(n) if n > 0 => {
                        self.unread.extend_from_slice(&buf[..n]);
                        self.all.extend_from_slice(&buf[..n]);
                        continue;
                    }
                    // EAGAIN while the child runs, EIO once it is gone.
                    _ => {}
                }
                if Instant::now() >= until {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }

        /// Waits until the child wrote `want`, and forgets what came up
        /// to its end.
        pub(in crate::commands::tty) fn expect(&mut self, want: &[u8]) {
            let found = |b: &[u8]| b.windows(want.len()).any(|w| w == want);
            assert!(
                self.pump(WAIT, found),
                "no {:?} in {:?}",
                want.escape_ascii().to_string(),
                self.all.escape_ascii().to_string()
            );
            let at = self
                .unread
                .windows(want.len())
                .position(|w| w == want)
                .unwrap();
            self.unread.drain(..at + want.len());
        }

        /// Waits until the child wrote `want` to its standard error,
        /// reading the terminal meanwhile; the error output read here is
        /// not in `end`'s.
        pub(in crate::commands::tty) fn expect_stderr(&mut self, want: &str) {
            let err = self.child.stderr.as_ref().unwrap().as_raw_fd();
            // SAFETY: `err` is the open pipe end; F_GETFL only reads flags.
            let flags = unsafe { libc::fcntl(err, libc::F_GETFL) };
            // SAFETY: as above; F_SETFL adds O_NONBLOCK for the polling here.
            let set = unsafe { libc::fcntl(err, libc::F_SETFL, flags | libc::O_NONBLOCK) };
            assert_eq!(set, 0);
            let mut seen = Vec::new();
            let until = Instant::now() + WAIT;
            while !String::from_utf8_lossy(&seen).contains(want) {
                assert!(Instant::now() < until, "no {want:?} on the standard error");
                let mut chunk = [0u8; 256];
                match self.child.stderr.as_mut().unwrap().read(&mut chunk) {
                    Ok(n) if n > 0 => seen.extend_from_slice(&chunk[..n]),
                    _ => self.idle(Duration::from_millis(5)),
                }
            }
            // SAFETY: as above; the flags F_GETFL read.
            let set = unsafe { libc::fcntl(err, libc::F_SETFL, flags) };
            assert_eq!(set, 0);
        }

        /// Writes as the terminal would: typed keys, replies.
        pub(in crate::commands::tty) fn send(&mut self, bytes: &[u8]) {
            let fd = self.master.as_ref().unwrap().as_raw_fd();
            // SAFETY: the master is open and `bytes` is a valid slice.
            let n = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
            assert_eq!(usize::try_from(n).ok(), Some(bytes.len()));
        }

        /// Reads for `d` without answering.
        pub(in crate::commands::tty) fn idle(&mut self, d: Duration) {
            self.pump(d, |_| false);
        }

        /// Waits up to `limit` for the child to end without reading the
        /// master, as a terminal that stopped taking output. `true`: it
        /// ended.
        pub(in crate::commands::tty) fn wait_unread(&mut self, limit: Duration) -> bool {
            let until = Instant::now() + limit;
            while Instant::now() < until {
                if self.child.try_wait().unwrap().is_some() {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            false
        }

        /// Closes the master: the terminal goes away.
        pub(in crate::commands::tty) fn hang_up(&mut self) {
            self.master = None;
        }

        /// The child's process id.
        pub(in crate::commands::tty) fn pid(&self) -> libc::pid_t {
            libc::pid_t::try_from(self.child.id()).unwrap()
        }

        /// Changes the window size, as a terminal does: the kernel sends
        /// SIGWINCH to the foreground process group.
        pub(in crate::commands::tty) fn resize(&self, cols: u16, rows: u16) {
            // SAFETY: an all-zero `winsize` is valid; the size is set below.
            let mut size: libc::winsize = unsafe { std::mem::zeroed() };
            size.ws_col = cols;
            size.ws_row = rows;
            let fd = self.master.as_ref().unwrap().as_raw_fd();
            // SAFETY: the master is open and `size` is a valid winsize.
            assert_eq!(unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &size) }, 0);
        }

        /// Waits for the child, which must pass. Its `ANSWER` lines, and
        /// everything it wrote to the terminal.
        pub(in crate::commands::tty) fn finish(mut self) -> (Vec<String>, Vec<u8>) {
            let (lines, status, out, err) = self.end();
            assert!(status.success(), "{lines:?} {out}\n{err}");
            (lines, self.all)
        }

        /// Whether the terminal's mode now is the one from before the
        /// child started.
        pub(in crate::commands::tty) fn mode_restored(&self) -> bool {
            let fd = if cfg!(target_os = "macos") {
                self.master.as_ref().unwrap().as_raw_fd()
            } else {
                self.slave.as_raw_fd()
            };
            mode_of(fd) == self.mode_before
        }

        /// Waits for the child. Its `ANSWER` lines, how it ended, and its
        /// whole output and error output.
        pub(in crate::commands::tty) fn end(
            &mut self,
        ) -> (Vec<String>, std::process::ExitStatus, String, String) {
            let until = Instant::now() + WAIT;
            let status = loop {
                if let Some(status) = self.child.try_wait().unwrap() {
                    break status;
                }
                if Instant::now() >= until {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    panic!(
                        "the child did not end: {:?}",
                        self.all.escape_ascii().to_string()
                    );
                }
                self.idle(Duration::from_millis(5));
            };
            self.idle(Duration::ZERO);
            let mut out = String::new();
            let mut err = String::new();
            self.child
                .stdout
                .take()
                .unwrap()
                .read_to_string(&mut out)
                .unwrap();
            self.child
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut err)
                .unwrap();
            let lines = out
                .lines()
                // libtest's "test ... " has no newline before the test's output.
                .filter_map(|l| l.split_once("ANSWER "))
                .map(|(_, a)| a.to_owned())
                .collect();
            (lines, status, out, err)
        }
    }

    /// In the child: makes stdin (the slave) this process's controlling
    /// terminal, so `/dev/tty` is it.
    #[allow(
        clippy::useless_conversion,
        reason = "TIOCSCTTY is c_uint on macOS and the ioctl request type elsewhere"
    )]
    pub(in crate::commands::tty) fn take_terminal() -> Tty {
        // SAFETY: setsid takes no arguments; a test process is no group leader.
        assert!(unsafe { libc::setsid() } >= 0);
        // SAFETY: fd 0 is the slave this process holds.
        assert_eq!(unsafe { libc::ioctl(0, libc::TIOCSCTTY.into(), 0) }, 0);
        Tty::open().expect("the pseudo-terminal is the controlling terminal")
    }

    pub(in crate::commands::tty) fn mode() -> Vec<u8> {
        mode_of(0)
    }

    /// The terminal mode on `fd`, as bytes.
    pub(in crate::commands::tty) fn mode_of(fd: RawFd) -> Vec<u8> {
        // SAFETY: all-zero storage for tcgetattr to fill.
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is a terminal; `t` is writable.
        assert_eq!(unsafe { libc::tcgetattr(fd, &mut t) }, 0);
        // SAFETY: a plain C structure read as its bytes.
        unsafe {
            std::slice::from_raw_parts(
                (&t as *const libc::termios).cast::<u8>(),
                size_of::<libc::termios>(),
            )
        }
        .to_vec()
    }

    /// Output flow control is on: the pseudo-terminal's default, which
    /// raw mode turns off and the guard puts back.
    fn ixon() -> bool {
        // SAFETY: all-zero storage for tcgetattr to fill.
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: fd 0 is the terminal; `t` is writable.
        assert_eq!(unsafe { libc::tcgetattr(0, &mut t) }, 0);
        t.c_iflag & libc::IXON != 0
    }

    fn show(a: std::io::Result<Answer>) -> String {
        match a {
            Ok(Answer::Reply(r)) => format!("reply {}", r.escape_ascii()),
            Ok(Answer::Silent) => "silent".to_owned(),
            Ok(Answer::Cancelled) => "cancelled".to_owned(),
            Err(e) => format!("error {e}"),
        }
    }

    /// A query the test answers: a long deadline, so a slow machine
    /// does not turn the answer into silence.
    fn ask(g: &mut RawGuard<'_>, request: &[u8], end: ReplyEnd) -> String {
        show(g.query(request, end, Instant::now() + WAIT))
    }

    /// A query that is meant to stay unanswered: the real deadline.
    fn ask_unanswered(g: &mut RawGuard<'_>, request: &[u8], end: ReplyEnd) -> String {
        show(g.query(request, end, Instant::now() + REPLY_TIMEOUT))
    }

    pub(in crate::commands::tty) fn say(line: &str) {
        println!("ANSWER {line}");
    }

    // 이것을 실패시키는 것: 응답 뒤 다음 질의를 막는 것, 화살표 키(ESC [ A)를 위치 보고로 받는 것(최종 바이트를
    // 보지 않음), OSC 10 응답을 OSC 11 답으로 받는 것(접두를 보지 않음), 끝난 뒤 터미널 설정을 되돌리지 않는 것.
    #[test]
    fn several_queries_in_one_guard() {
        let mut t = start("several_queries_child", 80);
        t.expect(CPR);
        t.send(b"\x1b[3;1R");
        t.expect(CPR);
        t.send(b"\x1b[A\x1b[3;5R");
        t.expect(OSC11);
        t.send(b"\x1b]10;rgb:ffff/ffff/ffff\x07\x1b]11;rgb:0000/0000/0000\x1b\\");
        let (lines, _) = t.finish();
        assert_eq!(
            lines,
            [
                "ixon before true",
                r"reply \x1b[3;1R",
                r"reply \x1b[3;5R",
                r"reply \x1b]11;rgb:0000/0000/0000\x1b\\",
                "restored true",
            ]
        );
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn several_queries_child() {
        let tty = take_terminal();
        let before = mode();
        say(&format!("ixon before {}", ixon()));
        {
            let mut g = tty.raw().unwrap();
            say(&ask(&mut g, CPR, ReplyEnd::Csi(b'R')));
            say(&ask(&mut g, CPR, ReplyEnd::Csi(b'R')));
            say(&ask(&mut g, OSC11, ReplyEnd::Osc(b"11;")));
        }
        say(&format!("restored {}", mode() == before));
    }

    // 이것을 실패시키는 것: 침묵 뒤에도 같은 guard로 다시 묻는 것(터미널이 세 번째 요청을 본다).
    #[test]
    fn silence_ends_the_guard_s_queries() {
        let mut t = start("silence_child", 80);
        t.expect(CPR);
        t.send(b"\x1b[3;1R");
        t.expect(CPR);
        let (lines, all) = t.finish();
        assert_eq!(
            lines,
            [
                r"reply \x1b[3;1R",
                "silent",
                "silent",
                "silent at once true",
                "restored true"
            ]
        );
        assert_eq!(all.windows(CPR.len()).filter(|w| *w == CPR).count(), 2);
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn silence_child() {
        let tty = take_terminal();
        let before = mode();
        {
            let mut g = tty.raw().unwrap();
            say(&ask(&mut g, CPR, ReplyEnd::Csi(b'R')));
            say(&ask_unanswered(&mut g, CPR, ReplyEnd::Csi(b'R')));
            let start = Instant::now();
            let third = ask_unanswered(&mut g, CPR, ReplyEnd::Csi(b'R'));
            say(&third);
            say(&format!(
                "silent at once {}",
                start.elapsed() < LATE_REPLY_DRAIN
            ));
        }
        say(&format!("restored {}", mode() == before));
    }

    // The process comes to read the reply only after the deadline (a
    // loaded machine), while the terminal answered in time: the reply
    // already there is taken, and the guard asks the next question as
    // after any reply (doctor asks several in one guard).
    // 이것을 실패시키는 것: 마감 뒤 이미 와 있는 답을 보지 않는 것(Silent, 다음 질문도 묻지 않음).
    #[test]
    fn an_answer_already_there_counts_after_the_deadline() {
        let mut t = start("late_reader_child", 80);
        t.expect(OSC11);
        t.send(b"\x1b]11;rgb:0000/0000/0000\x1b\\");
        t.expect(CPR);
        t.send(b"\x1b[3;1R");
        let (lines, _) = t.finish();
        assert_eq!(
            lines,
            [
                r"reply \x1b]11;rgb:0000/0000/0000\x1b\\",
                "looked true",
                r"reply \x1b[3;1R",
                "restored true",
            ]
        );
    }

    // Late as above with half of the reply there: the query does not
    // wait for the rest; it ends silent (what follows is read and
    // dropped for `LATE_REPLY_DRAIN`, and the next query clears the
    // input first).
    // 이것을 실패시키는 것: 마감 뒤에 나머지를 기다리는 것, 반쪽을 답으로 받는 것.
    #[test]
    fn half_a_reply_at_the_deadline_is_silence() {
        let mut t = start("late_half_child", 80);
        t.expect(OSC11);
        t.send(b"\x1b]11;rgb:00");
        let (lines, _) = t.finish();
        assert_eq!(lines, ["silent", "restored true"]);
    }

    // Late with nothing there: the look after the deadline waits for
    // nothing (its time is zero; a look that waited would also run into
    // the child's 5 s end).
    // 이것을 실패시키는 것: 마감 뒤의 보기가 기다리는 것(5초 기다리는 변이).
    #[test]
    fn nothing_there_after_the_deadline_ends_at_once() {
        let mut t = start("late_unanswered_child", 80);
        t.expect(OSC11);
        let (lines, _) = t.finish();
        assert_eq!(lines, ["silent", "looked for 0ns", "restored true"]);
    }

    // A SIGTERM comes once the reply is there, before the late look: the
    // look finds nothing (a stop ends the wait), and the query is
    // cancelled.
    // 이것을 실패시키는 것: 멈춤 요청 뒤에도 마감 뒤 보기가 답을 찾는 것.
    #[test]
    fn a_stop_before_the_late_look_takes_no_reply() {
        use std::os::unix::process::ExitStatusExt;
        let mut t = start("late_term_child", 80);
        t.expect(OSC11);
        t.send(b"\x1b]11;rgb:0000/0000/0000\x1b\\");
        let (lines, status, out, err) = t.end();
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{out}\n{err}");
        assert_eq!(lines, ["cancelled", "the late look found false"]);
        assert!(t.mode_restored());
    }

    // A SIGTERM right after a complete reply: the stop wins before the
    // clean-up is chosen, so the cancel drains as silence does.
    // 이것을 실패시키는 것: 정리 방법을 고른 뒤에야 멈춤을 반영하는 것(답이 있던 취소가 버리기 없이 끝남).
    #[test]
    fn a_stop_right_after_the_reply_still_drains() {
        use std::os::unix::process::ExitStatusExt;
        let mut t = start("term_after_reply_child", 80);
        t.expect(OSC11);
        t.send(b"\x1b]11;rgb:0000/0000/0000\x1b\\");
        let (lines, status, out, err) = t.end();
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{out}\n{err}");
        assert_eq!(lines, ["cancelled", "drains 1"]);
        assert!(t.mode_restored());
    }

    // A SIGTERM while a silent query drains: the stop wins after the
    // drain too. 이것을 실패시키는 것: 버리기 뒤에 멈춤을 다시 보지 않는 것(Silent로 남음).
    #[test]
    fn a_stop_during_the_drain_cancels() {
        use std::os::unix::process::ExitStatusExt;
        let mut t = start("term_in_drain_child", 80);
        t.expect(OSC11);
        let (lines, status, out, err) = t.end();
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{out}\n{err}");
        assert_eq!(lines, ["cancelled"]);
        assert!(t.mode_restored());
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn term_in_drain_child() {
        let tty = take_terminal();
        let mut g = tty.raw().unwrap();
        test_terminal::TERM_IN_DRAIN.set(true);
        say(&ask_unanswered(&mut g, OSC11, ReplyEnd::Osc(b"11;")));
    }

    // A Ctrl-C queued right behind a complete reply, read late or on
    // time: the query is cancelled. 25 bytes of reply, then 39 spaces (the
    // Ctrl-C is the 65th byte, in the next read) or 295 (it comes after
    // the 256 bytes the look reads; the drain finds it).
    // 이것을 실패시키는 것: 답을 찾고 바로 돌아가 뒤의 Ctrl-C를 보지 않는 것(취소가 사라짐), 한도까지 읽고 Ctrl-C가
    // 없으면 남은 입력을 보지 않는 것(295칸), 이미 버렸는데 또 버리는 것(drains 2).
    #[test]
    fn a_ctrl_c_queued_behind_a_reply_cancels() {
        for spaces in [39, 295] {
            for child in ["ctrl_c_behind_late_child", "ctrl_c_behind_on_time_child"] {
                let mut t = start(child, 80);
                t.expect(OSC11);
                let mut input = b"\x1b]11;rgb:0000/0000/0000\x1b\\".to_vec();
                assert_eq!(input.len(), 25);
                input.extend_from_slice(&vec![b' '; spaces]);
                input.push(0x03);
                t.send(&input);
                let (lines, _) = t.finish();
                // One drain: a second one would only wait 50 ms more.
                assert_eq!(
                    lines,
                    ["cancelled", "drains 1", "restored true"],
                    "{child} {spaces}"
                );
            }
        }
    }

    // A SIGTERM after a complete reply was kept, before the last look at
    // the stop flag: the result is a cancel, and it drains.
    // 이것을 실패시키는 것: 마지막에 취소로 바뀐 답에 버리기를 하지 않는 것.
    #[test]
    fn a_stop_after_the_choice_still_drains() {
        use std::os::unix::process::ExitStatusExt;
        let mut t = start("term_before_last_settle_child", 80);
        t.expect(OSC11);
        t.send(b"\x1b]11;rgb:0000/0000/0000\x1b\\");
        let (lines, status, out, err) = t.end();
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{out}\n{err}");
        assert_eq!(lines, ["cancelled", "drains 1"]);
        assert!(t.mode_restored());
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn term_before_last_settle_child() {
        let tty = take_terminal();
        let mut g = tty.raw().unwrap();
        test_terminal::TERM_BEFORE_LAST_SETTLE.set(true);
        say(&ask(&mut g, OSC11, ReplyEnd::Osc(b"11;")));
        say(&format!("drains {}", test_terminal::DRAINS.get()));
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn late_term_child() {
        let tty = take_terminal();
        let mut g = tty.raw().unwrap();
        test_terminal::LATE.set(Some(test_terminal::Late::AnsweredThenTerm));
        say(&ask_unanswered(&mut g, OSC11, ReplyEnd::Osc(b"11;")));
        say(&format!(
            "the late look found {}",
            test_terminal::LAST_LOOK.get().unwrap().1
        ));
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn term_after_reply_child() {
        let tty = take_terminal();
        let mut g = tty.raw().unwrap();
        test_terminal::TERM_BEFORE_CLEANUP.set(true);
        say(&ask(&mut g, OSC11, ReplyEnd::Osc(b"11;")));
        say(&format!("drains {}", test_terminal::DRAINS.get()));
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn ctrl_c_behind_late_child() {
        ctrl_c_behind(test_terminal::Late::Answered);
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn ctrl_c_behind_on_time_child() {
        ctrl_c_behind(test_terminal::Late::Settled);
    }

    fn ctrl_c_behind(late: test_terminal::Late) {
        let tty = take_terminal();
        let before = mode();
        {
            let mut g = tty.raw().unwrap();
            test_terminal::LATE.set(Some(late));
            let deadline = if late == test_terminal::Late::Settled {
                Instant::now() + WAIT
            } else {
                Instant::now() + REPLY_TIMEOUT
            };
            say(&show(g.query(OSC11, ReplyEnd::Osc(b"11;"), deadline)));
            say(&format!("drains {}", test_terminal::DRAINS.get()));
        }
        say(&format!("restored {}", mode() == before));
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn late_reader_child() {
        let tty = take_terminal();
        let before = mode();
        {
            let mut g = tty.raw().unwrap();
            test_terminal::LATE.set(Some(test_terminal::Late::Answered));
            say(&ask_unanswered(&mut g, OSC11, ReplyEnd::Osc(b"11;")));
            say(&format!("looked {}", test_terminal::LOOKS.get() > 0));
            say(&ask(&mut g, CPR, ReplyEnd::Csi(b'R')));
        }
        say(&format!("restored {}", mode() == before));
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn late_half_child() {
        let tty = take_terminal();
        let before = mode();
        {
            let mut g = tty.raw().unwrap();
            test_terminal::LATE.set(Some(test_terminal::Late::Answered));
            say(&ask_unanswered(&mut g, OSC11, ReplyEnd::Osc(b"11;")));
        }
        say(&format!("restored {}", mode() == before));
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn late_unanswered_child() {
        let tty = take_terminal();
        let before = mode();
        {
            let mut g = tty.raw().unwrap();
            test_terminal::LATE.set(Some(test_terminal::Late::Unanswered));
            say(&ask_unanswered(&mut g, OSC11, ReplyEnd::Osc(b"11;")));
            say(&format!(
                "looked for {:?}",
                test_terminal::LAST_LOOK.get().unwrap().0
            ));
        }
        say(&format!("restored {}", mode() == before));
    }

    // 이것을 실패시키는 것: 취소 뒤에도 같은 guard로 다시 묻는 것, 취소 뒤 쓰기를 막는 것(시험 글자를 지우지
    // 못함), 끝난 뒤 터미널 설정을 되돌리지 않는 것.
    #[test]
    fn ctrl_c_ends_the_guard_s_queries_but_not_its_writes() {
        let mut t = start("ctrl_c_child", 80);
        t.expect(CPR);
        t.send(b"\x03");
        t.expect(b"\r\x1b[K");
        let (lines, all) = t.finish();
        assert_eq!(
            lines,
            ["cancelled", "cancelled", "write ok", "restored true"]
        );
        assert_eq!(all.windows(CPR.len()).filter(|w| *w == CPR).count(), 1);
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn ctrl_c_child() {
        let tty = take_terminal();
        let before = mode();
        {
            let mut g = tty.raw().unwrap();
            say(&ask(&mut g, CPR, ReplyEnd::Csi(b'R')));
            say(&ask(&mut g, CPR, ReplyEnd::Csi(b'R')));
            say(&format!(
                "write {}",
                if g.write(b"\r\x1b[K").is_ok() {
                    "ok"
                } else {
                    "refused"
                }
            ));
        }
        say(&format!("restored {}", mode() == before));
    }

    // More queued input than the Ctrl-C check reads (`TYPED_CAP`), then a
    // stale report. 이것을 실패시키는 것: 질의 전에 입력을 비우지 않는 것(남은 입력과 앞 질의 뒤에 온 위치 보고를
    // 다음 질의가 읽음).
    #[test]
    fn a_reply_queued_before_a_query_is_not_its_answer() {
        let mut t = start("stale_child", 80);
        t.expect(CPR);
        t.send(b"\x1b[3;1R");
        t.idle(Duration::from_millis(100));
        t.send(&[b'z'; 2 * TYPED_CAP]);
        t.send(b"\x1b[3;9R");
        t.expect(CPR);
        t.send(b"\x1b[4;1R");
        let (lines, _) = t.finish();
        assert_eq!(lines, [r"reply \x1b[3;1R", r"reply \x1b[4;1R"]);
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn stale_child() {
        let tty = take_terminal();
        let mut g = tty.raw().unwrap();
        say(&ask(&mut g, CPR, ReplyEnd::Csi(b'R')));
        // Waits until the stale report is queued, so the next query
        // starts with it in the input.
        wait_queued(2 * TYPED_CAP + b"\x1b[3;9R".len());
        say(&ask(&mut g, CPR, ReplyEnd::Csi(b'R')));
    }

    // 이것을 실패시키는 것: 끊긴 터미널에서 마감까지 기다리거나 panic하는 것.
    #[test]
    fn a_hang_up_ends_the_query() {
        let mut t = start("hang_up_child", 80);
        t.expect(CPR);
        t.hang_up();
        let (lines, _) = t.finish();
        assert!(
            lines == ["cancelled", "ended true"] || lines == ["silent", "ended true"],
            "{lines:?}"
        );
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn hang_up_child() {
        // The hang-up's SIGHUP can come after the guard put the old
        // handler back; ignored, it does not end this process before it
        // reports. During the guard the guard's own handler takes it.
        // SAFETY: sets this process's SIGHUP disposition to ignore.
        unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
        let tty = take_terminal();
        let start = Instant::now();
        {
            let mut g = tty.raw().unwrap();
            say(&ask(&mut g, CPR, ReplyEnd::Csi(b'R')));
        }
        say(&format!(
            "ended {}",
            start.elapsed() < Duration::from_secs(2)
        ));
    }

    // 이것을 실패시키는 것: guard가 살아 있는데 둘째 guard를 만드는 것, guard가 끝난 뒤 새 guard를 막는 것,
    // 새 guard에서 앞 guard의 정지 표시를 지우지 않는 것(SIGINT 뒤 새 guard의 질의가 바로 취소됨), 정지가
    // 기록된 뒤에도 요청을 쓰는 것(터미널이 요청을 둘 봄), 받은 신호를 원래 처리기로 다시 올리지 않는 것,
    // 원래 처리기를 되돌리지 않는 것(다시 올린 신호가 guard의 처리기로 감).
    #[test]
    fn one_guard_at_a_time_and_a_new_one_starts_clean() {
        let mut t = start("guards_child", 80);
        t.expect(CPR);
        t.send(b"\x1b[5;1R");
        let (lines, all) = t.finish();
        assert_eq!(
            lines,
            [
                "second refused",
                "cancelled",
                "the old handler ran 1",
                r"reply \x1b[5;1R"
            ]
        );
        assert_eq!(all.windows(CPR.len()).filter(|w| *w == CPR).count(), 1);
    }

    static OLD_HANDLER_RAN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    extern "C" fn count_signal(_: libc::c_int) {
        OLD_HANDLER_RAN.fetch_add(1, Ordering::SeqCst);
    }

    /// Gives `sig` this test's own handler, as an application would have.
    fn hook(sig: libc::c_int, handler: extern "C" fn(libc::c_int)) {
        // SAFETY: an all-zero `sigaction` is a valid starting value.
        let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
        act.sa_sigaction = handler as usize;
        // SAFETY: `act` is initialised; the old action is not wanted.
        let rc = unsafe { libc::sigaction(sig, &act, std::ptr::null_mut()) };
        assert_eq!(rc, 0);
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn guards_child() {
        hook(libc::SIGINT, count_signal);
        let tty = take_terminal();
        let other = Tty::open().unwrap();
        {
            let mut g = tty.raw().unwrap();
            say(if other.raw().is_err() {
                "second refused"
            } else {
                "second made"
            });
            // SAFETY: raises SIGINT in this process; the guard's handler takes it.
            unsafe { libc::raise(libc::SIGINT) };
            say(&ask(&mut g, CPR, ReplyEnd::Csi(b'R')));
        }
        say(&format!(
            "the old handler ran {}",
            OLD_HANDLER_RAN.load(Ordering::SeqCst)
        ));
        let mut g = other.raw().unwrap();
        say(&ask(&mut g, CPR, ReplyEnd::Csi(b'R')));
    }

    // A signal the guard took ends the process the way it would have,
    // after the terminal is back. 이것을 실패시키는 것: 신호를 다시 올리지 않는 것(정상 종료), 터미널을
    // 되돌리기 전에 다시 올리는 것(raw인 채 죽음).
    #[test]
    fn a_signal_ends_the_process_after_the_terminal_is_restored() {
        use std::os::unix::process::ExitStatusExt;
        let mut t = start("signal_child", 80);
        let (lines, status, out, err) = t.end();
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{out}\n{err}");
        assert_eq!(lines, ["cancelled"]);
        assert!(t.mode_restored());
        assert!(
            !t.all.windows(CPR.len()).any(|w| w == CPR),
            "no request after the stop"
        );
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn signal_child() {
        let tty = take_terminal();
        let mut g = tty.raw().unwrap();
        // SAFETY: raises SIGTERM in this process; the guard's handler takes it.
        unsafe { libc::raise(libc::SIGTERM) };
        say(&ask(&mut g, CPR, ReplyEnd::Csi(b'R')));
        drop(g);
        say("still running");
    }

    /// The handler `sig` has now.
    pub(in crate::commands::tty) fn disposition(sig: libc::c_int) -> libc::sighandler_t {
        // SAFETY: an all-zero `sigaction` is a valid value to fill.
        let mut was: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: a null new action only reads the current one.
        let rc = unsafe { libc::sigaction(sig, std::ptr::null(), &mut was) };
        assert_eq!(rc, 0);
        was.sa_sigaction
    }

    // A signal the process ignores (SIGHUP under nohup) stays ignored.
    // 이것을 실패시키는 것: 무시하던 신호에도 guard의 처리기를 거는 것(그 신호로 질의가 취소되고, guard
    // 동안 처리기가 바뀜).
    #[test]
    fn an_ignored_signal_stays_ignored() {
        let mut t = start("ignored_child", 80);
        t.expect(CPR);
        t.send(b"\x1b[6;1R");
        let (lines, _) = t.finish();
        assert_eq!(
            lines,
            [
                "ignored during true",
                r"reply \x1b[6;1R",
                "ignored after true"
            ]
        );
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn ignored_child() {
        // SAFETY: sets this process's SIGHUP disposition to ignore.
        unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
        let tty = take_terminal();
        {
            let mut g = tty.raw().unwrap();
            say(&format!(
                "ignored during {}",
                disposition(libc::SIGHUP) == libc::SIG_IGN
            ));
            // SAFETY: raises SIGHUP in this process, which ignores it.
            unsafe { libc::raise(libc::SIGHUP) };
            say(&ask(&mut g, CPR, ReplyEnd::Csi(b'R')));
        }
        say(&format!(
            "ignored after {}",
            disposition(libc::SIGHUP) == libc::SIG_IGN
        ));
    }

    // 이것을 실패시키는 것: 다음 질의의 입력 비우기가 질의 사이에 누른 Ctrl-C를 버리는 것(사용자의 취소가
    // 사라지고 요청이 또 나감).
    #[test]
    fn ctrl_c_between_queries_cancels_the_next() {
        let mut t = start("ctrl_c_between_child", 80);
        t.expect(CPR);
        t.send(b"\x1b[3;1R");
        t.idle(Duration::from_millis(100));
        t.send(b"\x03");
        let (lines, all) = t.finish();
        assert_eq!(lines, [r"reply \x1b[3;1R", "cancelled"]);
        assert_eq!(all.windows(CPR.len()).filter(|w| *w == CPR).count(), 1);
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn ctrl_c_between_child() {
        let tty = take_terminal();
        let mut g = tty.raw().unwrap();
        say(&ask(&mut g, CPR, ReplyEnd::Csi(b'R')));
        wait_queued(1);
        say(&ask_unanswered(&mut g, CPR, ReplyEnd::Csi(b'R')));
    }

    /// Waits until the terminal has `bytes` of input queued for this
    /// process.
    pub(in crate::commands::tty) fn wait_queued(bytes: usize) {
        let until = Instant::now() + WAIT;
        loop {
            let mut queued: libc::c_int = 0;
            // SAFETY: fd 0 is the terminal; `queued` is a writable int.
            assert_eq!(unsafe { libc::ioctl(0, libc::FIONREAD, &mut queued) }, 0);
            if usize::try_from(queued).unwrap_or(0) >= bytes {
                return;
            }
            assert!(Instant::now() < until, "nothing came");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    // A job moved to the background after it opened the terminal.
    // 이것을 실패시키는 것: raw()에서 전경 작업인지 다시 보지 않는 것(SIGTTOU를 무시하는 배경 작업이 남의
    // 터미널을 raw로 바꿈).
    #[test]
    fn a_background_job_gets_no_guard() {
        let t = start("background_child", 80);
        let (lines, _) = t.finish();
        assert_eq!(lines, ["background refused true"]);
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn background_child() {
        use std::os::unix::process::CommandExt;
        let tty = take_terminal();
        // SAFETY: sets this process's SIGTTOU disposition to ignore.
        unsafe { libc::signal(libc::SIGTTOU, libc::SIG_IGN) };
        let mut other = Command::new("sleep")
            .arg("30")
            .process_group(0)
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let group = libc::pid_t::try_from(other.id()).unwrap();
        // SAFETY: fd 0 is this session's terminal; `group` is a group in it.
        assert_eq!(unsafe { libc::tcsetpgrp(0, group) }, 0);
        say(&format!("background refused {}", tty.raw().is_err()));
        // SAFETY: getpgrp takes no arguments and cannot fail.
        let own = unsafe { libc::getpgrp() };
        // SAFETY: as above, back to this process's own group.
        assert_eq!(unsafe { libc::tcsetpgrp(0, own) }, 0);
        other.kill().unwrap();
        other.wait().unwrap();
    }

    // Ctrl-S before the guard stops the output. 이것을 실패시키는 것: raw 모드에서 IXON을 끄지 않는 것
    // (Linux: 출력이 다시 열리지 않아 쓰기가 마감에 걸리고 답이 오지 않음). macOS에서는 이 변이가 살아남는다:
    // IXON을 꺼도 macOS는 이미 멈춘 출력을 다시 열지 않아 두 경우 모두 마감에 silent로 끝난다. 마감을 넘지
    // 않는 것은 non-blocking 쓰기가 지킨다.
    #[test]
    fn ctrl_s_before_the_guard_does_not_hold_a_query() {
        let mut t = start("ctrl_s_child", 80);
        t.send(b"\x13");
        if t.pump(Duration::from_secs(1), |b| {
            b.windows(CPR.len()).any(|w| w == CPR)
        }) {
            t.send(b"\x1b[2;2R");
        }
        t.idle(Duration::from_millis(500));
        if t.child.try_wait().unwrap().is_none() {
            // Ctrl-Q: lets a held write, or the child's exit (macOS waits
            // for stopped output on the last close), go on.
            t.send(b"\x11");
        }
        let (lines, _) = t.finish();
        if cfg!(target_os = "linux") {
            assert_eq!(lines, [r"reply \x1b[2;2R"]);
        } else {
            assert_eq!(lines, ["silent", "within the deadline true"]);
        }
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn ctrl_s_child() {
        let tty = take_terminal();
        let mut g = tty.raw().unwrap();
        if cfg!(target_os = "linux") {
            // Output starts again with IXON off, so the reply comes.
            say(&ask(&mut g, CPR, ReplyEnd::Csi(b'R')));
        } else {
            let start = Instant::now();
            say(&ask_unanswered(&mut g, CPR, ReplyEnd::Csi(b'R')));
            say(&format!(
                "within the deadline {}",
                start.elapsed() < REPLY_TIMEOUT + LATE_REPLY_DRAIN + Duration::from_millis(700)
            ));
        }
    }

    // 이것을 실패시키는 것: guard의 Drop이 터미널 설정을 되돌리지 않는 것(panic으로 끝난 질의 뒤 raw로 남음).
    #[test]
    fn a_panic_with_a_guard_alive_restores_the_terminal() {
        let t = start("panic_child", 80);
        let (lines, _) = t.finish();
        assert_eq!(lines, ["panicked true", "restored true"]);
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn panic_child() {
        let tty = take_terminal();
        let before = mode();
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = tty.raw().unwrap();
            panic!("inside the guard");
        }));
        say(&format!("panicked {}", caught.is_err()));
        say(&format!("restored {}", mode() == before));
    }

    /// Fills the terminal's output queue through a second, non-blocking
    /// open of /dev/tty, as a terminal that stopped reading would leave
    /// it. The bytes written. Full means the terminal took nothing for
    /// `FULL_QUIET`, not the first EAGAIN: a Linux pseudo-terminal moves
    /// written bytes on between its two buffers afterwards, and room came
    /// back for about 1.8 KB after a first EAGAIN at 10,240 bytes (arm64).
    /// 이것을 실패시키는 것: 첫 EAGAIN에서 멈추는 것(나중에 난 자리로 질의의 요청이 나가, 큐 시험이 가끔
    /// 실패함: arm64 컨테이너 40번 중 4번).
    pub(in crate::commands::tty) fn fill_output() -> usize {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let filler = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/tty")
            .unwrap();
        let chunk = [b'x'; 4096];
        let mut filled = 0;
        let mut quiet = Instant::now();
        loop {
            let mut took = 0;
            for size in [chunk.len(), 512, 1] {
                loop {
                    match (&filler).write(&chunk[..size]) {
                        Ok(n) => took += n,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) => panic!("{e}"),
                    }
                    assert!(filled + took < 64 << 20, "the queue never filled");
                }
            }
            filled += took;
            if took > 0 {
                quiet = Instant::now();
            } else if quiet.elapsed() >= FULL_QUIET {
                return filled;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// How long the terminal must take nothing before the queue counts as
    /// full.
    const FULL_QUIET: Duration = Duration::from_millis(200);

    /// The status flags the guard changes (`O_NONBLOCK`). The rest are not
    /// compared: macOS adds a "written" bit (0x10000) to `F_GETFL` once
    /// the descriptor took a write.
    fn changed_flags(fd: RawFd) -> libc::c_int {
        // SAFETY: `fd` is open; F_GETFL only reads its status flags.
        unsafe { libc::fcntl(fd, libc::F_GETFL) & libc::O_NONBLOCK }
    }

    fn nonblocking(fd: RawFd) -> bool {
        // SAFETY: `fd` is open; F_GETFL only reads its status flags.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        flags & libc::O_NONBLOCK != 0
    }

    // A terminal that stopped taking output. 이것을 실패시키는 것: raw 모드에서 쓰기를 non-blocking으로
    // 두지 않는 것(질의의 쓰기가 터미널이 큐를 비울 때까지 멈춤: 시험이 3초 뒤 master를 읽을 때까지 걸림),
    // 마감에 남은 출력을 버리지 않는 것(터미널이 나중에 채운 바이트를 모두 받음), 셸과 같은 open file
    // description을 쓰는 것(셸의 표준 입력에 O_NONBLOCK이 샘), guard가 끝난 뒤 상태 플래그를 되돌리지 않는 것.
    #[test]
    fn a_full_output_queue_does_not_hold_a_query() {
        let mut t = start("full_queue_query_child", 80);
        let ended = t.wait_unread(Duration::from_secs(3));
        let (lines, all) = t.finish();
        assert!(ended, "{lines:?}");
        assert_eq!(lines.len(), 5, "{lines:?}");
        assert_eq!(
            &lines[1..],
            [
                "silent within the deadline true",
                "stdin nonblocking false",
                "flags restored true",
                "restored true"
            ]
        );
        let filled: usize = lines[0].strip_prefix("filled ").unwrap().parse().unwrap();
        assert!(
            all.len() < filled,
            "{} of {filled} reached the terminal",
            all.len()
        );
        assert!(!all.contains(&0x1b), "no request reached the terminal");
        // 이것을 실패시키는 것: 요청을 한 바이트도 못 썼는데 CANCEL을 보내는 것.
        assert!(!all.contains(&CANCEL[0]), "a cancel without a request");
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn full_queue_query_child() {
        let tty = take_terminal();
        let before = mode();
        let flags = changed_flags(tty.file.as_raw_fd());
        {
            let mut g = tty.raw().unwrap();
            say(&format!("filled {}", fill_output()));
            let start = Instant::now();
            let answer = ask_unanswered(&mut g, CPR, ReplyEnd::Csi(b'R'));
            say(&format!(
                "{answer} within the deadline {}",
                start.elapsed() < REPLY_TIMEOUT + LATE_REPLY_DRAIN + Duration::from_millis(700)
            ));
            say(&format!("stdin nonblocking {}", nonblocking(0)));
        }
        say(&format!(
            "flags restored {}",
            changed_flags(tty.file.as_raw_fd()) == flags
        ));
        say(&format!("restored {}", mode() == before));
    }

    // A terminal that is slow, not stuck: the query waits for room and
    // gets through. 이것을 실패시키는 것: 쓸 자리를 읽을 수 있음으로 기다리는 것(select의 읽기 집합; 요청이
    // 끝내 나가지 않아 마감에 silent).
    #[test]
    fn a_queue_that_drains_in_time_lets_the_query_through() {
        let mut t = start("draining_queue_child", 80);
        assert!(!t.wait_unread(Duration::from_millis(300)));
        t.expect(CPR);
        t.send(b"\x1b[7;1R");
        let (lines, _) = t.finish();
        assert_eq!(lines, [r"reply \x1b[7;1R"]);
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn draining_queue_child() {
        let tty = take_terminal();
        let mut g = tty.raw().unwrap();
        fill_output();
        say(&ask(&mut g, CPR, ReplyEnd::Csi(b'R')));
    }

    // 터미널이 요청의 앞 3바이트(`ESC ] 1`)만 읽고 출력을 받지 않으면, 마감 뒤에 CANCEL(`CAN ESC \`)이 따라와
    // 터미널이 읽은 바이트의 끝이 되고, 요청의 나머지는 오지 않는다. 이것을 실패시키는 것: CANCEL을 보내지 않는 것
    // (터미널은 OSC 문자열 안에 남음), 앞부분이 나간 시간 초과에서 cancel_half_escape를 부르지 않는 것.
    #[test]
    fn a_request_cut_short_is_cancelled() {
        let mut t = start("cut_request_child", 80);
        t.expect(&OSC11[..3]);
        t.send(&[test_terminal::READ]);
        t.expect(CANCEL);
        let (lines, all) = t.finish();
        assert_eq!(lines, ["silent"]);
        assert!(all.ends_with(CANCEL), "{}", all.escape_ascii());
        assert!(
            !all.windows(2).any(|w| w == b";?"),
            "{}",
            all.escape_ascii()
        );
    }

    // 쓰기가 오류로 끝나도 같다: 터미널이 앞부분을 받은 뒤 쓰기가 EIO로 끝나면, 오류를 돌려주기 전에 CANCEL을
    // 보낸다. 질의(OSC 11)와 Terminal::write 둘 다. 이것을 실패시키는 것: 일부를 쓴 뒤 오류로 끝난 쓰기에서
    // cancel_half_escape를 부르지 않는 것(`?`로 바로 돌아감).
    #[test]
    fn a_write_that_fails_after_its_start_is_cancelled() {
        let mut t = start("cut_by_error_child", 80);
        t.expect(&OSC11[..3]);
        t.send(&[test_terminal::READ]);
        t.expect(CANCEL);
        t.expect(b"\x1b[31");
        t.send(&[test_terminal::READ]);
        t.expect(CANCEL);
        let (lines, all) = t.finish();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].starts_with("error "), "{lines:?}");
        assert_eq!(lines[1], "write failed true");
        assert!(all.ends_with(CANCEL), "{}", all.escape_ascii());
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn cut_by_error_child() {
        let tty = take_terminal();
        let mut g = tty.raw().unwrap();
        test_terminal::ROOM.with(|r| r.set(Some((3, test_terminal::Then::Fail))));
        say(&ask_unanswered(&mut g, OSC11, ReplyEnd::Osc(b"11;")));
        test_terminal::ROOM.with(|r| r.set(Some((4, test_terminal::Then::Fail))));
        say(&format!(
            "write failed {}",
            g.write(b"\x1b[31mred").is_err()
        ));
    }

    // CANCEL의 쓰기가 짧아도(다른 writer가 flush 뒤 큐를 다시 채워 `CAN ESC`만 들어감) 자리가 나면 나머지를
    // 마저 써, 터미널이 읽은 바이트가 `CAN ESC \`로 끝난다(ESC 하나가 매달리지 않음). 이것을 실패시키는 것:
    // CANCEL을 write 한 번으로만 쓰는 것.
    #[test]
    fn a_short_cancel_is_finished() {
        let mut t = start("short_cancel_child", 80);
        t.expect(&OSC11[..3]);
        t.send(&[test_terminal::READ]);
        t.expect(CANCEL);
        let (lines, all) = t.finish();
        assert_eq!(lines, ["silent"]);
        assert!(all.ends_with(CANCEL), "{}", all.escape_ascii());
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn short_cancel_child() {
        let tty = take_terminal();
        let mut g = tty.raw().unwrap();
        test_terminal::ROOM.with(|r| r.set(Some((3, test_terminal::Then::Stall))));
        test_terminal::CANCEL_TAKES.with(|c| c.set(Some(2)));
        say(&ask_unanswered(&mut g, OSC11, ReplyEnd::Osc(b"11;")));
    }

    // 신호로 멈춘 쓰기도 같다: 터미널이 앞 3바이트를 받은 뒤 SIGTERM이 오면 CANCEL이 따라오고, 프로세스는 터미널을
    // 되돌린 뒤 그 신호로 끝난다. 신호는 hook이 "앞부분을 썼다"고 알린 뒤에 보내고, 쓰기는 시간이 아니라 정지를
    // 기다리므로 늘 Stopped로 끝난다. 이것을 실패시키는 것: 쓰기가 Stopped로 끝났을 때 cancel_half_escape를
    // 부르지 않는 것.
    #[test]
    fn a_request_cut_short_by_a_signal_is_cancelled() {
        use std::os::unix::process::ExitStatusExt;
        let mut t = start("cut_by_signal_child", 80);
        t.expect(&OSC11[..3]);
        t.send(&[test_terminal::READ]);
        t.expect(CANCEL);
        let (lines, status, out, err) = t.end();
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{out}\n{err}");
        assert_eq!(lines, ["cancelled"]);
        assert!(t.all.ends_with(CANCEL), "{}", t.all.escape_ascii());
        assert!(t.mode_restored());
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn cut_by_signal_child() {
        let tty = take_terminal();
        let mut g = tty.raw().unwrap();
        // The stop comes once the terminal took the first 3 bytes, while
        // the write waits for room (it waits for the stop, not for time).
        let (tell, told) = std::sync::mpsc::channel();
        test_terminal::STOPPER.with(|s| *s.borrow_mut() = Some(tell));
        test_terminal::ROOM.with(|r| r.set(Some((3, test_terminal::Then::Stop))));
        let stop = std::thread::spawn(move || {
            told.recv().unwrap();
            // SAFETY: getpid takes no arguments and cannot fail.
            let me = unsafe { libc::getpid() };
            // SAFETY: sends SIGTERM to this process; the guard's handler takes it.
            unsafe { libc::kill(me, libc::SIGTERM) };
        });
        say(&ask_unanswered(&mut g, OSC11, ReplyEnd::Osc(b"11;")));
        stop.join().unwrap();
        drop(g);
        say("still running");
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn cut_request_child() {
        let tty = take_terminal();
        let mut g = tty.raw().unwrap();
        test_terminal::ROOM.with(|r| r.set(Some((3, test_terminal::Then::Stall))));
        say(&ask_unanswered(&mut g, OSC11, ReplyEnd::Osc(b"11;")));
    }

    // 이것을 실패시키는 것: Terminal::write가 마감 없이 막히는 것, 마감에 걸린 쓰기 뒤에도 질의하는 것(터미널이
    // 받지 않는 요청을 또 씀).
    #[test]
    fn a_full_output_queue_does_not_hold_a_write() {
        let mut t = start("full_queue_write_child", 80);
        let ended = t.wait_unread(Duration::from_secs(3));
        let (lines, _) = t.finish();
        assert!(ended, "{lines:?}");
        assert_eq!(
            lines,
            ["timed out within the deadline true", "silent at once true"]
        );
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn full_queue_write_child() {
        let tty = take_terminal();
        let mut g = tty.raw().unwrap();
        fill_output();
        let start = Instant::now();
        let kind = g.write(b"abc").err().map(|e| e.kind());
        say(&format!(
            "{} within the deadline {}",
            if kind == Some(std::io::ErrorKind::TimedOut) {
                "timed out"
            } else {
                "written"
            },
            start.elapsed() < WRITE_TIMEOUT + Duration::from_millis(700)
        ));
        let start = Instant::now();
        let answer = ask_unanswered(&mut g, CPR, ReplyEnd::Csi(b'R'));
        say(&format!(
            "{answer} at once {}",
            start.elapsed() < LATE_REPLY_DRAIN
        ));
    }

    // Two threads ask for a guard at the same moment, many times: one
    // gets it. 이것을 실패시키는 것: 자리 잡기를 읽기와 쓰기 둘로 나누는 것(두 스레드가 함께 비어 있음을
    // 보고 둘 다 guard를 얻음; 확률적으로 잡히며, 측정은 PR 본문).
    #[test]
    fn two_threads_get_one_guard() {
        let t = start("two_threads_child", 80);
        let (lines, _) = t.finish();
        assert_eq!(lines, ["rounds 200, not exactly one guard 0"]);
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn two_threads_child() {
        let tty = take_terminal();
        let mut bad = 0;
        for _ in 0..200 {
            let start = std::sync::Barrier::new(2);
            let tried = std::sync::Barrier::new(2);
            let got = std::thread::scope(|s| {
                let one = || {
                    start.wait();
                    let guard = tty.raw();
                    // Both hold what they got until both have tried.
                    tried.wait();
                    guard.is_ok()
                };
                let a = s.spawn(one);
                let b = s.spawn(one);
                [a.join().unwrap(), b.join().unwrap()]
            });
            if got.iter().filter(|ok| **ok).count() != 1 {
                bad += 1;
            }
        }
        say(&format!("rounds 200, not exactly one guard {bad}"));
    }

    // 이것을 실패시키는 것: 0칸(모름)을 Some(0)으로 알리는 것, 다른 값을 읽는 것.
    #[test]
    fn columns_come_from_the_window_size() {
        for (cols, want) in [(132, "columns Some(132)"), (0, "columns None")] {
            let t = start("columns_child", cols);
            let (lines, _) = t.finish();
            assert_eq!(lines, [want]);
        }
    }

    #[test]
    #[ignore = "child: asks on a pseudo-terminal"]
    fn columns_child() {
        let tty = take_terminal();
        let g = tty.raw().unwrap();
        say(&format!("columns {:?}", g.columns()));
    }
}
