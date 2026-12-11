//! The user's terminal, `/dev/tty` (not stdin or stdout, which may be
//! pipes): lines to ask a question, and queries the terminal answers itself,
//! such as the background color `OSC 11 ; ?` (`bingsu setup`) or the cursor
//! position `CSI 6 n` (`bingsu doctor`). Not on any prompt path.
//!
//! A query needs the terminal in a mode where the answer is not echoed and
//! is read without a newline: `Tty::raw` gives a guard ([`RawGuard`]) that
//! asks one or more queries ([`Terminal`]), only while this process is the
//! terminal's foreground job. The terminal is put back on these ways out:
//! the guard ends, Ctrl-C (read as the byte 0x03 because `ISIG` is off),
//! SIGTERM, SIGHUP or SIGINT from outside (a handler sets a flag and `select`
//! returns early), and a panic (the guard's `Drop`). Such a signal is raised
//! again once the old handlers are back, so by default the process still
//! ends with it; a signal the process ignores (SIGHUP under `nohup`) is left
//! ignored. Other fatal signals (SIGQUIT, SIGKILL, SIGSEGV...) are not
//! handled: they leave the terminal raw until `stty sane` or `reset`. One
//! guard at a time in a process: the flag and the handlers are process-wide.
//!
//! Nothing waits past a deadline. Raw mode turns output flow control (IXON)
//! off, so Ctrl-S cannot stop the output under a query, and writes are
//! non-blocking: a terminal that takes no output (its queue full) ends the
//! write at the deadline, and what is still queued is dropped
//! (`tcflush(TCOFLUSH)`) so half a request never reaches it later. The
//! flush cannot take back what the terminal (or, on Linux, the
//! pseudo-terminal's reading side) already holds, so a request that was
//! cut short, at the deadline, by a stop or by a write error, is followed by
//! bytes that end the sequence (`CANCEL`), which may take up to
//! `CANCEL_WAIT` (50 ms) past the deadline. One exception to the deadlines
//! follows: those three bytes stay queued for a terminal that stopped
//! reading, and when this process is the terminal's session leader (the
//! terminal ran `bingsu` itself) its exit waits until the terminal reads
//! them; a process started from a shell ends at once (macOS, measured).
//!
//! Replies carry no query number, so a reply must not be read as the answer
//! to another query. Before each query the input queue is discarded (a
//! Ctrl-C in it is kept as a cancel); once a query ends silent or cancelled,
//! the guard asks nothing more. A reply that
//! comes after the time limit would otherwise land on the shell's command
//! line as typed text, so when no reply came the terminal is read for a
//! little longer before the query returns. Restoring is `tcsetattr(TCSANOW)`
//! first, then `tcflush(TCIFLUSH)` for what is still queued: `TCSAFLUSH`
//! would wait for the output to drain, which never ends when the output is
//! stopped (Ctrl-S) and `ISIG` is off.
//!
//! A full-screen session (`bingsu setup`'s editor) builds on the same guard:
//! see [`session`].
use super::sys;
use bingsu_core::color::osc11::REPLY_MAX;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub mod session;

/// How long the terminal gets to answer. A hypothesis (200 ms): the setup
/// measurement of the answer time per terminal sets the final value.
pub const REPLY_TIMEOUT: Duration = Duration::from_millis(200);

/// How long a silent terminal is read after the time limit, so a late reply
/// is thrown away instead of reaching the command line. A starting value
/// (50 ms), to be set again from the same measurement.
pub const LATE_REPLY_DRAIN: Duration = Duration::from_millis(50);

/// How long one `Terminal::write` may wait for the terminal to take its
/// bytes, as a query waits for its reply.
pub const WRITE_TIMEOUT: Duration = REPLY_TIMEOUT;

/// Input typed between two queries that is looked through for a Ctrl-C (a
/// few keys at most; more is dropped unread by the query's flush).
const TYPED_CAP: usize = 256;

/// The longest control sequence reply kept. A cursor position report is at
/// most 14 bytes (`ESC [`, two numbers of up to five digits, `;`, `R`).
const CSI_REPLY_MAX: usize = 32;

/// Which reply counts, and where it ends. Other input before it (typed keys,
/// an arrow key's `ESC [ A`, a reply to something else) is skipped, within a
/// cap. Only 7-bit forms: the 8-bit introducers would match bytes of typed
/// UTF-8 text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyEnd {
    /// `ESC ] <prefix> ... (BEL | ESC \)`, for example `Osc(b"11;")`. At
    /// most `REPLY_MAX` (64) bytes.
    Osc(&'static [u8]),
    /// `ESC [`, parameter bytes (0x30-0x3f), intermediate bytes (0x20-0x2f)
    /// and the final byte given, for example `Csi(b'R')` for a cursor
    /// position report. At most `CSI_REPLY_MAX` (32) bytes.
    Csi(u8),
}

impl ReplyEnd {
    /// The longest reply of this kind.
    fn reply_cap(self) -> usize {
        match self {
            Self::Osc(_) => REPLY_MAX,
            Self::Csi(_) => CSI_REPLY_MAX,
        }
    }

    /// Input read while waiting for the reply, kept only to look for it in.
    fn input_cap(self) -> usize {
        4 * self.reply_cap()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    /// From ESC through the end. Not parsed.
    Reply(Vec<u8>),
    /// No reply by the deadline, a reply over its cap, the terminal went
    /// away, or an earlier query on this guard was silent.
    Silent,
    /// 0x03, or SIGINT, SIGTERM or SIGHUP, now or in an earlier query on
    /// this guard.
    Cancelled,
}

/// A terminal that answers queries. `bingsu doctor`'s measurements run on
/// this, so a fake terminal can test them.
pub trait Terminal {
    /// Discards queued input (`tcflush(TCIFLUSH)`; a Ctrl-C in it, or a
    /// signal already taken, cancels without writing), writes `request` and
    /// reads one reply, both until `deadline`. On `Silent` or `Cancelled` it
    /// reads and drops input for `LATE_REPLY_DRAIN` more before it returns,
    /// and every later query returns the same without asking.
    fn query(
        &mut self,
        request: &[u8],
        end: ReplyEnd,
        deadline: Instant,
    ) -> std::io::Result<Answer>;
    /// Writes without asking (probe characters, `\r`, `ESC [ K`), also after
    /// a silent or cancelled query. `ErrorKind::Interrupted` when a signal
    /// cut the write short (later queries are cancelled), and
    /// `ErrorKind::TimedOut` when the terminal took nothing more for
    /// `WRITE_TIMEOUT` (what was queued is dropped, later queries are silent).
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<()>;
    /// Columns from `TIOCGWINSZ`; `None` when unknown or 0.
    fn columns(&self) -> Option<u16>;
}

/// The first complete reply of kind `end` in `buf`, which may start with
/// other input. `None` while it has not arrived whole.
fn find_answer(buf: &[u8], end: ReplyEnd) -> Option<&[u8]> {
    match end {
        ReplyEnd::Osc(prefix) => find_osc(buf, prefix),
        ReplyEnd::Csi(last) => find_csi(buf, last),
    }
}

/// From the first `ESC ] <prefix>` through the first BEL or `ESC \` after it.
fn find_osc<'a>(buf: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let start = 2 + prefix.len();
    let from = buf
        .windows(start)
        .position(|w| w[..2] == *b"\x1b]" && w[2..] == *prefix)?;
    let rest = &buf[from..];
    let end = rest
        .iter()
        .enumerate()
        .skip(start)
        .find_map(|(i, &b)| match b {
            0x07 => Some(i + 1),
            b'\\' if rest[i - 1] == 0x1b => Some(i + 1),
            _ => None,
        })?;
    Some(&rest[..end])
}

/// The first `ESC [ P* I* F` whose final byte F is `last` (ECMA-48 5.4).
/// A sequence with another final byte is skipped.
fn find_csi(buf: &[u8], last: u8) -> Option<&[u8]> {
    let mut from = 0;
    while let Some(at) = buf[from..].windows(2).position(|w| w == b"\x1b[") {
        let start = from + at;
        let mut i = start + 2;
        while i < buf.len() && (0x30..=0x3f).contains(&buf[i]) {
            i += 1;
        }
        while i < buf.len() && (0x20..=0x2f).contains(&buf[i]) {
            i += 1;
        }
        if i == buf.len() {
            // Not ended yet: the rest may still come.
            return None;
        }
        if buf[i] == last {
            return Some(&buf[start..=i]);
        }
        from = start + 1;
    }
    None
}

pub struct Tty {
    file: File,
}

static STOP: AtomicBool = AtomicBool::new(false);

/// A guard is alive: `Tty::raw` makes no second one.
static IN_RAW: AtomicBool = AtomicBool::new(false);

/// The one guard's place in this process. Taking it is one atomic step, so
/// two threads cannot both take it (a second guard would save the first
/// one's raw mode as the mode to restore); dropping it, with the guard or
/// after a failed `Tty::raw`, gives it back.
struct Slot;

impl Slot {
    fn take() -> std::io::Result<Self> {
        IN_RAW
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .map(|_| Self)
            .map_err(|_| std::io::Error::other("the terminal is already in raw mode"))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        IN_RAW.store(false, Ordering::SeqCst);
    }
}

/// The signals the guard's handler took, one bit each (`1 << sig`): raised
/// again once the handlers they replaced are back.
static CAUGHT: AtomicU64 = AtomicU64::new(0);

extern "C" fn on_signal(sig: libc::c_int) {
    CAUGHT.fetch_or(1u64 << (sig & 63), Ordering::SeqCst);
    STOP.store(true, Ordering::SeqCst);
    // 이것을 실패시키는 것: 깨우지 않는 것(마감 없는 wait가 끝나지 않음; a_signal_from_outside_wakes_a_wait_with_no_time_limit).
    wake();
}

/// The write end of the full-screen session's wake pipe once the first
/// session made it, else -1. The pipe is made once per process and never
/// closed (`session`), so a handler that loaded the number never writes into
/// a file that took it over.
static WAKE: AtomicI32 = AtomicI32::new(-1);

/// Called from signal handlers: wakes a session's wait, which may have
/// checked the flags just before this signal came (one byte on the wake
/// pipe; before any session the write to -1 fails at once). Async-signal-safe:
/// atomics and one non-blocking `write`. errno is put back, since the write
/// can fail (EAGAIN on a full pipe, EBADF) between a call the handler
/// interrupted and that call's read of errno.
fn wake() {
    let fd = WAKE.load(Ordering::SeqCst);
    let errno = sys::errno_location();
    // SAFETY: errno_location gives this thread's errno slot, valid while the
    // thread runs; the handler runs on it.
    let was = unsafe { *errno };
    let byte = 1u8;
    // SAFETY: `fd` is the wake pipe's write end, which is never closed, or
    // -1; one byte from a local.
    let _ = unsafe { libc::write(fd, (&raw const byte).cast(), 1) };
    // 이것을 실패시키는 것: errno를 되돌리지 않는 것(waking_writes_one_byte_and_keeps_errno).
    // SAFETY: as above.
    unsafe { *errno = was };
}

const SIGNALS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

/// The terminal as found (its mode and this descriptor's status flags), and
/// the signal handlers it replaced (`None`: the signal was ignored and is
/// left so, as under `nohup`). Putting them back is `Drop`.
struct Raw {
    fd: RawFd,
    saved: libc::termios,
    flags: libc::c_int,
    old: [Option<libc::sigaction>; 3],
    /// The mode was switched (or a switch was tried): `saved` goes back on
    /// `Drop`. A query guard keeps it to the end; a full-screen session
    /// gives the terminal back before a stop and takes it again after
    /// (`restore_terminal`, `reenter`).
    on: bool,
}

/// The terminal's mode and this descriptor's status flags, as they are.
fn read_mode(fd: RawFd) -> std::io::Result<(libc::termios, libc::c_int)> {
    // Zeroed first: tcgetattr need not write every byte. musl passes the
    // structure to the TCGETS ioctl, whose kernel structure is shorter (the
    // tail of `c_cc` and the two speeds stay as they were).
    // SAFETY: an all-zero `termios` (integers and arrays of integers) is a
    // valid value.
    let mut saved: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is an open descriptor and `saved` is a valid structure
    // of the type tcgetattr fills.
    if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is open; F_GETFL only reads its status flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((saved, flags))
}

/// `saved` with no echo, no line editing, no signal keys and no output flow
/// control, where a read returns at once with what is there. `ICRNL` stays:
/// Enter comes as `\n` (or `\r` where the terminal mode has no `ICRNL`).
fn raw_mode(saved: &libc::termios) -> libc::termios {
    let mut raw = *saved;
    raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG | libc::IEXTEN);
    // Ctrl-S would stop the output, and on Linux a write then waits until
    // Ctrl-Q, past any deadline (Ctrl-C cannot end it: ISIG is off). With
    // IXON off the key is input that the next query discards, and Linux
    // restarts output that was stopped before. macOS keeps such output
    // stopped; small writes still return, so the query ends silent.
    raw.c_iflag &= !libc::IXON;
    raw.c_cc[libc::VMIN] = 0;
    raw.c_cc[libc::VTIME] = 0;
    raw
}

/// Whether this process is the terminal's foreground job. Only that job may
/// change the terminal or read from it: a background job that ignores
/// SIGTTOU could change the mode under the foreground shell, and restoring
/// would throw away what the user typed.
fn foreground(fd: RawFd) -> bool {
    // SAFETY: `fd` is open; the call reads the terminal's group.
    let foreground = unsafe { libc::tcgetpgrp(fd) };
    // SAFETY: getpgrp takes no arguments and cannot fail.
    let own = unsafe { libc::getpgrp() };
    foreground == own
}

impl Raw {
    /// Switches `fd` to a mode with no echo, no line editing, no signal keys
    /// and no output flow control, where a read returns at once with what is
    /// there, and makes its writes non-blocking.
    fn enter(fd: RawFd) -> std::io::Result<Self> {
        let (saved, flags) = read_mode(fd)?;
        STOP.store(false, Ordering::SeqCst);
        let mut old: [Option<libc::sigaction>; 3] = [None; 3];
        for (slot, sig) in old.iter_mut().zip(SIGNALS) {
            // SAFETY: an all-zero `sigaction` is a valid starting value.
            let mut was: libc::sigaction = unsafe { std::mem::zeroed() };
            // SAFETY: a null new action only reads the current one into `was`.
            unsafe { libc::sigaction(sig, std::ptr::null(), &mut was) };
            if was.sa_sigaction == libc::SIG_IGN {
                continue;
            }
            // SAFETY: an all-zero `sigaction` is a valid starting value.
            let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
            act.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as usize;
            // No SA_RESTART: `select` must return early (EINTR).
            act.sa_flags = 0;
            // SAFETY: `act.sa_mask` is a valid signal set to empty.
            unsafe { libc::sigemptyset(&mut act.sa_mask) };
            // SAFETY: `act` is initialised and `was` receives the old action.
            unsafe { libc::sigaction(sig, &act, &mut was) };
            *slot = Some(was);
        }
        let mut this = Self {
            fd,
            saved,
            flags,
            old,
            on: false,
        };
        this.take()?;
        Ok(this)
    }

    /// Switches the terminal to `raw_mode(saved)` and makes this
    /// descriptor's writes non-blocking.
    fn take(&mut self) -> std::io::Result<()> {
        // Recorded first: a switch that failed half way is put back too.
        self.on = true;
        let raw = raw_mode(&self.saved);
        // SAFETY: `fd` is open and `raw` is the structure tcgetattr filled.
        if unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &raw) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // A terminal whose reader stopped taking output (a full queue) would
        // hold a blocking write past any deadline. `fd` is this process's own
        // open of /dev/tty, so the flag does not reach the shell's
        // descriptors, which share no open file description with it.
        // SAFETY: `fd` is open; F_SETFL changes only its status flags.
        if unsafe { libc::fcntl(self.fd, libc::F_SETFL, self.flags | libc::O_NONBLOCK) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Takes the terminal again after `restore_terminal`, from the mode it
    /// has now: a job that was stopped comes back to whatever mode the shell
    /// gave the terminal (zsh puts back the one it had at the stop), and the
    /// user may have changed it meanwhile (`stty`).
    fn reenter(&mut self) -> std::io::Result<()> {
        let (saved, flags) = read_mode(self.fd)?;
        self.saved = saved;
        self.flags = flags;
        self.take()
    }

    /// Puts the saved mode and status flags back, when they were switched;
    /// the handlers stay. See `Drop` for the order.
    fn restore_terminal(&mut self) {
        // 이것을 실패시키는 것: 바꾸지 않은 모드도 되돌리는 것(배경에서 tcsetattr; a_session_that_lost_the_terminal_does_not_touch_it).
        if !self.on {
            return;
        }
        self.on = false;
        let (fd, saved) = (self.fd, &self.saved);
        // TCSANOW, not TCSAFLUSH: that one waits for the output to drain.
        restore_with(|| {
            // SAFETY: `fd` is the open terminal this was made for; `saved`
            // came from tcgetattr.
            if unsafe { libc::tcsetattr(fd, libc::TCSANOW, saved) } == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
        for _ in 0..RESTORE_TRIES {
            // SAFETY: as above. A second discard of what arrived meanwhile.
            if unsafe { libc::tcflush(fd, libc::TCIFLUSH) } == 0
                || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
            {
                break;
            }
        }
        // Blocking again, for `Tty::line` and `Tty::say`.
        // SAFETY: as above; F_SETFL puts back the flags F_GETFL read.
        unsafe { libc::fcntl(fd, libc::F_SETFL, self.flags) };
    }
}

/// How often an interrupted call is tried again.
const RESTORE_TRIES: usize = 8;

/// Puts the saved settings back with `set`. A signal can interrupt the call
/// (EINTR), so it is tried again. `true`: restored.
fn restore_with(mut set: impl FnMut() -> std::io::Result<()>) -> bool {
    for _ in 0..RESTORE_TRIES {
        match set() {
            Ok(()) => return true,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    false
}

/// The answer to give once the wait and the discard are over: a stop request
/// wins over everything, an answer included.
fn settle(result: Answer, stop: bool) -> Answer {
    if stop { Answer::Cancelled } else { result }
}

impl Drop for Raw {
    fn drop(&mut self) {
        self.restore_terminal();
        // The handlers go back after the terminal does.
        for (old, sig) in self.old.iter().zip(SIGNALS) {
            if let Some(old) = old {
                // SAFETY: `old` is the action `sigaction` returned for `sig`.
                unsafe { libc::sigaction(sig, old, std::ptr::null_mut()) };
            }
        }
        // A signal the guard took now reaches the handler it was meant for:
        // by default the process ends with it (status 128 + the signal).
        let caught = CAUGHT.swap(0, Ordering::SeqCst);
        for sig in SIGNALS {
            if caught & (1u64 << sig) != 0 {
                // SAFETY: raises a signal in this process; its handler is the
                // one this process had before the guard.
                unsafe { libc::raise(sig) };
            }
        }
    }
}

/// How a write ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sent {
    All,
    /// A signal asked to stop. `partial`: the terminal took the first bytes.
    Stopped {
        partial: bool,
    },
    /// The terminal took no more before the deadline. `partial`: it took
    /// the first bytes.
    TimedOut {
        partial: bool,
    },
}

/// A write that failed. `partial`: the terminal took the first bytes.
#[derive(Debug)]
struct Failed {
    error: std::io::Error,
    partial: bool,
}

/// Writes all of `buf` through `write`, a non-blocking write. When the
/// terminal takes nothing now (`WouldBlock`), `wait()` waits until it can
/// (`false`: the deadline passed, or a stop was asked for). A write that a
/// signal interrupted (EINTR) is not simply tried again: if the signal asked
/// to stop, `Stopped`.
fn write_checked(
    mut write: impl FnMut(&[u8]) -> std::io::Result<usize>,
    mut wait: impl FnMut() -> bool,
    mut buf: &[u8],
) -> Result<Sent, Failed> {
    let stopped = || STOP.load(Ordering::SeqCst);
    let whole = buf.len();
    while !buf.is_empty() {
        let partial = buf.len() < whole;
        let failed = |error| Failed { error, partial };
        match write(buf) {
            Ok(0) => return Err(failed(std::io::Error::other("the terminal took no bytes"))),
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                if stopped() {
                    return Ok(Sent::Stopped { partial });
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if !wait() {
                    return Ok(if stopped() {
                        Sent::Stopped { partial }
                    } else {
                        Sent::TimedOut { partial }
                    });
                }
            }
            Err(e) => return Err(failed(e)),
        }
    }
    Ok(Sent::All)
}

/// Waits until `fd` can be read or `until` passes. `false`: time ran out or
/// a signal asked to stop (only when `stoppable`).
fn readable(fd: RawFd, stoppable: bool) -> impl Fn(Instant) -> bool {
    ready(fd, stoppable, false)
}

/// Waits until `fd` can be written (stoppable), as `readable`.
fn writable(fd: RawFd) -> impl Fn(Instant) -> bool {
    ready(fd, true, true)
}

/// Waits until `fd` can be written (`write`) or read, or `until` passes.
/// `select`, not `poll`: macOS `poll` does not support `/dev/tty` (it reports
/// the descriptor invalid at once).
fn ready(fd: RawFd, stoppable: bool, write: bool) -> impl Fn(Instant) -> bool {
    move |until| loop {
        if stoppable && STOP.load(Ordering::SeqCst) {
            return false;
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        let n = select_one(fd, write, left);
        if n > 0 {
            return true;
        }
        if n < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return false;
        }
    }
}

/// One `select` on `fd` alone, for reading or (`write`) writing, waiting at
/// most `left`: what `select` returns.
#[allow(
    clippy::unnecessary_fallible_conversions,
    reason = "`tv_usec` is 32 bits on macOS and 64 on Linux; one spelling for both"
)]
fn select_one(fd: RawFd, write: bool, left: Duration) -> libc::c_int {
    let mut tv = libc::timeval {
        tv_sec: left.as_secs().try_into().unwrap_or(0),
        tv_usec: left.subsec_micros().try_into().unwrap_or(0),
    };
    let mut set = std::mem::MaybeUninit::<libc::fd_set>::uninit();
    // SAFETY: `set` is writable memory; FD_ZERO initialises all of it.
    unsafe { libc::FD_ZERO(set.as_mut_ptr()) };
    // SAFETY: FD_ZERO above initialised `set`.
    let mut set = unsafe { set.assume_init() };
    // SAFETY: `Tty::open` refuses a descriptor at or above FD_SETSIZE, so
    // `fd` fits the set, and `set` is initialised.
    unsafe { libc::FD_SET(fd, &mut set) };
    let (reads, writes): (*mut libc::fd_set, *mut libc::fd_set) = if write {
        (std::ptr::null_mut(), &mut set)
    } else {
        (&mut set, std::ptr::null_mut())
    };
    // SAFETY: `set` and `tv` are valid for the call; one set, no error set.
    unsafe { libc::select(fd + 1, reads, writes, std::ptr::null_mut(), &mut tv) }
}

/// Whether `fd` has something to read now, without waiting; `false` once a
/// signal asked to stop, so the reply wait ends as a cancel and the clean-up
/// drops what is there unread as a reply.
/// 이것을 실패시키는 것: 멈춤 요청 뒤에도 보는 것(a_stop_before_the_late_look_takes_no_reply).
fn answer_waiting(fd: RawFd) -> bool {
    // The deadline passed: no wait at all.
    let left = Duration::ZERO;
    let found = !STOP.load(Ordering::SeqCst) && select_one(fd, false, left) > 0;
    #[cfg(test)]
    test_terminal::looked(left, found);
    found
}

/// Reads what the terminal sends until a reply of kind `end` is complete.
/// `ready()` waits for something to read (`false`: time ran out, or a stop
/// was asked for); `read` reads it.
fn read_reply(
    end: ReplyEnd,
    mut ready: impl FnMut() -> bool,
    mut read: impl FnMut(&mut [u8]) -> std::io::Result<usize>,
) -> Answer {
    let mut seen: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 64];
    loop {
        if !ready() {
            return if STOP.load(Ordering::SeqCst) {
                Answer::Cancelled
            } else {
                Answer::Silent
            };
        }
        let n = match read(&mut chunk) {
            // Readable but nothing to read: the terminal went away.
            Ok(0) => return Answer::Silent,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Answer::Silent,
        };
        if chunk[..n].contains(&0x03) {
            return Answer::Cancelled;
        }
        if seen.len() + n > end.input_cap() {
            return Answer::Silent;
        }
        seen.extend_from_slice(&chunk[..n]);
        if let Some(reply) = find_answer(&seen, end) {
            return if reply.len() > end.reply_cap() {
                Answer::Silent
            } else {
                Answer::Reply(reply.to_vec())
            };
        }
    }
}

/// Discards what the terminal has sent and nobody read yet. A signal can
/// interrupt the call (EINTR), so it is tried again.
fn flush_input(fd: RawFd) -> std::io::Result<()> {
    for _ in 0..RESTORE_TRIES {
        // SAFETY: `fd` is the open terminal; the call only drops queued input.
        if unsafe { libc::tcflush(fd, libc::TCIFLUSH) } == 0 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    Err(std::io::Error::from(std::io::ErrorKind::Interrupted))
}

/// Drops what was written to the terminal and not sent yet: a request cut
/// short (half an escape sequence), or a whole one whose reply would later
/// land on the command line as typed text. The terminal's queue is shared,
/// so other output still waiting in it goes too.
fn discard_output(fd: RawFd) {
    for _ in 0..RESTORE_TRIES {
        // SAFETY: `fd` is the open terminal; the call only drops queued output.
        if unsafe { libc::tcflush(fd, libc::TCOFLUSH) } == 0
            || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
        {
            return;
        }
    }
}

/// What ends an escape sequence the terminal began to read: CAN, then ST
/// (`ESC \`). xterm, VTE, Windows Terminal and ghostty drop a CSI or OSC
/// sequence in progress on CAN, and the ST that follows ends nothing. kitty
/// drops a CSI on CAN but ends an OSC only on BEL or ST: there the ST ends
/// it with a value that is no query (`?` and CAN; an OSC 11 value that is
/// no color puts the default background back). alacritty and wezterm end an
/// OSC on CAN and carry it out: when exactly `ESC ] 11 ; ?` had reached
/// them, that is a query whose reply comes late. BEL is no choice (it rings
/// outside a sequence), and neither is ST alone (every parser would carry
/// out the half OSC).
const CANCEL: &[u8] = b"\x18\x1b\\";

/// How long the bytes of `CANCEL` may wait for room in the terminal's queue.
const CANCEL_WAIT: Duration = Duration::from_millis(50);

/// After a request was cut short (the terminal took its first bytes, then
/// nothing more: a deadline, a stop or a write error), the terminal's parser
/// is inside an escape sequence and would read later output (a table, the
/// next question) as the rest of it. What is still queued is dropped first
/// (`discard_output`); what the terminal already holds stays, so `CANCEL` is
/// queued behind it, for the terminal to read next. The flush leaves room
/// for its three bytes (Linux and macOS took them at once right after
/// flushing a full queue), but another writer of the same terminal can fill
/// the queue again in between and leave room for only `CAN ESC`, and a
/// lone ESC would start a new sequence: the rest is written as room comes,
/// for at most `CANCEL_WAIT`; the wait for room ignores the stop flag (a
/// write that a signal interrupts while a stop is asked for still ends it).
/// Past that it is given up.
fn cancel_half_escape(fd: RawFd) {
    discard_output(fd);
    let wait = ready(fd, false, true);
    let until = Instant::now() + CANCEL_WAIT;
    #[cfg(test)]
    let takes = std::cell::Cell::new(test_terminal::CANCEL_TAKES.with(std::cell::Cell::take));
    let _ = write_checked(
        |b| {
            #[cfg(test)]
            if let Some(r) = test_terminal::cancel_write(&takes, b, |b| write_once(fd, b)) {
                return r;
            }
            write_once(fd, b)
        },
        || wait(until),
        CANCEL,
    );
}

/// A terminal that takes only part of a write, for tests: `send` and
/// `cancel_half_escape` consult these before each write and wait.
#[cfg(test)]
mod test_terminal;

/// One `write(2)` on `fd`: the bytes taken.
fn write_once(fd: RawFd, b: &[u8]) -> std::io::Result<usize> {
    // SAFETY: `fd` is open and `b` is a valid slice.
    let n = unsafe { libc::write(fd, b.as_ptr().cast(), b.len()) };
    usize::try_from(n).map_err(|_| std::io::Error::last_os_error())
}

/// What `RawGuard::typed` found in the input waiting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Typed {
    /// A Ctrl-C.
    Cancel,
    /// No Ctrl-C, and nothing more waiting.
    Clear,
    /// No Ctrl-C in the first `TYPED_CAP` bytes; more may wait.
    Full,
}

/// How a guard's earlier query ended, when it ended without a reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Spent {
    Silent,
    Cancelled,
}

/// The terminal in raw mode, from `Tty::raw` until it is dropped.
pub struct RawGuard<'a> {
    tty: &'a Tty,
    raw: Raw,
    /// After `_raw`: the place is given back once the terminal is restored.
    _slot: Slot,
    spent: Option<Spent>,
}

impl RawGuard<'_> {
    /// Reads and drops what comes for `LATE_REPLY_DRAIN`, so a late reply
    /// does not stay behind. The wait ignores the stop flag so that a cancel
    /// still reads it all; a 0x03 in it turns `result` into a cancel.
    fn drain(&self, mut result: Answer) -> Answer {
        let fd = self.tty.file.as_raw_fd();
        let mut f = &self.tty.file;
        let mut chunk = [0u8; 64];
        let wait = readable(fd, false);
        let until = Instant::now() + LATE_REPLY_DRAIN;
        #[cfg(test)]
        test_terminal::draining();
        while wait(until) {
            match f.read(&mut chunk) {
                Ok(n) if n > 0 => {
                    if chunk[..n].contains(&0x03) {
                        result = Answer::Cancelled;
                    }
                }
                _ => break,
            }
        }
        result
    }

    /// What the input waiting now holds: a Ctrl-C (0x03), none, or more
    /// than the look reads. Reads at most `TYPED_CAP` bytes without waiting.
    fn typed(&self) -> Typed {
        let mut f = &self.tty.file;
        let mut chunk = [0u8; 64];
        let mut read = 0;
        while read < TYPED_CAP {
            match f.read(&mut chunk) {
                Ok(n) if n > 0 => {
                    if chunk[..n].contains(&0x03) {
                        return Typed::Cancel;
                    }
                    read += n;
                }
                _ => return Typed::Clear,
            }
        }
        Typed::Full
    }

    /// Writes `bytes` until `deadline`. On a timeout what is still queued is
    /// dropped (`discard_output`). When the terminal took the first bytes and
    /// the write ended at the deadline, a stop or an error, the sequence it
    /// began is cancelled (`cancel_half_escape`) before the result returns.
    fn send(&self, bytes: &[u8], deadline: Instant) -> std::io::Result<Sent> {
        let fd = self.tty.file.as_raw_fd();
        let wait = writable(fd);
        #[cfg(test)]
        let room = std::cell::Cell::new(test_terminal::ROOM.with(std::cell::Cell::take));
        let written = write_checked(
            |b| {
                #[cfg(test)]
                if let Some(r) = test_terminal::write(&room, fd, b) {
                    return r;
                }
                write_once(fd, b)
            },
            || {
                #[cfg(test)]
                if let Some(go_on) = test_terminal::wait(&room, deadline) {
                    return go_on;
                }
                wait(deadline)
            },
            bytes,
        );
        let sent = match written {
            Ok(sent) => sent,
            Err(Failed { error, partial }) => {
                if partial {
                    cancel_half_escape(fd);
                }
                return Err(error);
            }
        };
        match sent {
            Sent::TimedOut { partial: true } | Sent::Stopped { partial: true } => {
                cancel_half_escape(fd);
            }
            Sent::TimedOut { partial: false } => discard_output(fd),
            Sent::All | Sent::Stopped { partial: false } => {}
        }
        Ok(sent)
    }
}

impl Terminal for RawGuard<'_> {
    fn query(
        &mut self,
        request: &[u8],
        end: ReplyEnd,
        deadline: Instant,
    ) -> std::io::Result<Answer> {
        match self.spent {
            Some(Spent::Silent) => return Ok(Answer::Silent),
            Some(Spent::Cancelled) => return Ok(Answer::Cancelled),
            None => {}
        }
        let fd = self.tty.file.as_raw_fd();
        // A Ctrl-C typed since the last query is a cancel, not input to throw
        // away; and once a stop is recorded no request goes out, so no reply
        // can come after the terminal is restored.
        // (More typed than the look reads: the query's flush drops the rest.)
        let mut result = if STOP.load(Ordering::SeqCst) || self.typed() == Typed::Cancel {
            Answer::Cancelled
        } else {
            // What came before this query (typed keys, a late reply to an
            // earlier one) is not its answer.
            flush_input(fd)?;
            match self.send(request, deadline)? {
                Sent::All => {
                    let wait = readable(fd, true);
                    let mut f = &self.tty.file;
                    #[cfg(test)]
                    test_terminal::after_send(fd, deadline);
                    // Once the time is up, what is already there still
                    // counts: a process that comes to read only after the
                    // deadline (a loaded machine, a slow build) takes a reply
                    // the terminal sent in time. Each look waits for nothing
                    // and the first empty one ends the wait, so the deadline
                    // holds; the input read is bounded by `end.input_cap()`.
                    // The look is here and not in `ready`: `drain` waits
                    // with `ready` too and would read past its window while
                    // input kept coming, and a write never needs it (a write
                    // is tried before any wait).
                    // 이것을 실패시키는 것: 마감 뒤 이미 와 있는 답을 보지 않는 것(Silent; an_answer_already_there_counts_after_the_deadline),
                    // 마지막 보기가 기다리는 것(nothing_there_after_the_deadline_ends_at_once).
                    read_reply(end, || wait(deadline) || answer_waiting(fd), |b| f.read(b))
                }
                Sent::Stopped { .. } => Answer::Cancelled,
                Sent::TimedOut { .. } => Answer::Silent,
            }
        };
        // A Ctrl-C already queued behind a complete reply (in the next read,
        // typed while the reply came) is a cancel: the guard may end with this
        // query and drop it unread. Looked for in at most `TYPED_CAP` bytes,
        // without waiting, on time or late alike; when more waits, the timed
        // drain reads on and sees one there. (After silence or a cancel the
        // drain below would see it as well.)
        // 이것을 실패시키는 것: 답 뒤에 이미 와 있는 Ctrl-C를 보지 않는 것, 한도를 넘는 입력 뒤의 Ctrl-C를 보지 않는 것
        // (a_ctrl_c_queued_behind_a_reply_cancels).
        let mut drained = false;
        match self.typed() {
            Typed::Cancel => result = Answer::Cancelled,
            Typed::Full => {
                result = self.drain(result);
                drained = true;
            }
            Typed::Clear => {}
        }
        // Silence or a cancel drains, and the stop flag is looked at after
        // that (a stop during the drain wins). A stop that turns a reply into
        // a cancel there, whenever it came, gets the drain too.
        // 이것을 실패시키는 것: 버리기 뒤에 멈춤을 다시 보지 않는 것(a_stop_during_the_drain_cancels), 멈춤으로 취소가 된
        // 답에 버리기를 하지 않는 것(a_stop_right_after_the_reply_still_drains, a_stop_after_the_choice_still_drains),
        // 이미 버렸는데 또 버리는 것(a_ctrl_c_queued_behind_a_reply_cancels의 drains 1).
        #[cfg(test)]
        test_terminal::before_cleanup();
        if !drained && !matches!(result, Answer::Reply(_)) {
            result = self.drain(result);
            drained = true;
        }
        #[cfg(test)]
        test_terminal::before_last_settle();
        let mut result = settle(result, STOP.load(Ordering::SeqCst));
        if !drained && !matches!(result, Answer::Reply(_)) {
            result = self.drain(result);
        }
        self.spent = match result {
            Answer::Reply(_) => None,
            Answer::Silent => Some(Spent::Silent),
            Answer::Cancelled => Some(Spent::Cancelled),
        };
        Ok(result)
    }

    fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        match self.send(bytes, Instant::now() + WRITE_TIMEOUT)? {
            Sent::All => Ok(()),
            Sent::Stopped { .. } => {
                self.spent = Some(Spent::Cancelled);
                Err(std::io::Error::from(std::io::ErrorKind::Interrupted))
            }
            Sent::TimedOut { .. } => {
                self.spent = Some(Spent::Silent);
                Err(std::io::Error::from(std::io::ErrorKind::TimedOut))
            }
        }
    }

    fn columns(&self) -> Option<u16> {
        columns_of(self.tty.file.as_fd())
    }
}

/// Columns of the terminal behind `fd` from `TIOCGWINSZ`; `None` when `fd`
/// is not a terminal (a pipe or a file: the call fails) or the terminal
/// reports 0. Asks nothing and changes no mode, so any descriptor will do,
/// standard output included (`bingsu explain`).
pub fn columns_of(fd: BorrowedFd<'_>) -> Option<u16> {
    // 이것을 실패시키는 것: 0칸을 받는 것(columns_come_from_the_window_size의 0칸 터미널).
    window_size(fd).and_then(|size| (size.cols > 0).then_some(size.cols))
}

/// A terminal window's size in cells.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Size {
    pub cols: u16,
    pub rows: u16,
}

/// Columns and rows of the terminal behind `fd` from `TIOCGWINSZ`, either
/// 0 when the terminal does not know; `None` when `fd` is not a terminal.
/// Asks nothing and changes no mode, as `columns_of`.
pub fn window_size(fd: BorrowedFd<'_>) -> Option<Size> {
    // SAFETY: an all-zero `winsize` is a valid value for the call to fill.
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: the descriptor is borrowed open for the call and `size` is
    // writable memory of the type TIOCGWINSZ fills.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCGWINSZ, &mut size) };
    (rc == 0).then_some(Size {
        cols: size.ws_col,
        rows: size.ws_row,
    })
}

/// Whether `select` can take `fd`: one at or above FD_SETSIZE would make it
/// abort, with the terminal raw.
fn fits_select(fd: RawFd) -> bool {
    // 이것을 실패시키는 것: FD_SETSIZE와 같은 번호를 받는 것, 음수를 받는 것(descriptors_that_fit_select).
    fd >= 0 && fd < RawFd::try_from(libc::FD_SETSIZE).unwrap_or(RawFd::MAX)
}

impl Tty {
    /// `None`: there is no controlling terminal (a pipe, CI, `setsid`).
    pub fn open() -> Option<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_CLOEXEC)
            .open("/dev/tty")
            .ok()?;
        // `select` cannot take a descriptor at or above FD_SETSIZE (it would
        // abort with the terminal raw): such a terminal is not used.
        if !fits_select(file.as_raw_fd()) {
            return None;
        }
        // A device that is not a terminal (or a stale node) is no terminal.
        let mut t = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: the descriptor is open and `t` is writable memory.
        if unsafe { libc::tcgetattr(file.as_raw_fd(), t.as_mut_ptr()) } != 0 {
            return None;
        }
        foreground(file.as_raw_fd()).then_some(Self { file })
    }

    /// The window's size now (`window_size`): 0 where the terminal does
    /// not know.
    pub fn size(&self) -> Option<Size> {
        window_size(self.file.as_fd())
    }

    pub fn say(&self, text: &str) {
        let _ = sys::write_fd(self.file.as_raw_fd(), text.as_bytes());
    }

    /// One line typed by the user, lower-cased and trimmed, at most 64
    /// bytes. `None` at end of input (Ctrl-D) or an error.
    pub fn line(&self) -> Option<String> {
        let mut f = &self.file;
        let mut out = Vec::new();
        let mut b = [0u8; 1];
        loop {
            match f.read(&mut b) {
                Ok(1) if b[0] == b'\n' => break,
                Ok(1) => {
                    if out.len() < 64 {
                        out.push(b[0]);
                    }
                }
                _ => return None,
            }
        }
        Some(String::from_utf8_lossy(&out).trim().to_lowercase())
    }

    /// The terminal in raw mode until the guard is dropped. An error when
    /// this process is no longer the foreground job (it may have been moved
    /// to the background after `open`), when the mode cannot be set, or
    /// while another guard in this process is alive (the signal flag and
    /// handlers are process-wide).
    pub fn raw(&self) -> std::io::Result<RawGuard<'_>> {
        let slot = self.claim()?;
        let raw = Raw::enter(self.file.as_raw_fd())?;
        Ok(RawGuard {
            tty: self,
            raw,
            _slot: slot,
            spent: None,
        })
    }

    /// The one guard's place, for the terminal's foreground job only.
    fn claim(&self) -> std::io::Result<Slot> {
        if !foreground(self.file.as_raw_fd()) {
            return Err(std::io::Error::other("not the terminal's foreground job"));
        }
        Slot::take()
    }

    /// Sends `OSC 11 ; ?` and waits up to `REPLY_TIMEOUT` for the answer.
    /// After anything but an answer the terminal is read for
    /// `LATE_REPLY_DRAIN` more and what comes is thrown away, whether the
    /// wait ended in silence or in a cancel; a cancel that arrives during
    /// that time still counts.
    pub fn ask_background(&self) -> std::io::Result<Answer> {
        let mut guard = self.raw()?;
        // The time limit counts from before the query is written, so a late
        // start of this process after the write (a busy machine) cannot make
        // an answer count that came later than the limit after the query.
        let until = Instant::now() + REPLY_TIMEOUT;
        guard.query(b"\x1b]11;?\x1b\\", ReplyEnd::Osc(b"11;"), until)
    }
}

#[cfg(test)]
mod tests;
