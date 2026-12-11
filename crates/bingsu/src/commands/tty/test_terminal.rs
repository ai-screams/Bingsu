use super::STOP;
use std::cell::{Cell, RefCell};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// What the terminal does once it took its bytes of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Then {
    /// Takes nothing more; the write waits to its deadline.
    Stall,
    /// The next write fails (EIO).
    Fail,
    /// Takes nothing more; the write tells `STOPPER` and waits until a
    /// signal asks to stop.
    Stop,
}

/// What the process does between the next request and reading its
/// reply, as one that comes to read only after the deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Late {
    /// Waits until the terminal sent something, then until the deadline
    /// passed.
    Answered,
    /// As `Answered`, with a SIGTERM to this process once the terminal
    /// sent something.
    AnsweredThenTerm,
    /// Waits until the deadline passed.
    Unanswered,
    /// Waits until the terminal sent something and 50 ms more, so all of
    /// it is there; the deadline is not waited for (an on-time read).
    Settled,
}

thread_local! {
    /// How the next query comes to read its reply.
    pub(super) static LATE: Cell<Option<Late>> = const { Cell::new(None) };
    /// Looks after the deadline (`answer_waiting`), counted, and the time
    /// the last one was given and what it found.
    pub(super) static LOOKS: Cell<usize> = const { Cell::new(0) };
    pub(super) static LAST_LOOK: Cell<Option<(Duration, bool)>> = const { Cell::new(None) };
    /// A SIGTERM between the reply wait and the clean-up of the next query.
    pub(super) static TERM_BEFORE_CLEANUP: Cell<bool> = const { Cell::new(false) };
    /// A SIGTERM after the clean-up was chosen, before the last look at
    /// the stop flag.
    pub(super) static TERM_BEFORE_LAST_SETTLE: Cell<bool> = const { Cell::new(false) };
    /// Drains begun.
    pub(super) static DRAINS: Cell<usize> = const { Cell::new(0) };
    /// A SIGTERM as the next drain begins.
    pub(super) static TERM_IN_DRAIN: Cell<bool> = const { Cell::new(false) };
    /// How many bytes of the next request the terminal takes, then what.
    pub(super) static ROOM: Cell<Option<(usize, Then)>> = const { Cell::new(None) };
    /// How many bytes of the next cancel the terminal takes in its first
    /// write; it then reports itself full once.
    pub(super) static CANCEL_TAKES: Cell<Option<usize>> = const { Cell::new(None) };
    /// Told once a request ending in `Then::Stop` took its bytes.
    pub(super) static STOPPER: RefCell<Option<std::sync::mpsc::Sender<()>>> =
        const { RefCell::new(None) };
}

/// Between the request and its reply, as `LATE` says.
pub(super) fn after_send(fd: std::os::fd::RawFd, deadline: Instant) {
    let Some(late) = LATE.take() else {
        return;
    };
    if late != Late::Unanswered {
        // Reads nothing: the reply stays for the query.
        let _ = super::ready(fd, false, false)(Instant::now() + Duration::from_secs(5));
    }
    if late == Late::AnsweredThenTerm {
        // SAFETY: raises SIGTERM in this process; the guard's handler takes it.
        unsafe { libc::raise(libc::SIGTERM) };
    }
    let until = if late == Late::Settled {
        Instant::now() + Duration::from_millis(50)
    } else {
        deadline + Duration::from_millis(20)
    };
    while Instant::now() <= until {
        std::thread::sleep(Duration::from_millis(5));
    }
}

pub(super) fn looked(left: Duration, found: bool) {
    LOOKS.set(LOOKS.get() + 1);
    LAST_LOOK.set(Some((left, found)));
}

pub(super) fn before_cleanup() {
    if TERM_BEFORE_CLEANUP.take() {
        // SAFETY: raises SIGTERM in this process; the guard's handler takes it.
        unsafe { libc::raise(libc::SIGTERM) };
    }
}

pub(super) fn before_last_settle() {
    if TERM_BEFORE_LAST_SETTLE.take() {
        // SAFETY: raises SIGTERM in this process; the guard's handler takes it.
        unsafe { libc::raise(libc::SIGTERM) };
    }
}

pub(super) fn draining() {
    DRAINS.set(DRAINS.get() + 1);
    if TERM_IN_DRAIN.take() {
        // SAFETY: raises SIGTERM in this process; the guard's handler takes it.
        unsafe { libc::raise(libc::SIGTERM) };
    }
}

/// A request write on `fd` under `room`: `None` writes as usual. Once
/// the terminal took its bytes, this waits until the test's terminal
/// says it read them (`read_by_the_terminal`), so the flush that follows
/// cannot take them back (as a terminal that read the start of a request
/// and then stopped).
pub(super) fn write(
    room: &Cell<Option<(usize, Then)>>,
    fd: std::os::fd::RawFd,
    b: &[u8],
) -> Option<std::io::Result<usize>> {
    let (left, then) = room.get()?;
    Some(match (left, then) {
        (0, Then::Fail) => Err(std::io::Error::from_raw_os_error(libc::EIO)),
        (0, _) => Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
        _ => {
            let n = super::write_once(fd, &b[..b.len().min(left)]);
            if let Ok(n) = n {
                room.set(Some((left - n, then)));
                if n == left {
                    read_by_the_terminal(fd);
                }
            }
            n
        }
    })
}

/// What the test's terminal sends once it read the start of a request.
pub(super) const READ: u8 = b'!';

/// Waits (at most 5 s) until the test's terminal sends `READ`, and reads
/// it. Asking the pseudo-terminal does not do: on Linux written bytes
/// leave its output queue at once, but a flush right after still drops
/// those its reading side has not taken in yet.
fn read_by_the_terminal(fd: std::os::fd::RawFd) {
    if super::ready(fd, false, false)(Instant::now() + Duration::from_secs(5)) {
        let mut byte = 0u8;
        // SAFETY: `fd` is the open terminal; one writable byte.
        let n = unsafe { libc::read(fd, (&mut byte as *mut u8).cast(), 1) };
        assert_eq!((n, byte), (1, READ), "the terminal said it read the start");
    }
}

/// A request's wait under `room`: `None` waits as usual.
pub(super) fn wait(room: &Cell<Option<(usize, Then)>>, deadline: Instant) -> Option<bool> {
    match room.get()? {
        (0, Then::Stall) => {
            std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
            Some(false)
        }
        (0, Then::Stop) => {
            if let Some(tell) = STOPPER.with(|s| s.borrow_mut().take()) {
                let _ = tell.send(());
            }
            let until = Instant::now() + Duration::from_secs(5);
            while !STOP.load(Ordering::SeqCst) && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(1));
            }
            Some(false)
        }
        _ => None,
    }
}

/// A cancel write under `takes`: the first write takes that many bytes,
/// the next finds no room; `None` writes as usual.
pub(super) fn cancel_write(
    takes: &Cell<Option<usize>>,
    b: &[u8],
    mut write: impl FnMut(&[u8]) -> std::io::Result<usize>,
) -> Option<std::io::Result<usize>> {
    match takes.get()? {
        0 => {
            takes.set(None);
            Some(Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)))
        }
        n => {
            takes.set(Some(0));
            Some(write(&b[..b.len().min(n)]))
        }
    }
}
