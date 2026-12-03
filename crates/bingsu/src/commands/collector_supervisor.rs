//! Bounded pipe exchange. Only validated final values cross the publication gate.
use super::{
    collector_process::{self, OwnedChild, SignalChild, now_ns},
    helper_limits::{CollectorRegistration, Watchdog},
    snapshot_store::StoreError,
};
use bingsu_core::{
    collection::{
        response::Completed,
        selection::PRODUCT,
        wire::{self, EndReason, Frame, Kind, Request, Transcript},
    },
    field::SegmentDecl,
    snapshot::ClockSource,
};
use std::{
    fs::File,
    io::{self, Read, Write},
    ops::ControlFlow,
    os::fd::AsRawFd,
    sync::{Arc, Condvar, Mutex},
    thread::JoinHandle,
    time::Duration,
};

const READY_NS: u64 = 100_000_000;
const LIFE_NS: u64 = 1_000_000_000;
const REQUEST_MS: u32 = 50;
/// The longest wait, after Complete and the pipe's end, for the worker to
/// exit before its result is published (Linux rounds the poll up to whole
/// milliseconds, see `reap_by`).
const REAP_WAIT_NS: u64 = 5_000_000;
#[cfg(test)]
pub(crate) static POLL_INTERRUPTS: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(0);

type Publisher = Box<dyn FnOnce(Completed) -> Result<(), StoreError> + Send>;

pub(crate) struct CollectorJob {
    child: OwnedChild,
    request: Request,
    input: File,
    output: File,
    _lock: File,
    registration: CollectorRegistration,
    started_ns: u64,
    lifecycle: Lifecycle,
    publication_clock: Option<Arc<std::sync::atomic::AtomicU64>>,
    life_ns: u64,
    helper_ns: u64,
    catalog: &'static [SegmentDecl],
    #[cfg(test)]
    fixture_clock: bool,
    #[cfg(test)]
    ready_ns: Option<u64>,
    #[cfg(test)]
    fixture_allowances: Option<(u64, u64)>,
}

/// Helper-local monotonic observations, never timestamps subtracted across processes.
/// Missing events stay None on failure; observation cannot admit work or extend a deadline.
#[derive(Debug, Default, Clone)]
#[allow(dead_code, reason = "M3b lifecycle measurement report")]
pub(crate) struct Lifecycle {
    pub verify_start: Option<u64>,
    pub verify_end: Option<u64>,
    pub spawn_enter: Option<u64>,
    pub spawn_return: Option<u64>,
    pub ready: Option<u64>,
    pub request_sent: Option<u64>,
    pub completed: Option<u64>,
    pub response_renamed: Option<u64>,
    pub lock_acquired: Option<u64>,
    pub lock_closed: Option<u64>,
    pub request_deadline: Option<u64>,
    pub landlock_abi: Option<u32>,
    pub as_baseline: Option<u64>,
    /// When the supervisor reaped the worker.
    pub reaped: Option<u64>,
    /// Just before the publisher was called.
    pub publish_started: Option<u64>,
}

#[derive(Debug)]
pub(crate) struct SupervisionReport {
    pub reason: EndReason,
    pub bytes: u32,
    pub frames: u16,
    pub kill_requested: bool,
    pub reaped: bool,
    pub published: bool,
    pub lifecycle: Lifecycle,
    pub progress: wire::Progress,
    #[cfg(test)]
    pub unconfined_reads: u32,
    #[cfg(test)]
    pub unconfined_decodes: u32,
    /// Waits of the exchange loop: polls and stall sleeps.
    #[cfg(test)]
    pub waits: u32,
    /// Stall sleeps of the exchange loop.
    #[cfg(test)]
    pub stalls: u32,
    /// Stall sleeps that were the first after a write took bytes and lasted
    /// longer than `STALL_FIRST`: a stall that did not start over.
    #[cfg(test)]
    pub stalls_not_restarted: u32,
}

impl SupervisionReport {
    /// `progress` is assigned only AFTER Transcript::accept validates the A
    /// transition. Hidden, initial Progress and GC admission are not A evidence.
    pub(crate) fn breaker_observation(&self) -> (wire::Progress, EndReason) {
        (self.progress, self.reason)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Permission {
    Pending,
    Confined,
    Cancelled,
}
struct Barrier {
    state: Mutex<Permission>,
    changed: Condvar,
}
pub(crate) struct SupervisorHandle {
    thread: Option<JoinHandle<SupervisionReport>>,
    barrier: Arc<Barrier>,
    signal: SignalChild,
}

impl CollectorJob {
    #[cfg(test)]
    #[allow(
        dead_code,
        reason = "Linux native integration fixes the pidfd before TSYNC"
    )]
    pub fn child_pidfd(&self) -> Option<std::os::fd::RawFd> {
        self.child.pidfd()
    }

    #[cfg(test)]
    #[allow(dead_code, reason = "native integration observes queued Ready bytes")]
    pub(crate) fn fixture_input(&self) -> io::Result<File> {
        self.input.try_clone()
    }

    #[cfg(test)]
    #[allow(dead_code, reason = "used by the native integration target")]
    pub(crate) fn fixture(
        exe: &std::ffi::OsStr,
        mode: &std::ffi::OsStr,
        request: Request,
        lock: File,
        watchdog: &Watchdog,
        catalog: &'static [SegmentDecl],
    ) -> io::Result<Self> {
        Self::fixture_timed(exe, mode, request, lock, watchdog, catalog, None)
    }

    /// Inject before spawning/registering, so semantic tests never enter the
    /// production 100ms Ready window. Product deadline tests pass None.
    #[cfg(test)]
    #[allow(dead_code, reason = "native stage stream integration")]
    pub(crate) fn fixture_timed(
        exe: &std::ffi::OsStr,
        mode: &std::ffi::OsStr,
        request: Request,
        lock: File,
        watchdog: &Watchdog,
        catalog: &'static [SegmentDecl],
        allowances: Option<(u64, u64)>,
    ) -> io::Result<Self> {
        let mut job = Self::launch(
            request,
            lock,
            watchdog,
            now_ns()?,
            catalog,
            allowances,
            |read, write, lock, deadline| {
                collector_process::spawn_args(exe, &[mode], read, write, lock, deadline)
            },
        )?;
        job.fixture_clock = true;
        Ok(job)
    }

    pub(crate) fn new(
        exe: &std::ffi::OsStr,
        request: Request,
        lock: File,
        watchdog: &Watchdog,
        started_ns: u64,
        probe: Option<&super::collector::CollectorProbeFd>,
    ) -> io::Result<Self> {
        Self::launch(
            request,
            lock,
            watchdog,
            started_ns,
            PRODUCT.segments,
            #[cfg(test)]
            None,
            |read, write, lock, deadline| {
                collector_process::spawn(exe, read, write, lock, deadline, probe)
            },
        )
    }

    fn launch(
        request: Request,
        lock: File,
        watchdog: &Watchdog,
        started_ns: u64,
        catalog: &'static [SegmentDecl],
        #[cfg(test)] fixture_allowances: Option<(u64, u64)>,
        spawn: impl FnOnce(&File, &File, &File, u64) -> io::Result<OwnedChild>,
    ) -> io::Result<Self> {
        let (ready_ns, life_ns) = deadlines(started_ns, watchdog.expires_ns());
        #[cfg(test)]
        let ready_ns = fixture_allowances.map_or(ready_ns, |(ready, _)| {
            started_ns.saturating_add(ready).min(life_ns)
        });
        if now_ns()? >= life_ns {
            return Err(io::Error::other("collector lifetime"));
        }
        let (input, response) = collector_process::pipe()?;
        let (request_read, output) = collector_process::pipe()?;
        collector_process::nonblocking(&input)?;
        collector_process::nonblocking(&output)?;
        if now_ns()? >= ready_ns {
            return Err(io::Error::other("collector startup deadline"));
        }
        let child = spawn(&request_read, &response, &lock, watchdog.expires_ns())?;
        let registration = watchdog.register_collector(&child, ready_ns)?;
        let lifecycle = Lifecycle {
            spawn_enter: child.spawn_enter,
            spawn_return: child.spawn_return,
            ..Lifecycle::default()
        };
        Ok(Self {
            child,
            request,
            input,
            output,
            _lock: lock,
            registration,
            started_ns,
            lifecycle,
            publication_clock: None,
            life_ns,
            helper_ns: watchdog.expires_ns(),
            catalog,
            #[cfg(test)]
            fixture_clock: false,
            #[cfg(test)]
            ready_ns: None,
            #[cfg(test)]
            fixture_allowances,
        })
    }

    pub(crate) fn observations(
        mut self,
        verify_start: Option<u64>,
        verify_end: Option<u64>,
        lock_acquired: Option<u64>,
        publication_clock: Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        self.lifecycle.verify_start = verify_start;
        self.lifecycle.verify_end = verify_end;
        self.lifecycle.lock_acquired = lock_acquired;
        self.publication_clock = Some(publication_clock);
        self
    }

    pub fn start(self, publish: Publisher) -> io::Result<SupervisorHandle> {
        let signal = self.child.signal_copy()?;
        let barrier = Arc::new(Barrier {
            state: Mutex::new(Permission::Pending),
            changed: Condvar::new(),
        });
        let gate = barrier.clone();
        let thread = std::thread::Builder::new()
            .name("collect-supervisor".into())
            .stack_size(512 * 1024)
            .spawn(move || self.run(publish, gate))?;
        Ok(SupervisorHandle {
            thread: Some(thread),
            barrier,
            signal,
        })
    }

    fn run(mut self, publish: Publisher, barrier: Arc<Barrier>) -> SupervisionReport {
        let mut publish = Some(publish);
        let mut report = SupervisionReport {
            reason: EndReason::Resource,
            bytes: 0,
            frames: 0,
            kill_requested: false,
            reaped: false,
            published: false,
            lifecycle: self.lifecycle.clone(),
            progress: wire::Progress::default(),
            #[cfg(test)]
            unconfined_reads: 0,
            #[cfg(test)]
            unconfined_decodes: 0,
            #[cfg(test)]
            waits: 0,
            #[cfg(test)]
            stalls: 0,
            #[cfg(test)]
            stalls_not_restarted: 0,
        };
        let result = Transcript::with_catalog(&self.request, self.catalog);
        if let Ok(mut transcript) = result {
            // Spec message rule line 672 and deadline/publication rule line 709
            // do not give Complete priority over a later termination. A peer
            // that sends Complete but keeps its pipe open can reach Deadline;
            // retain that reason in both this report and Transcript::finish.
            report.reason = self.exchange(&mut transcript, &mut report, &barrier);
            if report.reason != EndReason::Complete {
                report.reason = self.registration.reason().unwrap_or(report.reason);
            }
            if report.reason != EndReason::Complete {
                let _ = self.child.signal(libc::SIGKILL);
            }
            // Cancellation also gates publication. No snapshot lock is owned
            // here, and a stalled publisher cannot block the watchdog.
            let clock = super::clock::SystemClock.observe();
            #[cfg(test)]
            let clock = if self.fixture_clock {
                fixture_clock()
            } else {
                clock
            };
            let completed = clock
                .ok()
                .and_then(|clock| transcript.finish(report.reason, clock).ok().flatten());
            if let Some(completed) = completed {
                let mut permission = barrier.state.lock().unwrap_or_else(|e| e.into_inner());
                while *permission == Permission::Pending {
                    let remaining = self.helper_ns.saturating_sub(now_ns().unwrap_or(u64::MAX));
                    if remaining == 0 {
                        break;
                    }
                    permission = barrier
                        .changed
                        .wait_timeout(permission, Duration::from_nanos(remaining))
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
                if *permission == Permission::Confined
                    && now_ns().is_ok_and(|now| now < self.helper_ns)
                {
                    // Serialize cancellation with the publication admission.
                    drop(permission);
                    report.lifecycle.publish_started = now_ns().ok();
                    report.published = publish.take().unwrap()(completed).is_ok();
                    report.lifecycle.response_renamed =
                        self.publication_clock.as_ref().and_then(|stamp| {
                            let value = stamp.load(std::sync::atomic::Ordering::Acquire);
                            (value != 0).then_some(value)
                        });
                }
            }
            // EOF is not proof of process death. Complete workers that keep
            // running remain registered until the request's absolute deadline.
            loop {
                match self.child.reap() {
                    Ok(true) => {
                        report.reaped = true;
                        if report.lifecycle.reaped.is_none() {
                            report.lifecycle.reaped = now_ns().ok();
                        }
                        break;
                    }
                    Ok(false) => {}
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
                if now_ns().map_or(true, |n| n >= self.helper_ns) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        report.kill_requested = self.child.kill_requested();
        drop(self._lock);
        // An uncalled publisher still owns CollectionStore and its lock copy.
        // Preserve close order (job copy, then captured store), and timestamp
        // only after both have closed, including the no-publication path.
        drop(publish);
        report.lifecycle.lock_closed = now_ns().ok();
        #[cfg(test)]
        if self.fixture_clock {
            eprintln!(
                "lifecycle: spawn_to_ready_ns={:?}, spawn_to_lock_close_ns={}, ready_deadline_ns={}, life_deadline_ns={}, reason={:?}",
                self.ready_ns
                    .map(|ready| ready.saturating_sub(self.started_ns)),
                now_ns().unwrap().saturating_sub(self.started_ns),
                deadlines(self.started_ns, self.helper_ns).0,
                self.life_ns,
                report.reason
            );
        }
        report
    }

    fn exchange(
        &mut self,
        transcript: &mut Transcript,
        report: &mut SupervisionReport,
        barrier: &Barrier,
    ) -> EndReason {
        // The supervisor thread must exist before TSYNC, but cannot touch the
        // hostile pipe until both limits and the synchronized filter are live.
        // Waiting consumes the original spawn-to-Ready budget.
        let deadline = deadlines(self.started_ns, self.helper_ns).0;
        #[cfg(test)]
        let deadline = self.fixture_allowances.map_or(deadline, |(ready, _)| {
            self.started_ns.saturating_add(ready).min(self.life_ns)
        });
        if let ControlFlow::Break(reason) = wait_confined(barrier, deadline) {
            return reason;
        }
        Exchange {
            job: self,
            transcript,
            report,
            barrier,
            deadline,
            buffer: Box::new([0u8; wire::FRAME_MAX]),
            have: 0,
            want: wire::HEADER,
            outgoing: Vec::new(),
            sent: 0,
            ready: false,
            complete: false,
            stall: Duration::ZERO,
            room_said: false,
            #[cfg(test)]
            took_bytes: false,
        }
        .run()
    }
}

/// Wait until the worker is confined, within the spawn-to-Ready `deadline`.
fn wait_confined(barrier: &Barrier, deadline: u64) -> ControlFlow<EndReason> {
    let mut permission = barrier.state.lock().unwrap_or_else(|e| e.into_inner());
    while *permission == Permission::Pending {
        let Ok(now) = now_ns() else {
            return ControlFlow::Break(EndReason::Resource);
        };
        let remaining = deadline.saturating_sub(now);
        if remaining == 0 {
            return ControlFlow::Break(EndReason::Deadline);
        }
        permission = barrier
            .changed
            .wait_timeout(permission, Duration::from_nanos(remaining))
            .unwrap_or_else(|e| e.into_inner())
            .0;
    }
    if *permission != Permission::Confined {
        return ControlFlow::Break(EndReason::Resource);
    }
    ControlFlow::Continue(())
}

/// One request exchange with a confined worker: the frame being read, the
/// request being written, and the deadline, which is the Ready bound until
/// Ready and the request's end after it.
struct Exchange<'a> {
    job: &'a mut CollectorJob,
    transcript: &'a mut Transcript,
    report: &'a mut SupervisionReport,
    barrier: &'a Barrier,
    deadline: u64,
    buffer: Box<[u8; wire::FRAME_MAX]>,
    have: usize,
    want: usize,
    outgoing: Vec<u8>,
    sent: usize,
    ready: bool,
    complete: bool,
    // macOS reports a full pipe smaller than 16 KiB as writable (XNU
    // counts at least 16 KiB of room for POLLOUT) while every write finds
    // none: a pipe stays that small when the kernel is short of pipe
    // memory. After a poll said the request pipe had room and the write
    // still took nothing, the loop sleeps instead of polling, from 50 us
    // doubling to 1 ms, until a write takes bytes again: no spin to the
    // deadline, and a 512-byte pipe still takes a large request in time
    // (the collector reads it as it comes). `room_said` is the word of the
    // last poll, and a response read loops back without polling, so on a
    // pipe whose POLLOUT is exact a stall could still start after such a
    // read. It does not in a working exchange (the collector answers only
    // after the whole request), and it would end at the next write that
    // takes bytes, each sleep at most 1 ms and never past the deadline.
    stall: Duration,
    room_said: bool,
    // Whether a write took bytes since the last stall sleep (tests only).
    #[cfg(test)]
    took_bytes: bool,
}

/// What the loop does after a read: read again at once, or wait for the pipes.
enum Next {
    Read,
    Wait,
}

impl Exchange<'_> {
    fn run(mut self) -> EndReason {
        loop {
            if let ControlFlow::Break(reason) = self.step() {
                return reason;
            }
        }
    }

    fn step(&mut self) -> ControlFlow<EndReason> {
        self.live()?;
        self.write()?;
        if let Next::Read = self.read()? {
            return ControlFlow::Continue(());
        }
        self.wait()
    }

    fn live(&self) -> ControlFlow<EndReason> {
        let Ok(now) = now_ns() else {
            return ControlFlow::Break(EndReason::Resource);
        };
        if now >= self.deadline {
            return ControlFlow::Break(EndReason::Deadline);
        }
        if *self.barrier.state.lock().unwrap_or_else(|e| e.into_inner()) == Permission::Cancelled {
            return ControlFlow::Break(EndReason::Resource);
        }
        ControlFlow::Continue(())
    }

    fn write(&mut self) -> ControlFlow<EndReason> {
        if self.sent >= self.outgoing.len() {
            return ControlFlow::Continue(());
        }
        match self.job.output.write(&self.outgoing[self.sent..]) {
            Ok(0) => return ControlFlow::Break(EndReason::WorkerExit),
            Ok(n) => {
                self.sent += n;
                self.stall = Duration::ZERO;
                #[cfg(test)]
                {
                    self.took_bytes = true;
                }
                if self.sent == self.outgoing.len() {
                    if self.transcript.request_sent().is_err() {
                        return ControlFlow::Break(EndReason::Protocol);
                    }
                    self.report.lifecycle.request_sent = now_ns().ok();
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                self.stall = grow_stall(self.stall, self.room_said);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return ControlFlow::Break(EndReason::WorkerExit),
        }
        if now_ns().map_or(true, |now| now >= self.deadline) {
            return ControlFlow::Break(EndReason::Deadline);
        }
        ControlFlow::Continue(())
    }

    fn read(&mut self) -> ControlFlow<EndReason, Next> {
        #[cfg(test)]
        if *self.barrier.state.lock().unwrap_or_else(|e| e.into_inner()) == Permission::Pending {
            self.report.unconfined_reads += 1;
        }
        match self.job.input.read(&mut self.buffer[self.have..self.want]) {
            Ok(0) => ControlFlow::Break(self.at_eof()),
            Ok(n) => {
                self.report.bytes += n as u32;
                if self.report.bytes as usize > wire::STREAM_MAX {
                    return ControlFlow::Break(EndReason::Protocol);
                }
                if self.complete {
                    return ControlFlow::Break(EndReason::Protocol);
                }
                self.have += n;
                if now_ns().map_or(true, |now| now >= self.deadline) {
                    return ControlFlow::Break(EndReason::Deadline);
                }
                if self.have == wire::HEADER {
                    let Ok(length) = wire::frame_len(&self.buffer[..self.have]) else {
                        return ControlFlow::Break(EndReason::Protocol);
                    };
                    self.want = length;
                }
                if self.have == self.want {
                    self.frame()?;
                }
                ControlFlow::Continue(Next::Read)
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => ControlFlow::Continue(Next::Read),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => ControlFlow::Continue(Next::Wait),
            Err(_) => ControlFlow::Break(EndReason::WorkerExit),
        }
    }

    fn at_eof(&mut self) -> EndReason {
        if self.complete {
            if self
                .transcript
                .accept_bytes(&self.buffer[..self.have])
                .is_err()
            {
                return EndReason::Protocol;
            }
            // The worker closed its pipe after Complete and is exiting. Reap
            // it before the result is published, so slow publication I/O
            // cannot keep it a zombie. The wait is bounded: REAP_WAIT_NS or
            // what is left of the request, whichever is shorter (see
            // `reap_by` for the poll's rounding). A worker still running then,
            // or one whose exit cannot be waited for, is reaped after
            // publication, as before.
            let end = now_ns().map_or(0, |now| {
                now.saturating_add(reap_wait_ns(now, self.deadline))
            });
            if reap_by(&mut self.job.child, end) {
                self.report.reaped = true;
                self.report.lifecycle.reaped = now_ns().ok();
            }
            return EndReason::Complete;
        }
        // A timeout status cannot excuse malformed/truncated frames
        // or EOF before the complete request. Wait only at a clean
        // frame boundary, within the original absolute deadline.
        if self.have != 0 || !self.ready || self.sent != self.outgoing.len() {
            return EndReason::Protocol;
        }
        loop {
            match self.job.child.reap() {
                Ok(true) => {
                    self.report.lifecycle.reaped = now_ns().ok();
                    return if self.job.child.exit_code() == Some(wire::DEADLINE_EXIT_CODE) {
                        EndReason::Deadline
                    } else {
                        EndReason::Protocol
                    };
                }
                Ok(false) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return EndReason::Protocol,
            }
            if now_ns().map_or(true, |now| now >= self.deadline) {
                return EndReason::Deadline;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn frame(&mut self) -> ControlFlow<EndReason> {
        #[cfg(test)]
        if *self.barrier.state.lock().unwrap_or_else(|e| e.into_inner()) == Permission::Pending {
            self.report.unconfined_decodes += 1;
        }
        let Ok(frame) = wire::decode_frame(&self.buffer[..self.have]) else {
            return ControlFlow::Break(EndReason::Protocol);
        };
        self.report.frames += 1;
        // The codec is transactional, not latched: the adapter
        // must return at its FIRST rejection.
        if self.transcript.accept(frame).is_err() {
            return ControlFlow::Break(EndReason::Protocol);
        }
        // Success is only the codec-validated transition after
        // A evidence, never receipt of an arbitrary frame.
        if frame.kind == Kind::Progress {
            self.report.progress =
                wire::Progress::decode(frame.payload).expect("validated Progress");
        }
        self.complete = frame.kind == Kind::Complete;
        if self.complete {
            self.report.lifecycle.completed = now_ns().ok();
        }
        if !self.ready {
            self.ready = true;
            let Ok(start) = now_ns() else {
                return ControlFlow::Break(EndReason::Resource);
            };
            #[cfg(test)]
            {
                self.job.ready_ns = Some(start);
            }
            self.report.lifecycle.ready = Some(start);
            self.report.lifecycle.landlock_abi = Some(u32::from_le_bytes(
                frame.payload[12..16].try_into().unwrap(),
            ));
            self.report.lifecycle.as_baseline = Some(u64::from_le_bytes(
                frame.payload[16..24].try_into().unwrap(),
            ));
            self.begin_request(start)?;
        }
        self.have = 0;
        self.want = if self.complete { 1 } else { wire::HEADER };
        ControlFlow::Continue(())
    }

    fn begin_request(&mut self, start: u64) -> ControlFlow<EndReason> {
        let budget = request_budget(self.job.life_ns, start, self.job.request.budget_ms);
        if budget == 0 {
            return ControlFlow::Break(EndReason::Deadline);
        }
        self.job.request.budget_ms = budget;
        self.deadline = start
            .saturating_add(u64::from(budget) * 1_000_000)
            .min(self.job.life_ns);
        #[cfg(test)]
        if let Some((_, request)) = self.job.fixture_allowances {
            self.deadline = start.saturating_add(request).min(self.job.life_ns);
        }
        // The watchdog starts with Ready's tighter bound;
        // after Ready its bound becomes the request end.
        if self.job.registration.begin_request(self.deadline).is_err() {
            return ControlFlow::Break(EndReason::Protocol);
        }
        self.report.lifecycle.request_deadline = Some(self.deadline);
        let Ok(bytes) = request_bytes(&self.job.request, &mut self.buffer) else {
            return ControlFlow::Break(EndReason::Protocol);
        };
        self.outgoing = bytes;
        ControlFlow::Continue(())
    }

    fn wait(&mut self) -> ControlFlow<EndReason> {
        let Ok(now) = now_ns() else {
            return ControlFlow::Break(EndReason::Resource);
        };
        if now >= self.deadline {
            return ControlFlow::Break(EndReason::Deadline);
        }
        if !self.stall.is_zero() && self.sent < self.outgoing.len() {
            #[cfg(test)]
            {
                self.report.waits += 1;
                self.report.stalls += 1;
                if std::mem::take(&mut self.took_bytes) && self.stall > STALL_FIRST {
                    self.report.stalls_not_restarted += 1;
                }
            }
            std::thread::sleep(stall_sleep(self.stall, now, self.deadline));
            return ControlFlow::Continue(());
        }
        let mut fds = [
            libc::pollfd {
                fd: self.job.input.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if self.sent < self.outgoing.len() {
                    self.job.output.as_raw_fd()
                } else {
                    -1
                },
                events: libc::POLLOUT,
                revents: 0,
            },
        ];
        let timeout = (self.deadline.saturating_sub(now).div_ceil(1_000_000)).min(2) as i32;
        // SAFETY: two initialized pollfd records and bounded nonnegative timeout.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
        #[cfg(test)]
        {
            self.report.waits += 1;
        }
        self.room_said = said_room(rc, &fds[1]);
        if rc < 0 {
            if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return ControlFlow::Break(EndReason::Resource);
            }
            #[cfg(test)]
            POLL_INTERRUPTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        ControlFlow::Continue(())
    }
}

/// How long to wait at `now_ns` for a worker that sent Complete to exit:
/// `REAP_WAIT_NS`, never past the request's end `deadline_ns`.
fn reap_wait_ns(now_ns: u64, deadline_ns: u64) -> u64 {
    deadline_ns.saturating_sub(now_ns).min(REAP_WAIT_NS)
}

/// Reaps `child` once it has exited, waiting until `end_ns` at most. Each
/// look is the nonblocking `reap` (waitid on Linux, waitpid on macOS).
/// Between looks Linux polls the pidfd, which turns readable at the exit,
/// and macOS sleeps 1 ms, as `at_eof` does. The poll's timeout rounds up to
/// whole milliseconds, as the exchange's does: under 1 ms past `end_ns`,
/// with scheduling delay on top.
fn reap_by(child: &mut OwnedChild, end_ns: u64) -> bool {
    #[cfg(target_os = "linux")]
    let pidfd = child.pidfd();
    reap_with(
        end_ns,
        || child.reap(),
        now_ns,
        |left_ns| {
            #[cfg(target_os = "linux")]
            if let Some(fd) = pidfd {
                return poll_exit(fd, left_ns);
            }
            std::thread::sleep(Duration::from_nanos(left_ns.min(1_000_000)));
            true
        },
    )
}

/// The loop of `reap_by`, its reap, clock and wait passed in: look with
/// `reap` until it reports the exit, and between looks `wait` with the time
/// left until `end_ns`, measured again after each look. It stops at
/// `end_ns`, when a reap or the clock fails, and when `wait` says the exit
/// cannot be waited for.
fn reap_with(
    end_ns: u64,
    mut reap: impl FnMut() -> io::Result<bool>,
    mut now: impl FnMut() -> io::Result<u64>,
    mut wait: impl FnMut(u64) -> bool,
) -> bool {
    loop {
        match reap() {
            Ok(true) => return true,
            Ok(false) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
        let Ok(now) = now() else {
            return false;
        };
        let left = end_ns.saturating_sub(now);
        if left == 0 || !wait(left) {
            return false;
        }
    }
}

/// One wait on the pidfd for the exit, at most `left_ns` rounded up to
/// whole milliseconds. Whether to look again: `look_again`.
#[cfg(target_os = "linux")]
fn poll_exit(fd: std::os::fd::RawFd, left_ns: u64) -> bool {
    let mut pidfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = left_ns.div_ceil(1_000_000).min(i32::MAX as u64) as i32;
    // SAFETY: one initialized pollfd naming the owned pidfd and a bounded
    // nonnegative timeout.
    let rc = unsafe { libc::poll(&mut pidfd, 1, ms) };
    let error = (rc < 0).then(|| io::Error::last_os_error().kind());
    look_again(rc, pidfd.revents, error)
}

/// Whether a poll of the pidfd that returned `rc` (with `revents`, or with
/// `error` when it failed) lets the early reap look again. A timeout, a
/// readable pidfd and an interrupted poll do; the next look measures what is
/// left from the same end. Any other failure, POLLERR or POLLNVAL ends the
/// early wait, as a failed poll ends the exchange: the worker is reaped after
/// publication instead.
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only Linux polls a pidfd; tests run everywhere")
)]
fn look_again(rc: i32, revents: i16, error: Option<io::ErrorKind>) -> bool {
    if rc < 0 {
        return error == Some(io::ErrorKind::Interrupted);
    }
    rc == 0 || revents & (libc::POLLERR | libc::POLLNVAL) == 0
}

/// The first and the longest sleep after a write found no room that `poll`
/// had reported.
const STALL_FIRST: Duration = Duration::from_micros(50);
const STALL_MAX: Duration = Duration::from_millis(1);

/// How long one stall sleep lasts at `now_ns`: `stall`, but never past
/// `deadline_ns`.
fn stall_sleep(stall: Duration, now_ns: u64, deadline_ns: u64) -> Duration {
    stall.min(Duration::from_nanos(deadline_ns.saturating_sub(now_ns)))
}

/// Whether a poll that returned `rc` said the pipe `pfd` had room.
fn said_room(rc: i32, pfd: &libc::pollfd) -> bool {
    rc > 0 && pfd.fd >= 0 && pfd.revents & libc::POLLOUT != 0
}

/// The sleep after a write that took nothing: it starts and grows only when
/// `poll` had said there was room (a pipe whose POLLOUT is not exact), so an
/// exact pipe keeps waiting in `poll`.
fn grow_stall(stall: Duration, room_said: bool) -> Duration {
    if room_said {
        (stall * 2).clamp(STALL_FIRST, STALL_MAX)
    } else {
        stall
    }
}

fn deadlines(started_ns: u64, helper_ns: u64) -> (u64, u64) {
    let life_ns = started_ns.saturating_add(LIFE_NS).min(helper_ns);
    (started_ns.saturating_add(READY_NS).min(life_ns), life_ns)
}

fn request_budget(life_ns: u64, start_ns: u64, requested_ms: u32) -> u32 {
    (life_ns.saturating_sub(start_ns) / 1_000_000).min(u64::from(requested_ms.min(REQUEST_MS)))
        as u32
}

#[cfg(test)]
pub(crate) fn fixture_clock()
-> Result<bingsu_core::snapshot::Clock, bingsu_core::snapshot::ClockError> {
    Ok(bingsu_core::snapshot::Clock {
        boot: [1; 16],
        kind: 1,
        domain: [0; 16],
        resume: 0,
        now: now_ns().map_err(|_| bingsu_core::snapshot::ClockError::Time)?,
    })
}

fn request_bytes(
    request: &Request,
    buffer: &mut [u8; wire::FRAME_MAX],
) -> Result<Vec<u8>, wire::ProtocolError> {
    let body = request.encode_body()?;
    let mut bytes = Vec::new();
    let mut append = |kind, payload: &[u8]| {
        let n = wire::encode_frame(
            Frame {
                kind,
                build_id: request.binding.build_id,
                request_id: request.request_id,
                payload,
            },
            buffer,
        )?;
        if bytes.len() + n > wire::STREAM_MAX {
            return Err(wire::ProtocolError::Budget);
        }
        bytes.extend_from_slice(&buffer[..n]);
        Ok(())
    };
    let mut begin = Vec::from((body.len() as u32).to_le_bytes());
    begin.extend_from_slice(&wire::FEATURES.to_le_bytes());
    append(Kind::RequestBegin, &begin)?;
    let mut offset = 0u32;
    for part in body.chunks(wire::PAYLOAD_MAX - 4) {
        let mut payload = Vec::from(offset.to_le_bytes());
        payload.extend_from_slice(part);
        append(Kind::RequestChunk, &payload)?;
        offset += part.len() as u32;
    }
    append(Kind::RequestEnd, &bingsu_core::snapshot::crc32c(&[&body]))?;
    Ok(bytes)
}

impl SupervisorHandle {
    pub fn child_pidfd(&self) -> Option<std::os::fd::RawFd> {
        self.signal.pidfd()
    }

    #[cfg(test)]
    #[allow(dead_code, reason = "native integration observes confinement timeout")]
    pub(crate) fn fixture_finished(&self) -> bool {
        self.thread.as_ref().unwrap().is_finished()
    }

    #[cfg(test)]
    #[allow(
        dead_code,
        reason = "native integration test interrupts the live poll thread"
    )]
    pub(crate) fn fixture_interrupt(&self) {
        use std::os::unix::thread::JoinHandleExt;
        let thread = self.thread.as_ref().unwrap().as_pthread_t();
        // libc models musl's pthread_t as a pointer; std exposes its raw word.
        #[cfg(target_env = "musl")]
        let thread = thread as libc::pthread_t;
        // SAFETY: this handle owns a live or exited-but-unjoined thread. The
        // isolated test installs a handler before delivering this signal.
        let rc = unsafe { libc::pthread_kill(thread, libc::SIGUSR1) };
        assert!(rc == 0 || rc == libc::ESRCH);
    }
    /// Call only after helper limits and the TSYNC filter have both succeeded.
    pub fn confirm_confinement(&self) -> io::Result<()> {
        let mut state = self.barrier.state.lock().unwrap_or_else(|e| e.into_inner());
        if *state != Permission::Pending {
            return Err(io::Error::other("confinement gate"));
        }
        *state = Permission::Confined;
        self.barrier.changed.notify_all();
        Ok(())
    }
    pub fn finish(mut self) -> SupervisionReport {
        {
            let mut permission = self.barrier.state.lock().unwrap_or_else(|e| e.into_inner());
            if *permission == Permission::Pending {
                *permission = Permission::Cancelled;
                self.barrier.changed.notify_all();
                let _ = self.signal.signal(libc::SIGKILL);
            }
        }
        self.thread
            .take()
            .unwrap()
            .join()
            .unwrap_or_else(|_| SupervisionReport {
                progress: wire::Progress::default(),
                reason: EndReason::Resource,
                bytes: 0,
                frames: 0,
                kill_requested: self.signal.signal(libc::SIGKILL).is_ok(),
                reaped: self.signal.reaped(),
                published: false,
                lifecycle: Lifecycle::default(),
                #[cfg(test)]
                unconfined_reads: 0,
                #[cfg(test)]
                unconfined_decodes: 0,
                #[cfg(test)]
                waits: 0,
                #[cfg(test)]
                stalls: 0,
                #[cfg(test)]
                stalls_not_restarted: 0,
            })
    }
}
impl Drop for SupervisorHandle {
    fn drop(&mut self) {
        if self.thread.is_some() {
            *self.barrier.state.lock().unwrap_or_else(|e| e.into_inner()) = Permission::Cancelled;
            self.barrier.changed.notify_all();
            let _ = self.signal.signal(libc::SIGKILL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // 이것을 실패시키는 것: 100ms/1s 상한이나 helper 잔여 수명으로의 재제한을 없애는 것.
    #[test]
    fn helper_remaining_lifetime_bounds_every_phase() {
        for (started, helper, ready, life) in [
            (0, 2_000_000_000, 100_000_000, 1_000_000_000),
            (0, 70_000_000, 70_000_000, 70_000_000),
            (1_000_000_000, 2_000_000_000, 1_100_000_000, 2_000_000_000),
            (1_999_500_000, 2_000_000_000, 2_000_000_000, 2_000_000_000),
        ] {
            assert_eq!(deadlines(started, helper), (ready, life));
        }
        assert_eq!(request_budget(2_000_000_000, 1_999_500_000, 50), 0);
    }

    // 이것을 실패시키는 것: poll이 쓰기 가능이라 하지 않았는데도 쉬는 것(정확한 파이프에서 poll 대신 잠으로
    // 기다려 늦어짐), 처음 쉬는 시간을 50 µs가 아니게 하는 것, 두 배씩 늘리지 않는 것, 1 ms를 넘기는 것.
    #[test]
    fn a_stall_grows_only_after_poll_said_there_was_room() {
        let us = Duration::from_micros;
        assert_eq!(grow_stall(Duration::ZERO, false), Duration::ZERO);
        assert_eq!(grow_stall(us(400), false), us(400));
        let mut stall = Duration::ZERO;
        let mut seen = Vec::new();
        for _ in 0..7 {
            stall = grow_stall(stall, true);
            seen.push(stall);
        }
        assert_eq!(
            seen,
            [
                us(50),
                us(100),
                us(200),
                us(400),
                us(800),
                us(1_000),
                us(1_000)
            ]
        );
    }

    // 이것을 실패시키는 것: 남은 시간보다 오래 쉬는 것(마감을 넘겨 끝냄).
    #[test]
    fn a_stall_sleep_ends_by_the_deadline() {
        let ms = Duration::from_millis;
        assert_eq!(stall_sleep(ms(1), 0, 300_000), Duration::from_micros(300));
        assert_eq!(stall_sleep(ms(1), 10_000_000, 20_000_000), ms(1));
        assert_eq!(stall_sleep(ms(1), 20_000_000, 20_000_000), Duration::ZERO);
    }

    // 이것을 실패시키는 것: poll이 실패했거나(rc ≤ 0) 요청 파이프를 넣지 않은 poll(fd -1)의 revents를 쓰기
    // 가능으로 읽는 것, POLLOUT 아닌 비트를 쓰기 가능으로 읽는 것.
    #[test]
    fn room_is_said_only_by_a_poll_that_watched_the_pipe() {
        let pfd = |fd, revents| libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents,
        };
        assert!(said_room(1, &pfd(5, libc::POLLOUT)));
        assert!(!said_room(0, &pfd(5, libc::POLLOUT)));
        assert!(!said_room(-1, &pfd(5, libc::POLLOUT)));
        assert!(!said_room(1, &pfd(-1, libc::POLLOUT)));
        assert!(!said_room(1, &pfd(5, libc::POLLHUP)));
    }

    // Complete 뒤 작업 프로세스의 종료를 기다리는 시간은 5 ms를 넘지 않고 요청 마감에서 끝난다. 이것을 실패시키는
    // 것: min을 지우는 것(마감이 1초 남은 입력에서 1초), 빼기를 wrapping으로 두는 것(지난 마감에서 0이 아닌 5 ms,
    // debug에서는 넘침 panic).
    #[test]
    fn the_reap_wait_is_five_ms_at_most_and_ends_with_the_request() {
        assert_eq!(reap_wait_ns(0, 1_000_000_000), 5_000_000);
        assert_eq!(reap_wait_ns(10_000_000, 11_000_000), 1_000_000);
        assert_eq!(reap_wait_ns(11_000_000, 11_000_000), 0);
        assert_eq!(reap_wait_ns(20, 10), 0);
        assert_eq!(reap_wait_ns(u64::MAX, 0), 0);
    }

    // 이른 회수는 첫 확인에서 아직 살아 있으면 기다린 뒤 다시 보고, 끝을 보면 거둔다. 기다림에는 같은 끝 시각까지 남은
    // 시간을 다시 재어 넘긴다. 이것을 실패시키는 것: 첫 확인 뒤 기다리지 않고 그치는 것(한 번만 보는 것), 기다림이 다시
    // 보라고 해도 그치는 것, 남은 시간을 처음 값으로 두는 것.
    #[test]
    fn the_early_reap_looks_again_after_a_wait() {
        let (mut looks, mut clock, mut waits) = (0, 0, Vec::new());
        let reaped = reap_with(
            5_000_000,
            || {
                looks += 1;
                Ok(looks == 3)
            },
            || {
                clock += 1_000_000;
                Ok(clock)
            },
            |left| {
                waits.push(left);
                true
            },
        );
        assert!(reaped);
        assert_eq!((looks, waits), (3, vec![4_000_000, 3_000_000]));
    }

    // 이른 회수가 그치는 곳: 끝 시각, 실패한 기다림(poll 오류), 실패한 reap과 시계. EINTR로 끝난 reap은 다시 본다. 이것을
    // 실패시키는 것: 끝 시각 검사를 지우는 것(남은 시간 0으로 기다림), 기다림의 false를 무시하는 것(poll 오류가 되풀이되면
    // 상한까지 돎), reap 오류를 아직 살아 있음으로 보는 것, EINTR에 그치는 것, 시계 오류에 기다리는 것.
    #[test]
    fn the_early_reap_stops_at_its_end_and_on_a_failure() {
        // A clock 2 ms later at each reading, from 0: a loop that misses its
        // stop still ends after three looks instead of hanging the test.
        let ticking = || {
            let mut clock = 0;
            move || {
                clock += 2_000_000;
                Ok(clock - 2_000_000)
            }
        };
        let mut looks = 0;
        assert!(!reap_with(
            5_000_000,
            || {
                looks += 1;
                Ok(false)
            },
            ticking(),
            |left| {
                assert!(left > 0, "a wait with no time left");
                true
            },
        ));
        assert_eq!(
            looks, 4,
            "looks at 0, 2 and 4 ms, then 6 ms is past the end"
        );
        let mut looks = 0;
        let failed_wait = reap_with(
            5_000_000,
            || {
                looks += 1;
                Ok(false)
            },
            ticking(),
            |_| false,
        );
        assert!(!failed_wait);
        assert_eq!(looks, 1);
        let mut looks = 0;
        let failed_reap = reap_with(
            5_000_000,
            || {
                looks += 1;
                Err(io::ErrorKind::PermissionDenied.into())
            },
            ticking(),
            |_| true,
        );
        assert!(!failed_reap);
        assert_eq!(looks, 1);
        let mut looks = 0;
        let interrupted = reap_with(
            5_000_000,
            || {
                looks += 1;
                if looks == 1 {
                    Err(io::ErrorKind::Interrupted.into())
                } else {
                    Ok(true)
                }
            },
            || Ok(0),
            |_| true,
        );
        assert!(interrupted);
        assert_eq!(looks, 2);
        let no_clock = reap_with(
            5_000_000,
            || Ok(false),
            || Err(io::ErrorKind::Other.into()),
            |_| panic!("waited without a clock"),
        );
        assert!(!no_clock);
    }

    // pidfd poll의 판정: 시간 초과, 읽을 수 있음, EINTR이면 다시 보고, 다른 실패와 POLLERR·POLLNVAL이면 그친다. 이것을
    // 실패시키는 것: 실패한 poll을 다시 보는 쪽으로 두는 것, EINTR에 그치는 것, POLLERR나 POLLNVAL을 무시하는 것.
    #[test]
    fn only_a_timeout_a_readable_pidfd_or_eintr_looks_again() {
        assert!(look_again(0, 0, None));
        assert!(look_again(1, libc::POLLIN, None));
        assert!(look_again(-1, 0, Some(io::ErrorKind::Interrupted)));
        assert!(!look_again(-1, 0, Some(io::ErrorKind::PermissionDenied)));
        assert!(!look_again(-1, 0, None));
        assert!(!look_again(1, libc::POLLNVAL, None));
        assert!(!look_again(1, libc::POLLIN | libc::POLLERR, None));
    }

    // 실제 커널의 오류 사건: 열려 있지 않은 fd의 poll은 POLLNVAL로 곧 돌아오고, 이른 대기는 5 ms를 기다리지 않고 그친다.
    // 이것을 실패시키는 것: poll_exit가 revents를 보지 않는 것(다시 보라고 답함).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_pidfd_poll_error_ends_the_early_wait() {
        // Far above any descriptor this test process opens.
        assert!(!poll_exit(999_999, 5_000_000));
    }

    // 이것을 실패시키는 것: 남은 밀리초를 올림하거나 50ms/호출자 예산 상한을 없애는 것.
    #[test]
    fn absolute_budget_rounds_down_and_never_exceeds_lifetime() {
        for (life, start, requested, expected) in [
            (10, 11, 50, 0),
            (999_999, 0, 50, 0),
            (1_000_000, 0, 50, 1),
            (1_999_999, 0, 50, 1),
            (2_000_000, 0, 1, 1),
            (1_000_000_000, 0, 51, 50),
            (1_000_000_000, 999_500_000, 50, 0),
        ] {
            assert_eq!(request_budget(life, start, requested), expected);
        }
    }
}
