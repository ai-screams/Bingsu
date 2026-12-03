//! Irreversible checks run only in isolated, single-threaded child processes.
#![cfg(unix)]
#[allow(dead_code)]
#[path = "../src/git/mod.rs"]
mod git;
#[allow(dead_code)]
#[path = "../src/update_sink.rs"]
mod update_sink;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::PermissionsExt,
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::PathBuf,
    process::{Command, Stdio},
};
// Include the same implementation in this test-only target, allowing failure
// injection and a fixture entry without a shipped feature or public test API.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
#[path = "../src/filter.rs"]
mod filter;
#[cfg(target_os = "linux")]
#[allow(dead_code)]
#[path = "../src/landlock.rs"]
mod landlock;
#[allow(dead_code)]
#[path = "../src/limits.rs"]
mod limits;
#[allow(dead_code)]
#[path = "../src/meter.rs"]
mod meter;
#[allow(dead_code)]
#[path = "../src/safe_read/mod.rs"]
mod safe_read;
#[allow(dead_code)]
#[path = "../src/sys.rs"]
mod sys;
#[allow(dead_code)]
#[path = "../src/worker.rs"]
mod worker;
pub use bingsu_identity::build_id;

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_bingsu-collect")
}
fn pipe() -> (OwnedFd, OwnedFd) {
    let mut fds = [0; 2];
    // SAFETY: pipe writes two descriptors to valid storage.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: both descriptors are new and transferred exactly once.
    (unsafe { OwnedFd::from_raw_fd(fds[0]) }, unsafe {
        OwnedFd::from_raw_fd(fds[1])
    })
}
struct Fixture {
    path: PathBuf,
    lock: File,
    read: OwnedFd,
    write: OwnedFd,
}
impl Fixture {
    fn new(tag: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("collector-startup-{tag}-{}", std::process::id()));
        let lock = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        lock.set_permissions(fs::Permissions::from_mode(0o600))
            .unwrap();
        #[cfg(target_os = "linux")]
        let lock = File::open(&path).unwrap();
        let (read, write) = pipe();
        Self {
            path,
            lock,
            read,
            write,
        }
    }
    fn prepare(&self, command: &mut Command, high: bool) {
        command
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let inherited_lock = &self.lock;
        // Copies outside reserved slots avoid pre_exec's dup2 clobbering sources.
        let copies: Vec<_> = [self.read.as_raw_fd(), inherited_lock.as_raw_fd()]
            .iter()
            .map(|fd| {
                // SAFETY: live fd, owned duplicate above destination slots.
                let copy = unsafe { libc::fcntl(*fd, libc::F_DUPFD_CLOEXEC, 10) };
                assert!(copy >= 10);
                // SAFETY: duplicate is newly owned.
                unsafe { OwnedFd::from_raw_fd(copy) }
            })
            .collect();
        let setup = move || {
            for (source, target) in copies.iter().zip([3, 5]) {
                // SAFETY: live duplicate and reserved child-only destination.
                if unsafe { libc::dup2(source.as_raw_fd(), target) } < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            // SAFETY: create a deliberately inheritable high child descriptor.
            if high && unsafe { libc::fcntl(5, libc::F_DUPFD, 1025) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        };
        // SAFETY: setup uses only async-signal-safe descriptor operations.
        unsafe {
            command.pre_exec(setup);
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_file(&self.path).unwrap();
    }
}

// 이것을 실패시키는 것: 제품 entry가 측정 옵션·인자 누락·추가를 받아들이는 것.
#[test]
fn dedicated_entry_refuses_stub_and_unknown_arguments() {
    for args in [
        vec![],
        vec!["--mode", "bare"],
        vec!["--mode", "sandbox"],
        vec!["__collect-v1", "--probe-exec"],
        vec!["__collect-v1", "extra"],
        vec!["__collect-stub"],
        vec!["__collect-legacy-v1"],
    ] {
        let out = Command::new(binary()).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty() && out.stderr.is_empty());
    }
    assert_eq!(
        Command::new(binary())
            .arg("__collect-v1")
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
}

// 이것을 실패시키는 것: 일반 파일 stdout 또는 보호 실패 뒤 Ready/요청 읽기를 허용하는 것.
#[test]
fn protection_failure_never_consumes_request() {
    let fixture = Fixture::new("failure");
    let mut writer = File::from(fixture.write.try_clone().unwrap());
    writer.write_all(&[b'x'; 80]).unwrap();
    let mut command = Command::new(binary());
    fixture.prepare(&mut command, false);
    command.arg("__collect-v1").stdout(Stdio::null());
    let out = command.output().unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let mut left = [0u8; 80];
    assert_eq!(
        // SAFETY: child has exited; make a failed mutation report an error, not hang.
        unsafe { libc::fcntl(fixture.read.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) },
        0
    );
    File::from(fixture.read.try_clone().unwrap())
        .read_exact(&mut left)
        .unwrap();
    assert_eq!(&left, &[b'x'; 80]);
}

fn child(name: &str) -> std::process::Output {
    Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            name,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .output()
        .unwrap()
}

fn assert_one_passed(out: &std::process::Output) {
    assert!(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("test result: ok. 1 passed;"),
        "{out:?}"
    );
}
// 이것을 실패시키는 것: 기본 한도 중 하나를 생략하거나 상속 soft/hard를 올리는 것.
#[test]
fn limits_are_irreversible_and_owned_by_worker() {
    // SAFETY: output storage for read-only parent limit snapshot.
    let mut before: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: valid resource and storage.
    assert_eq!(
        // SAFETY: valid resource and writable output storage.
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut before) },
        0
    );
    let out = child("base_limits_child");
    assert_one_passed(&out);
    // SAFETY: output storage for read-only parent limit snapshot.
    let mut after: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: valid resource and storage.
    assert_eq!(
        // SAFETY: valid resource and writable output storage.
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut after) },
        0
    );
    assert_eq!(
        (before.rlim_cur, before.rlim_max),
        (after.rlim_cur, after.rlim_max)
    );
}
#[test]
#[ignore = "invoked by limits_are_irreversible_and_owned_by_worker"]
fn base_limits_child() {
    let low = libc::rlimit {
        rlim_cur: 16,
        rlim_max: 32,
    };
    // SAFETY: isolated child only, lowers its inherited NOFILE limits.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &low) }, 0);
    limits::install_base().unwrap();
    limits::drop_capabilities().unwrap();
    for (resource, soft, hard) in [
        (libc::RLIMIT_CPU, 1, 1),
        (libc::RLIMIT_NOFILE, 16, 32),
        (libc::RLIMIT_FSIZE, 0, 0),
        (libc::RLIMIT_CORE, 0, 0),
    ] {
        // SAFETY: integer-only writable rlimit.
        let mut got: libc::rlimit = unsafe { std::mem::zeroed() };
        // SAFETY: valid resource and storage.
        assert_eq!(unsafe { libc::getrlimit(resource, &mut got) }, 0);
        assert_eq!((got.rlim_cur, got.rlim_max), (soft, hard));
        let higher = libc::rlimit {
            rlim_cur: soft + 1,
            rlim_max: hard + 1,
        };
        // SAFETY: isolated child attempts to restore its own hard limit.
        assert_eq!(unsafe { libc::setrlimit(resource, &higher) }, -1);
    }
}

// 이것을 실패시키는 것: 실제 CPU 1초 제한 또는 fd64 상한을 제거하는 것.
#[test]
fn worker_limits_fail_without_blocking_front() {
    #[cfg(target_os = "linux")]
    {
        let memory = child("as_limit_child");
        assert_one_passed(&memory);
    }
    let fd = child("fd_ceiling_child");
    assert_one_passed(&fd);
    let cpu = child("cpu_limit_child");
    assert!(
        matches!(cpu.status.signal(), Some(libc::SIGKILL | libc::SIGXCPU)),
        "{:?}",
        cpu
    );
}
// 이것을 실패시키는 것: AS 하강을 생략해 허용량보다 큰 실제 매핑을 허용하는 것.
// This probes the limit primitive only, without Ready or collection. B2 owns
// the separate assertion that the same primitive runs between both filters.
#[test]
#[cfg(target_os = "linux")]
#[ignore = "invoked by worker_limits_fail_without_blocking_front"]
fn as_limit_child() {
    limits::install_base().unwrap();
    limits::drop_capabilities().unwrap();
    sys::no_new_privs().unwrap();
    let installed = limits::lower_as_under_filter().unwrap();
    assert!(installed.memory_limit_bytes <= installed.baseline_bytes + limits::MEMORY_ALLOWANCE);
    // SAFETY: anonymous private mapping, no fixed address or aliased Rust data.
    let allocation = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            (limits::MEMORY_ALLOWANCE * 2) as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_eq!(allocation, libc::MAP_FAILED);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ENOMEM)
    );
}
#[test]
#[ignore = "invoked by worker_limits_fail_without_blocking_front"]
fn fd_ceiling_child() {
    limits::install_base().unwrap();
    let mut files = Vec::new();
    loop {
        match File::open("/dev/null") {
            Ok(file) => {
                assert!(file.as_raw_fd() < 64);
                files.push(file);
            }
            Err(error) => {
                assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
                break;
            }
        }
    }
    assert!(!files.is_empty());
}
#[test]
#[ignore = "invoked by worker_limits_fail_without_blocking_front"]
fn cpu_limit_child() {
    limits::install_base().unwrap();
    loop {
        std::hint::black_box(1u64.wrapping_add(1));
    }
}

// 이것을 실패시키는 것: 높은 fd·fd4를 남기거나 lock을 LOCK_UN으로 놓는 것.
#[test]
fn worker_fd_contract_has_no_shell_or_authority_fds() {
    let fixture = Fixture::new("fds");
    // SAFETY: exclusively lock this fixture's descriptor.
    assert_eq!(
        // SAFETY: live fixture descriptor and nonblocking lock operation.
        unsafe { libc::flock(fixture.lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let mut command = Command::new(std::env::current_exe().unwrap());
    fixture.prepare(&mut command, true);
    command.args([
        "--exact",
        "fd_contract_child",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ]);
    let out = command.output().unwrap();
    // The worker owns stdout and closes it before libtest can print a summary.
    assert!(
        out.status.success()
            && out
                .stdout
                .windows(b"fd_contract_child: passed".len())
                .any(|word| word == b"fd_contract_child: passed"),
        "{out:?}"
    );
    let competing = File::open(&fixture.path).unwrap();
    // SAFETY: separate description must still be excluded by the parent lock.
    assert_eq!(
        // SAFETY: live fixture descriptor and nonblocking lock operation.
        unsafe { libc::flock(competing.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        -1
    );
}
#[test]
#[ignore = "invoked by worker_fd_contract_has_no_shell_or_authority_fds"]
fn fd_contract_child() {
    let fds = sys::validate_worker_fds().unwrap_or_else(|error| {
        println!("fd validation: {error}");
        panic!("invalid fds")
    });
    assert!(
        sys::validate_worker_fds().is_err(),
        "one descriptor owner only"
    );
    assert!(std::env::vars_os().next().is_none());
    assert_eq!(std::env::current_dir().unwrap(), PathBuf::from("/"));
    for fd in 0..=1100 {
        // SAFETY: read-only query, invalid descriptors are expected.
        let open = unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0;
        assert_eq!(open, [0, 1, 2, 3, 5].contains(&fd), "fd {fd}");
    }
    println!("fd_contract_child: passed");
    std::io::stdout().flush().unwrap();
    drop(fds);
}

// 이것을 실패시키는 것: Ready의 build-id가 공유 manifest와 다르거나 제품 worker mask가 10이 아닌 것.
#[test]
fn sibling_build_id_is_exact() {
    use bingsu_core::collection::wire;
    let fixture = Fixture::new("identity");
    let mut command = Command::new(binary());
    fixture.prepare(&mut command, false);
    let mut process = command.arg("__collect-v1").spawn().unwrap();
    let mut ready = [0; 104];
    process
        .stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut ready)
        .unwrap();
    let ready = wire::decode_frame(&ready).unwrap();
    assert_eq!(ready.kind, wire::Kind::Ready);
    assert_eq!(ready.build_id, bingsu_identity::build_id());
    assert_eq!(&ready.payload[8..12], &10u32.to_le_bytes());
    let mut mismatched = [0; wire::FRAME_MAX];
    let frame = wire::Frame {
        kind: wire::Kind::RequestBegin,
        build_id: wire::BuildId([0; 32]),
        request_id: wire::M3B_REQUEST_ID,
        payload: &[0; 12],
    };
    let len = wire::encode_frame(frame, &mut mismatched).unwrap();
    File::from(fixture.write.try_clone().unwrap())
        .write_all(&mismatched[..len])
        .unwrap();
    let result = process.wait_with_output().unwrap();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
}

#[test]
#[ignore = "macOS no-spawn harness invokes the common-path test worker"]
fn fixture_worker_child() {
    worker::fixture_entry().unwrap();
}

// 이것을 실패시키는 것: pipe 아닌 stdout·빈 환경/cwd 계약·잠금 속성 검사를 빼는 것.
#[test]
fn worker_rejects_invalid_handoff_before_ready() {
    use std::os::unix::net::UnixStream;
    let fixture = Fixture::new("bad-handoff");
    // Exercise validation itself: FSIZE=0 would independently suppress a
    // regular-file Ready and could otherwise mask a missing pipe check.
    let output_path = fixture.path.with_extension("validation");
    let mut check = Command::new(std::env::current_exe().unwrap());
    fixture.prepare(&mut check, false);
    check
        .args([
            "--exact",
            "fd_reject_child",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .stdout(File::create(&output_path).unwrap());
    let status = check.status().unwrap();
    assert!(status.success());
    assert!(
        fs::read_to_string(&output_path)
            .unwrap()
            .contains("test result: ok. 1 passed;")
    );
    fs::remove_file(output_path).unwrap();
    for condition in [
        "environment",
        "cwd",
        "lock-mode",
        "lock-size",
        "regular",
        "socket",
        "tty",
    ] {
        let mut command = Command::new(binary());
        fixture.prepare(&mut command, false);
        command.arg("__collect-v1");
        let output_path = fixture.path.with_extension("output");
        let output = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&output_path)
            .unwrap();
        let (socket, mut peer) = UnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        let (mut master, mut slave) = (-1, -1);
        assert_eq!(
            // SAFETY: two writable descriptor outputs; default termios and window size.
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0
        );
        // SAFETY: newly created pseudo-terminal descriptors, each transferred once.
        let mut master = unsafe { File::from_raw_fd(master) };
        // SAFETY: new descriptor with unique ownership.
        let slave = unsafe { OwnedFd::from_raw_fd(slave) };
        assert_eq!(
            // SAFETY: this fixture owns the master's description.
            unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) },
            0
        );
        match condition {
            "environment" => {
                command.env("GIT_DIR", "/untrusted");
            }
            "cwd" => {
                command.current_dir(std::env::temp_dir());
            }
            "lock-mode" => fixture
                .lock
                .set_permissions(fs::Permissions::from_mode(0o640))
                .unwrap(),
            "lock-size" => OpenOptions::new()
                .write(true)
                .open(&fixture.path)
                .unwrap()
                .set_len(1)
                .unwrap(),
            "regular" => {
                command.stdout(output.try_clone().unwrap());
            }
            "socket" => {
                command.stdout(OwnedFd::from(socket));
            }
            "tty" => {
                command.stdout(slave);
            }
            _ => unreachable!(),
        }
        // A complete malformed header prevents a regressed worker from waiting
        // forever while making any forbidden Ready observable.
        File::from(fixture.write.try_clone().unwrap())
            .write_all(&[b'x'; 80])
            .unwrap();
        let out = command.output().unwrap();
        assert!(
            !out.status.success() && out.stdout.is_empty(),
            "{condition}: {out:?}"
        );
        assert_eq!(output.metadata().unwrap().len(), 0, "{condition}");
        let mut byte = [0];
        assert!(!matches!(peer.read(&mut byte), Ok(1)), "socket Ready");
        assert!(!matches!(master.read(&mut byte), Ok(1)), "tty Ready");
        // Drain only what the failed worker was forbidden to read.
        assert_eq!(
            // SAFETY: the child has exited, parent observation of its private pipe.
            unsafe { libc::fcntl(fixture.read.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) },
            0
        );
        let mut request = [0; 80];
        File::from(fixture.read.try_clone().unwrap())
            .read_exact(&mut request)
            .unwrap();
        assert_eq!(request, [b'x'; 80], "{condition}");
        fixture
            .lock
            .set_permissions(fs::Permissions::from_mode(0o600))
            .unwrap();
        OpenOptions::new()
            .write(true)
            .open(&fixture.path)
            .unwrap()
            .set_len(0)
            .unwrap();
        fs::remove_file(output_path).unwrap();
    }
}

#[test]
#[ignore = "invoked by worker_rejects_invalid_handoff_before_ready"]
fn fd_reject_child() {
    assert!(sys::validate_worker_fds().is_err());
}

// 이것을 실패시키는 것: exec로 상속된 ignored/blocked limit 신호를 그대로 두는 것.
#[test]
fn worker_resets_inherited_limit_signals() {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args([
        "--exact",
        "inherited_limit_signals_child",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ]);
    let inherit = || {
        // SAFETY: plain C signal storage, initialized before use.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = libc::SIG_IGN;
        // SAFETY: writable signal set.
        if unsafe { libc::sigemptyset(&mut action.sa_mask) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut mask = action.sa_mask;
        for signal in [libc::SIGXCPU, libc::SIGXFSZ, libc::SIGALRM] {
            // SAFETY: supported signal and initialized action.
            if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: initialized set and supported signal.
            if unsafe { libc::sigaddset(&mut mask, signal) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        // SAFETY: initialized set; changes only the exec child's mask.
        if unsafe { libc::sigprocmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    };
    // SAFETY: the child closure only uses async-signal-safe signal operations.
    unsafe {
        command.pre_exec(inherit);
    }
    assert_one_passed(&command.output().unwrap());
}

#[test]
#[ignore = "invoked by worker_resets_inherited_limit_signals"]
fn inherited_limit_signals_child() {
    fn check(disposition: libc::sighandler_t, blocked: libc::c_int) {
        // SAFETY: plain C output storage for read-only signal queries.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: plain C output storage initialized by sigprocmask.
        let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
        assert_eq!(
            // SAFETY: null input leaves the mask unchanged; output is writable.
            unsafe { libc::sigprocmask(libc::SIG_BLOCK, std::ptr::null(), &mut mask) },
            0
        );
        for signal in [libc::SIGXCPU, libc::SIGXFSZ, libc::SIGALRM] {
            assert_eq!(
                // SAFETY: supported signal, read-only query with writable output.
                unsafe { libc::sigaction(signal, std::ptr::null(), &mut action) },
                0
            );
            assert_eq!(action.sa_sigaction, disposition, "signal {signal}");
            assert_eq!(
                // SAFETY: initialized mask and supported signal.
                unsafe { libc::sigismember(&mask, signal) },
                blocked,
                "signal {signal}"
            );
        }
    }
    check(libc::SIG_IGN, 1);
    limits::install_base().unwrap();
    check(libc::SIG_DFL, 0);
}

// 이것을 실패시키는 것: Linux worker가 쓰기 가능한 일반 파일을 상속하는 것.
#[test]
#[cfg(target_os = "linux")]
fn writable_lock_is_rejected_on_linux() {
    let fixture = Fixture::new("writable-lock");
    let writable = OpenOptions::new().write(true).open(&fixture.path).unwrap();
    // SAFETY: owned duplicate above all reserved protocol slots.
    let fd = unsafe { libc::fcntl(writable.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 20) };
    assert!(fd >= 20);
    // SAFETY: the duplicate has exactly one owner.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut command = Command::new(binary());
    fixture.prepare(&mut command, false);
    let setup = move || {
        // SAFETY: live duplicate and a reserved descriptor in this child only.
        if unsafe { libc::dup2(fd.as_raw_fd(), 5) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    };
    // SAFETY: setup uses only async-signal-safe descriptor duplication.
    unsafe {
        command.pre_exec(setup);
    }
    File::from(fixture.write.try_clone().unwrap())
        .write_all(&[b'x'; 80])
        .unwrap();
    let out = command.arg("__collect-v1").output().unwrap();
    assert!(!out.status.success() && out.stdout.is_empty());
}

/// A filter stacked on top of whatever runs: the Landlock ruleset call (444 on
/// x86_64 and aarch64) answers `errno`, every other call runs. It stands in for
/// a kernel without Landlock (38 ENOSYS, 95 EOPNOTSUPP) or one that refuses it (1).
#[cfg(target_os = "linux")]
fn ruleset_answers(errno: u32) -> [libc::sock_filter; 4] {
    let op = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    [
        op(0x20, 0, 0, 0), // A = seccomp_data.nr
        op(0x15, 0, 1, libc::SYS_landlock_create_ruleset as u32),
        op(0x06, 0, 0, libc::SECCOMP_RET_ERRNO | errno),
        op(0x06, 0, 0, libc::SECCOMP_RET_ALLOW),
    ]
}

/// Stacks `program` on the calling thread (flags 0, as the collector's own
/// filters). Allocation-free, so it also runs between fork and exec.
#[cfg(target_os = "linux")]
fn stack(program: &[libc::sock_filter]) -> std::io::Result<()> {
    let fprog = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_ptr().cast_mut(),
    };
    // SAFETY: the kernel copies the live program; SECCOMP_SET_MODE_FILTER.
    if unsafe { libc::syscall(libc::SYS_seccomp, 1, 0, &fprog) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// A repository the stages after A could read: HEAD names a branch with a
/// loose ref, and the config is plain.
#[cfg(target_os = "linux")]
fn landlock_repository(tag: &str) -> PathBuf {
    let path =
        std::env::temp_dir().join(format!("collector-landlock-{tag}-{}", std::process::id()));
    for (name, bytes) in [
        (".git/HEAD", &b"ref: refs/heads/main\n"[..]),
        (
            ".git/refs/heads/main",
            b"0123456789abcdef0123456789abcdef01234567",
        ),
        (".git/config", b"[core]\nrepositoryformatversion=0\n"),
    ] {
        let file = path.join(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, bytes).unwrap();
    }
    fs::canonicalize(path).unwrap()
}

/// A git-only request for `repo`, as the helper sends it to the shipped worker.
#[cfg(target_os = "linux")]
fn git_request(repo: &std::path::Path) -> bingsu_core::collection::wire::Request {
    use bingsu_core::{
        collection::{path_facts::PathQuery, wire},
        snapshot,
    };
    use std::os::unix::ffi::OsStrExt;
    let cwd = repo.as_os_str().as_bytes().to_vec();
    wire::Request {
        languages: Vec::new(),
        request_id: wire::M3B_REQUEST_ID,
        binding: wire::Binding {
            build_id: bingsu_identity::build_id(),
            snapshot: snapshot::Identity {
                boot: [1; 16],
                epoch: [2; 16],
                generation: 3,
                source: [4; 4],
                context: snapshot::context_crc(b"/c", b"/s").unwrap(),
            },
            clock_kind: 1,
            domain: [5; 16],
            resume: 0,
            config: b"/c".to_vec(),
            state: b"/s".to_vec(),
            path_query: PathQuery::for_path(&cwd, Some(&cwd), false),
            cwd,
            mask: 1 << bingsu_core::collection::git::SEGMENT,
        },
        budget_ms: 50,
        environment: vec![],
        global_excludes_known: true,
        global_excludes: vec![],
    }
}

/// The helper's framing of one request: Begin, offset chunks, End checksum.
#[cfg(target_os = "linux")]
fn request_frames(request: &bingsu_core::collection::wire::Request) -> Vec<u8> {
    use bingsu_core::{collection::wire, snapshot};
    let body = request.encode_body().unwrap();
    let mut buffer = [0; wire::FRAME_MAX];
    let mut out = Vec::new();
    let mut append = |kind, payload: &[u8]| {
        let frame = wire::Frame {
            kind,
            build_id: request.binding.build_id,
            request_id: request.request_id,
            payload,
        };
        let n = wire::encode_frame(frame, &mut buffer).unwrap();
        out.extend_from_slice(&buffer[..n]);
    };
    let mut begin = (body.len() as u32).to_le_bytes().to_vec();
    begin.extend(wire::FEATURES.to_le_bytes());
    append(wire::Kind::RequestBegin, &begin);
    let mut offset = 0u32;
    for part in body.chunks(wire::PAYLOAD_MAX - 4) {
        let mut payload = offset.to_le_bytes().to_vec();
        payload.extend_from_slice(part);
        append(wire::Kind::RequestChunk, &payload);
        offset += part.len() as u32;
    }
    append(wire::Kind::RequestEnd, &snapshot::crc32c(&[&body]));
    out
}

/// One round of the shipped worker for `repo`, with the ruleset call answered
/// by `errno` before the worker runs (None: no outer filter). The worker keeps
/// its product deadlines (stage A 5 ms, the request at most 50 ms), so a
/// deadline exit (75) is run again a bounded number of times. Exit 1, the
/// round failing without Complete, is never run again.
#[cfg(target_os = "linux")]
fn shipped_round(
    repo: &std::path::Path,
    errno: Option<u32>,
) -> (std::process::Output, Vec<u8>, Fixture) {
    let request = request_frames(&git_request(repo));
    for attempt in 0.. {
        let fixture = Fixture::new(&format!("landlock-{errno:?}-{attempt}"));
        File::from(fixture.write.try_clone().unwrap())
            .write_all(&request)
            .unwrap();
        let mut command = Command::new(binary());
        fixture.prepare(&mut command, false);
        if let Some(errno) = errno {
            let program = ruleset_answers(errno);
            let outer = move || {
                // SAFETY: integer-only restriction, required to stack a filter unprivileged.
                if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                stack(&program)
            };
            // SAFETY: the closure makes two system calls on owned, allocated-before-fork data.
            unsafe {
                command.pre_exec(outer);
            }
        }
        let out = command.arg("__collect-v1").output().unwrap();
        if out.status.code() != Some(bingsu_core::collection::wire::DEADLINE_EXIT_CODE)
            || attempt == 4
        {
            return (out, request, fixture);
        }
    }
    unreachable!()
}

/// Every frame the worker wrote, in order.
#[cfg(target_os = "linux")]
fn written_frames(bytes: &[u8]) -> Vec<bingsu_core::collection::wire::Frame<'_>> {
    use bingsu_core::collection::wire;
    let mut rest = bytes;
    let mut frames = Vec::new();
    while !rest.is_empty() {
        let len = wire::frame_len(&rest[..wire::HEADER]).unwrap();
        frames.push(wire::decode_frame(&rest[..len]).unwrap());
        rest = &rest[len..];
    }
    frames
}

/// The git value the helper would keep from a completed round.
#[cfg(target_os = "linux")]
fn completed_git(repo: &std::path::Path, bytes: &[u8]) -> bingsu_core::field::Value {
    use bingsu_core::{
        collection::wire::{EndReason, Transcript},
        field,
        snapshot::Clock,
    };
    let request = git_request(repo);
    let mut transcript = Transcript::with_catalog(&request, field::BUILTIN).unwrap();
    for (i, frame) in written_frames(bytes).into_iter().enumerate() {
        transcript.accept(frame).unwrap();
        if i == 0 {
            transcript.request_sent().unwrap();
        }
    }
    let clock = Clock {
        boot: [1; 16],
        kind: 1,
        domain: [5; 16],
        resume: 0,
        now: 1,
    };
    let completed = transcript
        .finish(EndReason::Complete, clock)
        .unwrap()
        .unwrap();
    completed
        .updates
        .into_iter()
        .find(|u| u.segment == bingsu_core::collection::git::SEGMENT)
        .and_then(|u| u.value)
        .expect("git value")
}

#[cfg(target_os = "linux")]
fn git_text(value: &bingsu_core::field::Value, name: &str) -> Option<String> {
    use bingsu_core::field::{self, FieldValue};
    match &value.fields[field::BUILTIN[3].field_index(name).unwrap()].value {
        FieldValue::Text(text) => Some(text.as_str().to_owned()),
        _ => None,
    }
}

// Landlock이 없는 커널(시작 단계의 VERSION 질의가 ENOSYS·EOPNOTSUPP)에서 배포 작업 프로세스는 Ready에 ABI 0을
// 싣고, 회차를 단계 A만으로 끝내 Complete와 종료 0을 낸다. 같은 질의가 EPERM이면 Ready 전에 멈추고 요청을
// 읽지 않는다. 대조(바깥 필터 없음)는 Landlock이 있어 단계 A 뒤로 나아간다.
// 이것을 실패시키는 것: 작업 프로세스가 ABI 0에서 Access에 표시를 넣지 않는 것(38·95에서 가두기 생성이
// 38·95를 받아 종료 1), restrict_to가 KernelAbsent를 무시하는 것(같음), 내려간 뒤 보장을 Some으로 두는 것
// (git 값이 B 이후로 감), 표시를 늘 넣는 것(대조에서 openat2 보장과 어긋나 종료 1), 시작 판정을 모든 errno로
// 넓히는 것(EPERM에서 Ready가 나옴).
#[cfg(target_os = "linux")]
#[test]
fn landlock_answer_decides_stage_a_or_no_start() {
    use bingsu_core::collection::wire::Kind;
    let repo = landlock_repository("answer");
    for errno in [Some(38), Some(95), None, Some(1)] {
        let (out, request, fixture) = shipped_round(&repo, errno);
        if errno == Some(1) {
            assert!(
                !out.status.success() && out.stdout.is_empty(),
                "{errno:?}: {out:?}"
            );
            // Startup failed before Ready, so the request is still unread.
            assert_eq!(
                // SAFETY: the child has exited; parent observation of its private pipe.
                unsafe { libc::fcntl(fixture.read.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) },
                0
            );
            let mut left = vec![0; request.len()];
            File::from(fixture.read.try_clone().unwrap())
                .read_exact(&mut left)
                .unwrap();
            assert_eq!(left, request);
            continue;
        }
        assert!(out.status.success(), "{errno:?}: {out:?}");
        let frames = written_frames(&out.stdout);
        assert_eq!(
            frames.first().map(|f| f.kind),
            Some(Kind::Ready),
            "{errno:?}"
        );
        assert_eq!(
            frames.last().map(|f| f.kind),
            Some(Kind::Complete),
            "{errno:?}"
        );
        let abi = u32::from_le_bytes(frames[0].payload[12..16].try_into().unwrap());
        let stage = git_text(&completed_git(&repo, &out.stdout), "stage");
        if errno.is_some() {
            assert_eq!(abi, 0, "{errno:?}");
            assert_eq!(stage.as_deref(), Some("A"), "{errno:?}");
        } else {
            assert!(abi >= 1, "BLOCKED: Landlock required for the control");
            assert_ne!(stage.as_deref(), Some("A"), "control");
        }
    }
    fs::remove_dir_all(repo).unwrap();
}

// 시작 단계에서 Landlock이 답했는데 회차의 가두기 생성이 실패하면(여기서는 ENOSYS) 회차가 실패한다. 단계 A로
// 내려가는 것은 시작 단계의 답뿐이다. 바깥 필터는 시작 단계의 쓰기 거부 ruleset과 회차의 읽기 ruleset을 가르지
// 못하므로(크기 8, flags 0으로 같다) 시작 단계를 실제로 설치한 자식 안에서 bootstrap 필터 뒤에 쌓는다.
// 이것을 실패시키는 것: 가두기 오류를 모두 단계 A로 돌리는 것(회차가 Ok가 됨).
#[cfg(target_os = "linux")]
#[test]
fn read_layer_failure_after_landlock_startup_fails_the_round() {
    let repo = landlock_repository("late");
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "late_read_layer_failure_child",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("BINGSU_LANDLOCK_REPO", &repo)
        .output()
        .unwrap();
    fs::remove_dir_all(repo).unwrap();
    assert!(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout)
                .lines()
                .any(|line| line == "late read layer PASS"),
        "{out:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "invoked by read_layer_failure_after_landlock_startup_fails_the_round"]
fn late_read_layer_failure_child() {
    use std::time::{Duration, Instant};
    struct Count(usize);
    impl update_sink::UpdateSink for Count {
        fn update(&mut self, _: bingsu_core::collection::wire::Update) -> std::io::Result<()> {
            self.0 += 1;
            Ok(())
        }
        fn progress(&mut self, _: bingsu_core::collection::wire::Progress) -> std::io::Result<()> {
            Ok(())
        }
    }
    let repo = PathBuf::from(std::env::var_os("BINGSU_LANDLOCK_REPO").unwrap());
    let request = git_request(&repo);
    // Bound a failed mutation too; the parent never waits indefinitely.
    // SAFETY: process-local alarm; no signal handler is installed for SIGALRM.
    unsafe { libc::alarm(30) };
    // The shipped protection order (worker::protected), with the outer filter
    // stacked after initial_filter: the bootstrap filter still admits it.
    limits::install_base().unwrap();
    limits::drop_capabilities().unwrap();
    sys::no_new_privs().unwrap();
    assert_ne!(
        sys::initial_filter().unwrap(),
        0,
        "BLOCKED: Landlock required"
    );
    stack(&ruleset_answers(38)).unwrap();
    limits::lower_as_under_filter().unwrap();
    sys::final_filter().unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let access = safe_read::Access::probe(&mut meter::Meter::new(deadline)).unwrap();
    let mut sink = Count(0);
    let result = git::collect_with_deadlines(
        &request,
        &mut sink,
        meter::Meter::new(deadline),
        access,
        git::StageDeadlines {
            a_ms: 20_000,
            b_ms: 20_000,
            c_ms: 20_000,
            d_ms: 20_000,
            path_ms: 20_000,
            lang_ms: 20_000,
        },
    );
    // The filter refuses writes to fd 2; report on fd 1 before judging.
    println!("\nlate round {result:?} updates={}", sink.0);
    assert!(
        matches!(
            result,
            Err(git::CollectError::Read(safe_read::ReadError::Io(38)))
        ),
        "{result:?}"
    );
    // Stage A went out before the read layer, as in every Linux round.
    assert_eq!(sink.0, 1);
    println!("late read layer PASS");
    // SAFETY: end the isolated child without returning to libtest.
    unsafe { libc::_exit(0) };
}
