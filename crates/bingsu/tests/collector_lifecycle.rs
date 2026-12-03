//! Native lifecycle tests use the exact command modules in a test-only target.
#![cfg(unix)]
#![allow(dead_code)]

// The relay is not part of these tests; `commands::run` names it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod relay {
    pub(crate) fn run(_: &[std::ffi::OsString]) -> std::process::ExitCode {
        unreachable!("the relay runs only in the bingsu binary")
    }
}
#[path = "../src/commands/mod.rs"]
mod commands;
#[cfg(target_os = "linux")]
#[path = "../../bingsu-collect/src/filter.rs"]
mod filter;
#[cfg(target_os = "linux")]
#[path = "../../bingsu-collect/src/landlock.rs"]
mod landlock;
#[path = "../src/prompt.rs"]
mod prompt;
#[path = "../src/prompt_io.rs"]
mod prompt_io;
#[path = "../src/prompt_read.rs"]
mod prompt_read;
#[path = "../src/prompt_spawn.rs"]
mod prompt_spawn;
#[cfg(target_os = "linux")]
#[path = "../src/sandbox.rs"]
mod sandbox;
#[path = "../../bingsu-collect/src/sys.rs"]
#[allow(
    clippy::disallowed_methods,
    reason = "worker entry has its own policy, outside the prompt adapter"
)]
mod worker_sys;
#[cfg(not(target_os = "linux"))]
mod sandbox {
    pub fn enter() -> bingsu_core::front::Sandbox {
        bingsu_core::front::Sandbox::Absent
    }
}

use bingsu_core::{
    collection::{
        self,
        selection::Catalog,
        wire::{Binding, BuildId, EndReason, M3B_REQUEST_ID},
    },
    field::{FieldDecl, FieldType, SegmentDecl},
    snapshot,
};
use commands::{
    collector_process,
    collector_supervisor::{CollectorJob, SupervisionReport},
    helper_limits,
};
use std::{
    ffi::OsStr,
    fs::{File, OpenOptions},
    io::Write,
    os::{fd::AsRawFd, unix::fs::PermissionsExt},
    path::PathBuf,
    process::Command,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

const SEGMENTS: [SegmentDecl; 32] = [const {
    SegmentDecl {
        id: "fixture",
        role: "fg",
        fields: &[],
    }
}; 32];
const CATALOG: Catalog<'static> = Catalog {
    segments: &SEGMENTS,
    workers: 1 << 31,
};
/// The same catalog with sixteen long text fields on the worker segment, so
/// one Update can fill a whole frame (the `stream-` peer modes).
const WIDE_FIELDS: [FieldDecl; 16] = [const {
    FieldDecl {
        name: "wide",
        ty: FieldType::Text { max_cells: 4096 },
    }
}; 16];
const WIDE_SEGMENTS: [SegmentDecl; 32] = {
    let mut segments = SEGMENTS;
    segments[31].fields = &WIDE_FIELDS;
    segments
};
const WIDE: Catalog<'static> = Catalog {
    segments: &WIDE_SEGMENTS,
    workers: 1 << 31,
};

// A deliberately untrusted pipe peer. No product switch can select this peer
// or catalog. Compilation belongs to the native Rust suite, never shell tests.
const PEER: &str = r#"
#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <signal.h>
#include <errno.h>
static unsigned char h[80], b[65536];
static void exact(int fd, void *p, size_t n) {
    while(n) { ssize_t k=read(fd,p,n); if(k<=0) _exit(31); p=(char*)p+k; n-=k; }
}
static void put(const void *p, size_t n) {
    while(n) { ssize_t k=write(1,p,n); if(k<=0) _exit(32); p=(char*)p+k; n-=k; }
}
static void header(int kind, uint32_t n) {
    memset(h,0,80); memcpy(h,"BNGIPC07",8); h[8]=7; h[10]=kind;
    memcpy(h+12,&n,4); memset(h+16,7,32);
}
static void frame(int kind, const void *p, uint32_t n) { header(kind,n); put(h,80); put(p,n); }
static void grow_memory(void) {
    char *memory=malloc(40*1024*1024);
    if(!memory) _exit(40);
    memset(memory,0x5a,40*1024*1024);
    asm volatile("" : : "r"(memory) : "memory");
    for(;;) pause();
}
/* Static fixtures for compiler-free preparation; checked against the Rust encoder below. */
static const unsigned char git_0[]={
    3,0,1,0,0,0,0,15,0,0,0,1,5,1,0,1,5,2,0,0,
    0,4,0,0,0,109,97,105,110,3,0,0,5,4,0,1,5,5,0,0,
    4,0,6,0,1,5,7,0,1,5,8,0,0,5,9,0,0,5,10,0,
    0,4,1,11,0,0,0,1,0,0,0,65,12,0,1,5,13,0,1,5,
    14,0,1,5,0,
};
static const unsigned char git_1[]={
    3,0,1,0,0,0,0,15,0,0,0,1,5,1,0,1,5,2,0,0,
    0,4,0,0,0,109,97,105,110,3,0,0,5,4,0,0,1,0,0,0,
    0,0,5,0,0,4,0,6,0,0,4,0,7,0,0,1,0,0,0,0,
    0,8,0,0,5,9,0,0,5,10,0,0,4,1,11,0,0,0,1,0,
    0,0,66,12,0,0,1,0,0,0,0,0,13,0,1,5,14,0,0,1,
    0,0,0,0,0,0,
};
static const unsigned char git_2[]={
    3,0,1,0,0,0,0,15,0,0,0,0,1,0,0,0,0,0,1,0,
    0,1,0,0,0,0,0,2,0,0,0,4,0,0,0,109,97,105,110,3,
    0,0,5,4,0,0,1,0,0,0,0,0,5,0,0,4,0,6,0,0,
    4,0,7,0,0,1,0,0,0,0,0,8,0,0,5,9,0,0,5,10,
    0,0,4,1,11,0,0,0,1,0,0,0,67,12,0,0,1,0,0,0,
    0,0,13,0,1,5,14,0,0,1,0,0,0,0,0,0,
};
static const unsigned char git_3[]={
    3,0,1,0,0,0,0,15,0,0,0,0,1,0,0,0,0,0,1,0,
    0,1,0,0,0,0,0,2,0,0,0,4,0,0,0,109,97,105,110,3,
    0,0,5,4,0,0,1,0,0,0,0,0,5,0,0,4,0,6,0,0,
    4,0,7,0,0,1,0,0,0,0,0,8,0,0,5,9,0,0,5,10,
    0,0,4,0,11,0,0,0,1,0,0,0,68,12,0,0,1,0,0,0,
    0,0,13,0,0,1,0,0,0,0,0,14,0,0,1,0,0,0,0,0,
    0,
};
static const uint32_t git_lengths[]={85,106,116,121};
static void git_stage(int stage, int partial) {
    const unsigned char *payload[]={git_0,git_1,git_2,git_3};
    header(5,git_lengths[stage]);
    put(h,80);
    put(payload[stage],git_lengths[stage]-(partial?1:0));
}
int main(int argc, char **argv) {
    if(argc!=2) return 30;
    alarm(2);
    const char *mode=argv[1];
    if(!strcmp(mode,"exit")) return 0;
    if(!strcmp(mode,"deadline-before-ready")) return 75;
    if(!strcmp(mode,"idle")) { for(;;) pause(); }
    if(!strcmp(mode,"sample-memory")) {
        // Let the watchdog register its baseline before allocating.
        exact(3,b,1);
        grow_memory();
    }
    if((fcntl(1,F_GETFL)&O_ACCMODE)!=O_WRONLY ||
       (fcntl(3,F_GETFL)&O_ACCMODE)!=O_RDONLY ||
       (fcntl(5,F_GETFL)&O_ACCMODE)!=O_RDONLY) return 33;
    if(!strcmp(mode,"signals")) {
        sigset_t mask; struct sigaction a;
        sigprocmask(SIG_SETMASK,0,&mask); sigaction(SIGALRM,0,&a);
        if(sigismember(&mask,SIGALRM) || a.sa_handler!=SIG_DFL) return 34;
    }
    unsigned char ready[24]={3}; ready[11]=128;
    if(!strncmp(mode,"git-",4)) {
        ready[11]=0;
        ready[8]=8;
    }
    if(!strcmp(mode,"baseline") || !strcmp(mode,"memory")) memset(ready+16,255,8);
    if(!strcmp(mode,"drip")) {
        header(1,24);
        for(int i=0;i<80;i++) { put(h+i,1); usleep(49000); }
        return 35;
    }
    // Nonblocking read proves the helper sent zero bytes before Ready.
    int flags=fcntl(3,F_GETFL); fcntl(3,F_SETFL,flags|O_NONBLOCK);
    unsigned char probe; ssize_t n=read(3,&probe,1);
    if(n!=-1 || errno!=EAGAIN) return 36;
    fcntl(3,F_SETFL,flags);
    if(!strcmp(mode,"wrong-build")) {
        header(1,24); h[16]^=1; put(h,80); put(ready,24); for(;;) pause();
    }
    if(!strcmp(mode,"request-closed")) { close(3); frame(1,ready,24); for(;;) pause(); }
    frame(1,ready,24);
    if(!strcmp(mode,"late-large")) usleep(300000);
    uint32_t body=0;
    for(;;) {
        exact(3,h,80); uint32_t n; memcpy(&n,h+12,4);
        if(n>65456) return 37;
        exact(3,b,n);
        if(h[10]==3) body+=n-4;
        if(h[10]==4) break;
    }
    if((!strcmp(mode,"large") || !strcmp(mode,"late-large")) && body<=65536) return 38;
    if(!strncmp(mode,"stream-",7)) {
        /* Three full-frame Updates of the wide segment 31 (sixteen text
           fields), then a header and part of a fourth: the stream stops one
           byte past STREAM_MAX (stream-over) or on it (stream-at). */
        unsigned char *p=b;
        *p++=31; *p++=0; *p++=1; memset(p,0,4); p+=4; *p++=16; *p++=0;
        for(int i=0;i<16;i++) {
            uint32_t n=i<15?4096:3878;
            *p++=i; *p++=0; *p++=0; *p++=0; memcpy(p,&n,4); p+=4; memset(p,'a',n); p+=n;
        }
        *p++=0;
        uint32_t len=(uint32_t)(p-b);
        if(len!=65536-80) return 39;
        for(int i=0;i<3;i++) frame(5,b,len);
        size_t sent=80+24+3*65536, end=262144+!strcmp(mode,"stream-over");
        header(5,len); put(h,80); put(b,end-sent-80);
        for(;;) pause();
    }
    if(!strncmp(mode,"git-",4)) {
        unsigned char progress[10]={1,1,9};
        if(!strcmp(mode,"git-deadline-before-a") || !strcmp(mode,"git-deadline-after-a")) {
            unsigned char initial[10]={0,1,9};
            frame(7,initial,sizeof(initial));
            if(!strcmp(mode,"git-deadline-before-a")) return 75;
        }
        if(!strcmp(mode,"git-memory-before")) grow_memory();
        if(!strcmp(mode,"git-before-exit")) return 0;
        if(!strcmp(mode,"git-forged-progress")) {
            frame(7,progress,sizeof(progress));
            return 0;
        }
        git_stage(0,0);
        frame(7,progress,sizeof(progress));
        if(!strcmp(mode,"git-deadline-after-a")) return 75;
        if(!strcmp(mode,"git-memory")) grow_memory();
        if(!strcmp(mode,"git-panic")) abort();
        if(!strcmp(mode,"git-partial")) {
            git_stage(1,1);
            return 0;
        }
        if(!strcmp(mode,"git-normal")) {
            for(int i=1;i<4;i++) git_stage(i,0);
            frame(6,0,0);
            return 0;
        }
        if(!strcmp(mode,"git-updates") || !strcmp(mode,"git-cutoff")) {
            for(int i=1;i<16;i++) {
                usleep(10000);
                int stage=!strcmp(mode,"git-cutoff")?0:(i<4?i:3);
                git_stage(stage,0);
            }
        }
        for(;;) pause();
    }
    if(!strcmp(mode,"empty")) { frame(6,0,0); return 0; }
    unsigned char update[]={31,0,1,2,0,0,0,'o','k',0,0,0};
    if(!strcmp(mode,"first-invalid")) update[2]=2;
    frame(5,update,sizeof(update));
    if(!strcmp(mode,"stage-deadline")) return 75;
    if(!strcmp(mode,"stage-failure")) return 1;
    if(!strcmp(mode,"deadline-truncated")) { header(5,11); put(h,17); return 75; }
    if(!strcmp(mode,"deadline-invalid")) { update[2]=2; frame(5,update,sizeof(update)); return 75; }
    if(!strcmp(mode,"timeout")) { for(;;) pause(); }
    if(!strncmp(mode,"memory",6)) {
        grow_memory();
    }
    if(!strcmp(mode,"partial")) { header(5,11); put(h,17); return 0; }
    if(!strcmp(mode,"invalid-then-valid")) {
        update[2]=2; frame(5,update,sizeof(update));
        update[2]=1; update[7]='n'; frame(5,update,sizeof(update));
    }
    frame(6,0,0);
    if(!strcmp(mode,"complete-open")) { for(;;) pause(); }
    if(!strcmp(mode,"trailing")) put("x",1);
    if(!strcmp(mode,"complete-live")) { close(1); for(;;) pause(); }
    /* End of file 1 ms before the exit, or 500 ms before it. "complete-exit"
       (no rule) exits at once after Complete. */
    if(!strcmp(mode,"complete-exit-late")) { close(1); usleep(1000); return 0; }
    if(!strcmp(mode,"complete-exit-slow")) { close(1); usleep(500000); return 0; }
    return 0;
}
"#;

/// A folder this process made (`create_dir`, never one that was already
/// there), removed when the guard drops. Only what it made is removed, so a
/// symlinked ancestor never leads to deleting someone else's folder.
struct OwnedDir(PathBuf);

impl OwnedDir {
    /// A new folder `name` under `parent`; `name-1`, `name-2`, ... when one
    /// by that name is already there (left by an earlier process with the
    /// same pid, or anyone's).
    fn create(parent: &std::path::Path, name: &str) -> OwnedDir {
        for n in 0..1000 {
            let path = if n == 0 {
                parent.join(name)
            } else {
                parent.join(format!("{name}-{n}"))
            };
            match std::fs::create_dir(&path) {
                Ok(()) => return OwnedDir(std::fs::canonicalize(path).unwrap()),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("cannot make {}: {e}", path.display()),
            }
        }
        panic!("no free folder name for {name} under {}", parent.display())
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }

    fn remove(&self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Drop for OwnedDir {
    fn drop(&mut self) {
        self.remove();
    }
}

/// The environment word naming the folder of the process that spawned this
/// one: a child makes its folder inside it, so the parent's removal takes a
/// killed child's folder too.
const LIFECYCLE_DIR: &str = "BINGSU_LIFECYCLE_DIR";

/// This process's fixture folder: under the parent's (a child) or under
/// `target`, removed at exit (statics are never dropped, so through atexit).
fn owned_dir() -> &'static OwnedDir {
    static DIR: OnceLock<OwnedDir> = OnceLock::new();
    extern "C" fn remove_at_exit() {
        if let Some(dir) = DIR.get() {
            dir.remove();
        }
    }
    DIR.get_or_init(|| {
        #[expect(clippy::disallowed_methods, reason = "test-only fixture folder")]
        let parent = std::env::var_os(LIFECYCLE_DIR).map(PathBuf::from);
        let child = parent.is_some();
        let parent = parent.unwrap_or_else(|| {
            let target = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target");
            std::fs::create_dir_all(&target).unwrap();
            target
        });
        let dir = OwnedDir::create(
            &parent,
            &format!("collector-lifecycle-{}", std::process::id()),
        );
        if !child {
            // SAFETY: registers a C-ABI function with no arguments that only
            // removes this process's own folder.
            assert_eq!(unsafe { libc::atexit(remove_at_exit) }, 0);
        }
        dir
    })
}

/// `command` with this process's folder named for its children.
fn spawned(mut command: Command) -> Command {
    command.env(LIFECYCLE_DIR, owned_dir().path());
    command
}

// 이것을 실패시키는 것: 이미 있던 폴더를 받아 쓰는 것(create_dir_all, 남의 폴더를 지우게 됨), 가드가 만든
// 폴더를 지우지 않는 것, 이름이 겹칠 때 다음 이름을 찾지 않는 것. 조상이 symlink여도 그 대상 쪽의 같은 이름
// 폴더는 남는다.
#[test]
fn owned_dir_removes_only_what_it_made() {
    let base = std::env::temp_dir().join(format!("bingsu-owned-dir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let real = base.join("real");
    std::fs::create_dir_all(real.join("collector-lifecycle-7")).unwrap();
    std::fs::write(real.join("collector-lifecycle-7/theirs"), b"x").unwrap();
    let link = base.join("target");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let made = OwnedDir::create(&link, "collector-lifecycle-7");
    let mine = made.path().to_owned();
    assert_eq!(
        mine,
        std::fs::canonicalize(real.join("collector-lifecycle-7-1")).unwrap()
    );
    std::fs::write(mine.join("peer"), b"").unwrap();
    drop(made);
    assert!(!mine.exists(), "the guard's own folder stays");
    assert!(
        real.join("collector-lifecycle-7/theirs").is_file(),
        "a folder it did not make was removed"
    );
    std::fs::remove_dir_all(&base).unwrap();
}

fn peer() -> &'static PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        // A folder of this run's own: the create_new locks below never meet
        // one an earlier process left.
        let dir = owned_dir().path().to_owned();
        let exe = dir.join("peer");
        let source = dir.join("peer.c");
        std::fs::write(&source, PEER).unwrap();
        let status = Command::new("cc")
            .args(["-O2", "-Wall", "-Werror", "-o"])
            .arg(&exe)
            .arg(&source)
            .status()
            .unwrap();
        assert!(status.success(), "native fixture must compile");
        exe
    })
}
fn lock(tag: &str) -> File {
    static SEQUENCE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let path = peer().parent().unwrap().join(format!(
        "{tag}-{}",
        SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .unwrap();
    drop(file);
    let file = File::open(path).unwrap();
    // SAFETY: test-owned read-only description, shared with only its worker.
    assert_eq!(
        // SAFETY: test-owned read-only description, shared with only its worker.
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    file
}
fn request(large: bool) -> collection::wire::Request {
    request_in(&CATALOG, large)
}
fn request_in(catalog: &Catalog<'static>, large: bool) -> collection::wire::Request {
    let now = commands::collector_supervisor::fixture_clock().unwrap();
    let config = if large {
        let mut path = vec![b'c'; 65_536];
        path[0] = b'/';
        path
    } else {
        b"/c".to_vec()
    };
    let state = b"/s".to_vec();
    let binding = Binding {
        path_query: Default::default(),
        build_id: BuildId([7; 32]),
        snapshot: snapshot::Identity {
            boot: now.boot,
            epoch: [2; 16],
            generation: 1,
            source: [3; 4],
            context: snapshot::context_crc(&config, &state).unwrap(),
        },
        clock_kind: now.kind,
        domain: now.domain,
        resume: now.resume,
        config,
        state,
        cwd: b"/repo".to_vec(),
        mask: catalog.workers,
    };
    collection::request(catalog, binding, M3B_REQUEST_ID, 50)
        .unwrap()
        .unwrap()
}
fn run_peer(mode: &str, allow: bool) -> (SupervisionReport, Vec<collection::response::Completed>) {
    let (report, values, _) = run_peer_observed(mode, allow);
    (report, values)
}
fn run_peer_observed(
    mode: &str,
    allow: bool,
) -> (
    SupervisionReport,
    Vec<collection::response::Completed>,
    Vec<(u64, u64, u64)>,
) {
    run_peer_timed(mode, allow, None)
}
/// Tests of a resource or lifecycle property pass generous Ready/request
/// allowances so a starved runner cannot end the exchange at the 100/50 ms
/// product deadlines first; those deadlines have their own tests.
const GENEROUS: Option<(u64, u64)> = Some((800_000_000, 800_000_000));
fn run_peer_timed(
    mode: &str,
    allow: bool,
    allowances: Option<(u64, u64)>,
) -> (
    SupervisionReport,
    Vec<collection::response::Completed>,
    Vec<(u64, u64, u64)>,
) {
    let exe = peer();
    let watchdog = helper_limits::start(Instant::now()).unwrap();
    let held_lock = lock(mode);
    let lock_started = Instant::now();
    // 이것을 실패시키는 것: stream- 모드에도 좁은 CATALOG를 주는 것(넓은 Update가 첫 frame에서 거부되어
    // 스트림 상한 시험의 바이트 수가 어긋난다).
    let catalog = if mode.starts_with("stream-") {
        &WIDE
    } else {
        &CATALOG
    };
    let job = CollectorJob::fixture_timed(
        exe.as_os_str(),
        OsStr::new(mode),
        request_in(catalog, mode == "large" || mode == "late-large"),
        held_lock,
        &watchdog,
        catalog.segments,
        allowances,
    )
    .unwrap();
    let values = Arc::new(Mutex::new(Vec::new()));
    let results = values.clone();
    let handle = job
        .start(Box::new(move |value| {
            results.lock().unwrap().push(value);
            Ok(())
        }))
        .unwrap();
    if allow {
        handle.confirm_confinement().unwrap();
    } else {
        std::thread::sleep(Duration::from_millis(20));
        assert!(
            values.lock().unwrap().is_empty(),
            "publication preceded permission"
        );
    }
    let report = handle.finish();
    eprintln!(
        "lifecycle: lock_hold_ns={}",
        lock_started.elapsed().as_nanos()
    );
    let values = values.lock().unwrap().clone();
    #[cfg(target_os = "macos")]
    let observations = watchdog.observations.lock().unwrap().clone();
    #[cfg(not(target_os = "macos"))]
    let observations = Vec::new();
    (report, values, observations)
}

// 이것을 실패시키는 것: Ready 전 요청 송신, 큰 요청의 partial write 진행 또는 정상 EOF 수용 제거.
#[test]
fn request_waits_for_ready_and_pipes_are_backpressured() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    let (report, values) = run_peer("large", true);
    assert_eq!(report.reason, EndReason::Complete);
    assert!(report.reaped && !report.kill_requested, "{report:?}");
    assert_eq!((report.frames, report.bytes, values.len()), (3, 276, 1));
}

// collector가 Ready 뒤 300 ms 동안 요청을 읽지 않아도 감독은 요청 파이프를 기다리되 돌지 않는다(기다림은 1 ms에
// 한 번 정도). 이것을 실패시키는 것: poll이 쓰기 가능이라 했는데 쓰기가 아무것도 못 한 뒤에 쉬지 않는 것(파이프가
// 512바이트에 머문 Mac에서는 poll이 곧바로 돌아와 마감까지 돎: 기다림 약 31만 번), 쓰기가 다시 바이트를 받은 뒤에도
// 쉼을 되돌리지 않는 것(바이트를 받은 뒤 첫 쉼이 50 µs가 아니고 1 ms: stalls_not_restarted가 0이 아님). 시간으로
// 재지 않는 것은 CI 러너에서 정상 실행도 Ready부터 445 ms가 걸려 변이(약 500 ms)와 갈리지 않았기 때문이다. 파이프가
// 정상으로 커지는 Mac과 Linux에서는 POLLOUT이 정확해 쉼이 시작되지 않으므로(stalls 0) 두 변이가 이 시험으로
// 잡히지 않는다.
#[test]
fn a_collector_that_reads_late_is_waited_for_without_spinning() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    let (report, values, _) = run_peer_timed("late-large", true, GENEROUS);
    assert_eq!(report.reason, EndReason::Complete, "{report:?}");
    assert_eq!(values.len(), 1);
    assert!(report.waits < 1_000, "{} waits", report.waits);
    // Once the collector reads, a write takes bytes and the next stall
    // starts over at its shortest sleep.
    assert_eq!(
        report.stalls_not_restarted, 0,
        "{} of {} stall sleeps did not start over",
        report.stalls_not_restarted, report.stalls
    );
}

// 이것을 실패시키는 것: helper가 envelope home·compiled unique를 요청에 넣지 않거나 환경 항목으로 복원하는 것.
#[test]
fn helper_path_query_uses_envelope_and_compiled_policy() {
    use bingsu_core::{
        collection::{path_facts::PathQuery, selection::Catalog},
        color::palette::Mode,
        config::{
            compile::BUILTIN_TOML,
            report::report,
            source::{ExtendsRef, FileKey, OpenError, Opened, Resolver, Trust},
        },
        envelope::Envelope,
        shorten::Method,
    };
    struct NoSources;
    impl Resolver for NoSources {
        fn open(&mut self, _: &Opened, _: &ExtendsRef) -> Result<Opened, OpenError> {
            unreachable!()
        }
    }
    let mut config = report(
        vec![Opened {
            key: FileKey { dev: 1, ino: 1 },
            bytes: BUILTIN_TOML.as_bytes().to_vec(),
            trust: Trust::Executable,
            display: vec![],
        }],
        &mut NoSources,
        [0, 3, 0],
        Mode::Dark,
    )
    .snapshot
    .unwrap();
    let r = request(false);
    let catalog = Catalog {
        segments: bingsu_core::field::BUILTIN,
        workers: 2,
    };
    let mut envelope = Envelope {
        config_root: Some(r.binding.config.clone()),
        state_root: Some(r.binding.state.clone()),
        pwd: Some(b"/home/me/repo".to_vec()),
        width: 80,
        ..Envelope::default()
    };
    for home in [false, true] {
        for unique in [false, true] {
            envelope.home = home.then(|| b"/home/me".to_vec());
            config.setup[1].methods = if unique {
                vec![Method::Unique]
            } else {
                vec![Method::Abbrev(1)]
            };
            let selected = commands::helper::selected_request(
                &catalog,
                &envelope,
                Some((&config, r.binding.snapshot)),
                commands::collector_supervisor::fixture_clock().unwrap(),
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                selected.binding.path_query,
                PathQuery {
                    home_component: home.then_some(1),
                    unique
                }
            );
            assert!(selected.environment.is_empty());
        }
    }
}

// 이것을 실패시키는 것: 첫 codec Err 뒤 계속 읽어 나중의 Update를 반영하는 것.
#[test]
fn partial_survives_only_after_validated_updates() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    for (mode, reason, count) in [
        ("normal", EndReason::Complete, 1),
        ("empty", EndReason::Complete, 0),
        ("first-invalid", EndReason::Protocol, 0),
        ("wrong-build", EndReason::Protocol, 0),
        ("request-closed", EndReason::WorkerExit, 0),
        ("partial", EndReason::Protocol, 1),
        ("timeout", EndReason::Deadline, 1),
        ("invalid-then-valid", EndReason::Protocol, 1),
        ("trailing", EndReason::Protocol, 1),
    ] {
        let (report, values) = retry_overrun(
            OVERRUN_TRIES,
            || run_peer(mode, true),
            |(report, _)| starved(report.reason, reason),
        );
        assert_eq!(report.reason, reason, "{mode}: {report:?}");
        assert!(report.reaped, "{mode}");
        assert_eq!(values.len(), count, "{mode}");
        if let Some(value) = values.first() {
            assert_eq!(value.reason, reason);
            assert_eq!(value.updates[0].value.as_ref().unwrap().text(), "ok");
        }
    }
}

// The transcript already counts accepted frames against STREAM_MAX, so the
// supervisor's own count of pipe bytes decides only a partial frame read after
// more than STREAM_MAX - FRAME_MAX accepted bytes. Ready (80 + 24) and three
// full-frame Updates (3 × 65,536) are 196,712; a header and part of a fourth
// frame then bring the stream one byte past the cap, or exactly to it. Past
// the cap the exchange ends at once; on it, it waits for the frame's rest
// until the request deadline.
// 이것을 실패시키는 것: read에서 STREAM_MAX 검사를 빼는 것(상한을 1바이트 넘긴 경우가 마감까지 기다려
// Deadline), `>`를 `>=`로 바꾸는 것(상한에 딱 맞는 경우가 Protocol).
#[test]
fn a_partial_frame_past_the_stream_cap_ends_the_exchange() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    let cap = collection::wire::STREAM_MAX;
    for (mode, bytes, reason) in [
        ("stream-over", cap + 1, EndReason::Protocol),
        ("stream-at", cap, EndReason::Deadline),
    ] {
        // A loaded host can reach the deadline before the peer's bytes all
        // arrive, in either mode; only that run goes again.
        let (report, _, _) = retry_overrun(
            OVERRUN_TRIES,
            || run_peer_timed(mode, true, GENEROUS),
            |(report, _, _)| cut_short(report.reason, report.bytes as usize, bytes),
        );
        assert_eq!(report.bytes as usize, bytes, "{mode}: {report:?}");
        assert_eq!(report.frames, 4, "{mode}: {report:?}");
        assert_eq!(report.reason, reason, "{mode}: {report:?}");
    }
}

// 이것을 실패시키는 것: Complete 뒤 열린 pipe의 Deadline을 Complete로 보고하거나 저장하는 것.
#[test]
fn accepted_complete_without_eof_keeps_deadline_in_report_and_response() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    let (report, values) = retry_overrun(
        OVERRUN_TRIES,
        || run_peer("complete-open", true),
        |(report, _)| cut_before_complete(report.lifecycle.completed.is_some(), report.reason),
    );
    assert!(report.lifecycle.completed.is_some(), "{report:?}");
    assert_eq!(report.reason, EndReason::Deadline, "{report:?}");
    assert!(report.reaped && report.kill_requested, "{report:?}");
    assert_eq!(values.len(), 1);
    assert_eq!(values[0].reason, EndReason::Deadline);
}

/// When the supervisor reaped the worker and when it called the publisher.
fn reap_and_publish(report: &SupervisionReport) -> (u64, u64) {
    let lifecycle = &report.lifecycle;
    match (lifecycle.reaped, lifecycle.publish_started) {
        (Some(reaped), Some(publish)) => (reaped, publish),
        _ => panic!("no reap or no publication: {report:?}"),
    }
}

/// The worker outlived the whole early wait: reaped after publication, and
/// publication at least `REAP_WAIT_NS` after Complete. A busy runner can
/// delay even an immediate exit that long; a supervisor that does not wait
/// publishes sooner.
fn outlived_the_wait(lifecycle: &commands::collector_supervisor::Lifecycle) -> bool {
    match (
        lifecycle.completed,
        lifecycle.publish_started,
        lifecycle.reaped,
    ) {
        (Some(completed), Some(publish), Some(reaped)) => {
            reaped > publish && publish.saturating_sub(completed) >= REAP_WAIT_NS
        }
        _ => false,
    }
}

// 다시 돌리는 것은 작업 프로세스가 이른 대기의 상한을 다 넘긴 경우뿐이다. 이것을 실패시키는 것: 상한 조건을 빼서
// 발행 뒤 회수를 모두 다시 돌리는 것(기다리지 않은 회차까지 다시 돈다), 발행 전 회수를 다시 돌리는 것.
#[test]
fn only_a_worker_that_outlived_the_wait_runs_again() {
    let lifecycle = |completed, publish, reaped| commands::collector_supervisor::Lifecycle {
        completed: Some(completed),
        publish_started: Some(publish),
        reaped: Some(reaped),
        ..Default::default()
    };
    assert!(outlived_the_wait(&lifecycle(0, 5_000_000, 5_000_001)));
    assert!(!outlived_the_wait(&lifecycle(0, 4_999_999, 5_000_000)));
    assert!(!outlived_the_wait(&lifecycle(0, 6_000_000, 1_000_000)));
    assert!(!outlived_the_wait(
        &commands::collector_supervisor::Lifecycle::default()
    ));
}

// Complete를 보내고 곧 끝난 collector는 결과를 발행하기 전에 거둔다. 발행 입출력이 느려도 그동안 좀비로 남지
// 않는다. 바쁜 runner에서는 곧 끝나는 것도 5 ms를 넘길 수 있어, 상한을 다 넘긴 경우만 세 번까지 다시 돌리고
// 마지막에는 발행 전 회수를 그대로 단언한다. 이것을 실패시키는 것: Complete 뒤의 이른 회수를 지우는 것(EOF 직후에
// 발행하고 회수는 그 뒤라 다시 돌지 않고 실패), 기다리기만 하고 거두지 않는 것(매번 상한을 다 써 세 번 다시 돌고
// 마지막 단언에서 실패).
#[test]
fn a_completed_worker_is_reaped_before_publication() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    let (report, values, _) = retry_overrun(
        OVERRUN_TRIES,
        || run_peer_timed("complete-exit", true, GENEROUS),
        |(report, _, _)| outlived_the_wait(&report.lifecycle),
    );
    assert_eq!(report.reason, EndReason::Complete, "{report:?}");
    assert!(report.reaped && !report.kill_requested, "{report:?}");
    assert_eq!(values.len(), 1);
    let (reaped, publish) = reap_and_publish(&report);
    assert!(reaped < publish, "{report:?}");
}

/// The early wait's bound, `REAP_WAIT_NS` in collector_supervisor.rs.
const REAP_WAIT_NS: u64 = 5_000_000;

// 파이프를 닫은 뒤(EOF) 1 ms 지나서 끝나는 collector를 감독은 기다린다. 커널은 끝나는 프로세스의 fd를 먼저 닫고 그
// 뒤에 좀비로 만들므로, EOF 직후 한 번만 보면 놓친다. 이 시험은 그 틈을 1 ms로 벌린다. 5 ms 안에 끝나면 발행 전에
// 거두고, 바쁜 runner에서 peer의 잠과 종료가 그보다 늦으면 감독은 상한을 다 기다린 뒤 발행한다(회수는 발행 뒤
// 루프). 어느 쪽이든 회수가 발행 전이거나 발행이 Complete에서 5 ms 이상 뒤다. 이것은 제품 코드에서 늘 참이고,
// macOS의 1 ms 잠과 종료가 부하 아래에서 5 ms를 넘는 것(CI macos-latest에서 세 번 연속)에 흔들리지 않는다.
// 이것을 실패시키는 것: 이른 회수를 nonblocking 한 번으로 줄이는 것, 이른 회수를 지우는 것(둘 다 EOF 직후에
// 발행하고 회수는 그 뒤가 된다). 감독 스레드가 EOF와 발행 사이에 5 ms 넘게 밀리면 그 변이도 통과할 수 있고, 반복
// 로직은 reap_with 주입 시험이 결정적으로 고정한다.
#[test]
fn a_worker_that_exits_just_after_its_eof_is_waited_for() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    let (report, values, _) = run_peer_timed("complete-exit-late", true, GENEROUS);
    assert_eq!(report.reason, EndReason::Complete, "{report:?}");
    assert!(report.reaped && !report.kill_requested, "{report:?}");
    assert_eq!(values.len(), 1);
    let (reaped, publish) = reap_and_publish(&report);
    let completed = report.lifecycle.completed.expect("Complete was decoded");
    let waited = publish.saturating_sub(completed);
    eprintln!(
        "early reap: {} ({waited} ns from Complete to publication)",
        if reaped < publish {
            "before publication"
        } else {
            "after publication"
        }
    );
    assert!(reaped < publish || waited >= REAP_WAIT_NS, "{report:?}");
}

// EOF 뒤 500 ms 동안 끝나지 않는 collector를 기다리느라 발행이 늦어지지 않는다. 기다림은 5 ms까지이고, 그 뒤
// 회수는 발행 뒤의 루프가 한다. 이것을 실패시키는 것: 상한 없이 종료를 기다리는 것(발행이 약 500 ms 늦어짐).
// 50 ms는 5 ms 상한에 runner 잡음 여유를 더한 값이고, 그것을 넘긴 경우만 다시 돌린다.
#[test]
fn publication_waits_for_the_worker_at_most_the_reap_bound() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    let late = |report: &SupervisionReport| match (
        report.lifecycle.completed,
        report.lifecycle.publish_started,
    ) {
        (Some(completed), Some(publish)) => publish.saturating_sub(completed) >= 50_000_000,
        _ => false,
    };
    let (report, values, _) = retry_overrun(
        OVERRUN_TRIES,
        || run_peer_timed("complete-exit-slow", true, GENEROUS),
        |(report, _, _)| late(report),
    );
    assert_eq!(report.reason, EndReason::Complete, "{report:?}");
    assert!(report.reaped && !report.kill_requested, "{report:?}");
    assert_eq!(values.len(), 1);
    assert!(
        report.lifecycle.completed.is_some() && !late(&report),
        "{report:?}"
    );
    let (reaped, publish) = reap_and_publish(&report);
    assert!(reaped > publish, "{report:?}");
}

// 이것을 실패시키는 것: 바이트마다 Ready 절대 마감을 재시작하는 것.
#[test]
fn slow_drip_does_not_extend_spawn_deadline() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    peer();
    let start = Instant::now();
    let (report, values) = run_peer("drip", true);
    assert_eq!(report.reason, EndReason::Deadline);
    assert!(report.kill_requested && report.reaped);
    assert!(values.is_empty());
    assert!(start.elapsed() < Duration::from_millis(500));
}

// 이것을 실패시키는 것: Complete 뒤 살아 있는 자식의 감독 등록을 조기에 버리는 것.
#[test]
fn collector_termination_uses_stable_handle() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    passed(&isolated("stable_handle_child"));
}
#[test]
#[ignore = "pidfd signal and waitid must work after the real helper TSYNC filter"]
fn stable_handle_child() {
    peer();
    let watchdog = helper_limits::start(Instant::now()).unwrap();
    let job = CollectorJob::fixture(
        peer().as_os_str(),
        OsStr::new("complete-live"),
        request(false),
        lock("stable"),
        &watchdog,
        &SEGMENTS,
    )
    .unwrap();
    let values = Arc::new(Mutex::new(Vec::new()));
    let stored = values.clone();
    let handle = job
        .start(Box::new(move |value| {
            stored.lock().unwrap().push(value);
            Ok(())
        }))
        .unwrap();
    commands::helper_filter::install(handle.child_pidfd()).unwrap();
    handle.confirm_confinement().unwrap();
    let report = handle.finish();
    assert_eq!(report.reason, EndReason::Complete);
    assert!(report.kill_requested && report.reaped, "{report:?}");
    assert_eq!(values.lock().unwrap().len(), 1);
}

// 이것을 실패시키는 것: 허가 전 발행 또는 handle Drop의 취소·종료 요청 제거.
#[test]
fn helper_filter_failure_cannot_race_publication() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    let (_, values) = run_peer("normal", false);
    assert!(values.is_empty());
}

// 이것을 실패시키는 것: 허가 전 read/decode, 정상 완료 누락, Ready 전 마감이 아닌 실패를 재시도로 숨기는 것.
#[test]
fn immediate_ready_is_not_read_or_decoded_before_confinement() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    let mut deadlines = 0;
    // Limits and TSYNC are irreversible (Linux forbids the next spawn), so
    // every attempt needs a fresh isolated process, including after Deadline.
    for attempt in 1..=3 {
        let out = isolated("immediate_ready_child");
        eprintln!(
            "immediate Ready attempt {attempt}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        // A security assertion or any unexpected outcome fails immediately.
        passed(&out);
        let stdout = String::from_utf8_lossy(&out.stdout);
        if stdout
            .lines()
            .any(|line| line == "immediate Ready: Complete")
        {
            eprintln!(
                "immediate Ready: Complete after {attempt} attempt(s), {deadlines} Ready deadline(s)"
            );
            return;
        }
        assert!(
            stdout
                .lines()
                .any(|line| line == "immediate Ready: Deadline"),
            "{out:?}"
        );
        deadlines += 1;
        eprintln!("immediate Ready: {deadlines} Ready deadline(s)");
    }
    panic!("immediate Ready: no Complete in 3 attempts ({deadlines} Ready deadlines)");
}
#[test]
#[ignore = "installs irreversible helper limits and filter"]
fn immediate_ready_child() {
    let job_peer = peer();
    // Warm and reap this freshly built/copied executable before the measured
    // spawn: first-exec loader/code-signing cost is unrelated to the read gate.
    assert!(
        Command::new(job_peer)
            .arg("exit")
            .status()
            .unwrap()
            .success()
    );
    let watchdog = helper_limits::start(Instant::now()).unwrap();
    let queued_until = Instant::now() + Duration::from_millis(100);
    let job = CollectorJob::fixture(
        job_peer.as_os_str(),
        OsStr::new("normal"),
        request(false),
        lock("confined"),
        &watchdog,
        &SEGMENTS,
    )
    .unwrap();
    let input = job.fixture_input().unwrap();
    let mut pollfd = libc::pollfd {
        fd: input.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // Return as soon as Ready is queued. A cold/overloaded worker can exhaust
    // the unchanged spawn+100ms budget here; validate that outcome below too.
    // SAFETY: live pipe and initialized pollfd; this observes but never reads.
    assert!(unsafe { libc::poll(&mut pollfd, 1, 100) } >= 0);
    let queued_bytes = || {
        let mut bytes: libc::c_int = 0;
        // SAFETY: live pipe and writable integer; FIONREAD never consumes data.
        assert_eq!(
            // SAFETY: live pipe and writable integer; no data is consumed.
            unsafe { libc::ioctl(input.as_raw_fd(), libc::FIONREAD, &mut bytes) },
            0
        );
        bytes
    };
    // POLLIN can arrive between the peer's header and payload writes.
    let queued = loop {
        let bytes = queued_bytes();
        if bytes == 104 || Instant::now() >= queued_until {
            break bytes;
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    let handle = job.start(Box::new(|_| Ok(()))).unwrap();
    // A full Ready (80-byte header + 24-byte payload) must remain untouched
    // while the runnable supervisor gets two scheduling opportunities. Bound
    // this observation to 2ms instead of spending a fixed 20ms of Ready's
    // budget; the report counters also catch partial reads and decode attempts.
    let mut untouched = true;
    for _ in 0..2 {
        std::thread::sleep(Duration::from_millis(1));
        if queued == 104 {
            untouched &= queued_bytes() == queued;
        }
    }
    helper_limits::install(&watchdog).unwrap();
    commands::helper_filter::install(handle.child_pidfd()).unwrap();
    if queued == 104 {
        untouched &= queued_bytes() == queued;
    }
    let confirming_ns = collector_process::now_ns().unwrap();
    handle.confirm_confinement().unwrap();
    let report = handle.finish();
    // These checks precede outcome classification on EVERY attempt: Deadline
    // must never turn an unconfined read/decode into an acceptable retry.
    assert_eq!(report.unconfined_reads, 0, "{report:?}");
    assert_eq!(report.unconfined_decodes, 0, "{report:?}");
    assert!(
        untouched,
        "Ready was read before confirm_confinement: {report:?}"
    );
    assert!(
        report
            .lifecycle
            .ready
            .is_none_or(|ready| ready >= confirming_ns),
        "Ready decoded before confirm_confinement: {report:?}"
    );
    let spawn = report.lifecycle.spawn_enter.unwrap();
    let ready_deadline = spawn + 100_000_000;
    eprintln!(
        "immediate Ready: reason={:?}, spawn_to_ready_ns={:?}, spawn_to_lock_close_ns={:?}, ready_deadline_ns={ready_deadline}",
        report.reason,
        report.lifecycle.ready.map(|ready| ready - spawn),
        report.lifecycle.lock_closed.map(|closed| closed - spawn),
    );
    assert!(report.reaped, "{report:?}");
    match report.reason {
        EndReason::Complete => {
            assert_eq!(
                queued, 104,
                "successful attempt must expose queued Ready before supervision"
            );
            assert_eq!(report.frames, 3, "{report:?}");
            assert!(report.bytes > 0, "{report:?}");
            println!("\nimmediate Ready: Complete");
        }
        EndReason::Deadline => {
            assert!(
                report
                    .lifecycle
                    .ready
                    .is_none_or(|ready| ready > ready_deadline),
                "Deadline after an on-time Ready is not a startup retry: {report:?}"
            );
            assert!(report.kill_requested, "{report:?}");
            println!("\nimmediate Ready: Deadline");
        }
        _ => panic!("unexpected immediate Ready outcome: {report:?}"),
    }
}

// 이것을 실패시키는 것: confinement 대기의 만료 또는 읽기 전 gate를 제거하는 것.
#[test]
fn stalled_confinement_expires_without_reading_ready() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    let job_peer = peer();
    let watchdog = helper_limits::start(Instant::now()).unwrap();
    let job = CollectorJob::fixture(
        job_peer.as_os_str(),
        OsStr::new("normal"),
        request(false),
        lock("confinement-timeout"),
        &watchdog,
        &SEGMENTS,
    )
    .unwrap();
    let handle = job
        .start(Box::new(|_| panic!("unconfined publication")))
        .unwrap();
    // The product still expires at spawn+100ms (also checked by the pure
    // deadline tests). Allow scheduling and reaping to finish on a busy runner;
    // permission stays Pending throughout, so finishing cannot cancel the wait.
    let end = Instant::now() + Duration::from_secs(1);
    while !handle.fixture_finished() {
        assert!(Instant::now() < end, "unconfined supervisor did not finish");
        std::thread::sleep(Duration::from_millis(5));
    }
    // Late confirmation must not restart the Ready deadline.
    handle.confirm_confinement().unwrap();
    let report = handle.finish();
    assert_eq!(report.reason, EndReason::Deadline, "{report:?}");
    assert_eq!((report.bytes, report.frames), (0, 0));
    assert_eq!((report.unconfined_reads, report.unconfined_decodes), (0, 0));
    assert!(report.kill_requested && report.reaped);
}

// 이것을 실패시키는 것: 조기 종료 후 재회수하거나 회수 뒤 숫자 PID로 signal하는 것.
#[test]
fn early_exit_never_signals_recycled_pid() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    let (read, write) = collector_process::pipe().unwrap();
    let (response, result) = collector_process::pipe().unwrap();
    let lock = lock("early");
    let mut child = collector_process::spawn_args(
        peer().as_os_str(),
        &[OsStr::new("exit")],
        &read,
        &result,
        &lock,
        collector_process::now_ns().unwrap() + 1_000_000_000,
    )
    .unwrap();
    let copy = child.signal_copy().unwrap();
    let end = Instant::now() + Duration::from_secs(1);
    while !child.reap().unwrap() {
        assert!(Instant::now() < end);
        std::thread::yield_now();
    }
    copy.signal(libc::SIGKILL).unwrap();
    assert!(!child.kill_requested());
    assert!(child.reap().unwrap());
    drop((write, response));
}

// 이것을 실패시키는 것: Ready의 worker 제공 baseline으로 감독자의 메모리 여유를 늘리는 것.
// 실행한 변이: 표본 한도 32 MiB·helper 한도 128 MiB를 1024배로 키우면 Resource 단언이 실패한다.
// 마감은 GENEROUS로 넓혀 두어, 느린 runner에서 50 ms 요청 마감이 표본보다 먼저 닿지 않는다.
#[test]
fn ready_cannot_raise_the_memory_allowance() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    let (report, values, _) = run_peer_timed("baseline", true, GENEROUS);
    assert_eq!(report.reason, EndReason::Complete);
    assert_eq!(values.len(), 1);
    #[cfg(target_os = "macos")]
    for mode in ["memory", "memory-low"] {
        let (report, values, _) = run_peer_timed(mode, true, GENEROUS);
        assert_eq!(report.reason, EndReason::Resource);
        assert!(report.kill_requested && report.reaped);
        assert_eq!(values.len(), 1);
    }
}

fn isolated(name: &str) -> std::process::Output {
    spawned(Command::new(std::env::current_exe().unwrap()))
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
/// The exit status a child gives when it misses only a wall-clock bound a
/// loaded host can miss. A status, not text: paths and backtraces in a
/// failure's output never read as a missed bound. Every other failure is
/// judged at once.
const OVERRUN_EXIT: i32 = 86;
const OVERRUN_TRIES: usize = 3;

/// How far past `bound` it is since `started`, if it is.
fn missed(started: Instant, bound: Duration) -> Option<Duration> {
    let elapsed = started.elapsed();
    (elapsed >= bound).then_some(elapsed)
}

/// In a child: exit with OVERRUN_EXIT when `started` is `bound` or more ago.
fn within(started: Instant, bound: Duration) {
    if let Some(elapsed) = missed(started, bound) {
        eprintln!("timing bound exceeded: {elapsed:?} >= {bound:?}");
        // SAFETY: _exit takes no pointers and never returns; stderr is
        // unbuffered, so the line above is already written.
        unsafe { libc::_exit(OVERRUN_EXIT) }
    }
}

/// A child that exited on a missed time bound only.
fn overran(out: &std::process::Output) -> bool {
    out.status.code() == Some(OVERRUN_EXIT)
}

/// `run` up to `tries` times while `overran` holds; the last result is the
/// caller's to judge.
fn retry_overrun<T>(tries: usize, mut run: impl FnMut() -> T, overran: impl Fn(&T) -> bool) -> T {
    for _ in 1..tries {
        let result = run();
        if !overran(&result) {
            return result;
        }
    }
    run()
}

// 이것을 실패시키는 것: 시간 초과 종료 코드가 아닌 실패도 재시도하는 것(출력에 표식 글자가 섞인 실패 포함),
// 재시도하지 않는 것, tries를 넘어 도는 것, 경계 판정을 뒤집는 것.
#[test]
fn retry_overrun_retries_only_a_missed_time_bound() {
    use std::os::unix::process::ExitStatusExt;
    let out = |code: i32, text: &str| std::process::Output {
        status: std::process::ExitStatus::from_raw(code << 8),
        stdout: text.as_bytes().to_vec(),
        stderr: text.as_bytes().to_vec(),
    };
    let calls = |outs: Vec<std::process::Output>| {
        let mut outs = outs.into_iter();
        let mut n = 0;
        let last = retry_overrun(
            OVERRUN_TRIES,
            || {
                n += 1;
                outs.next().unwrap()
            },
            overran,
        );
        (n, last.status.success())
    };
    let over = || out(OVERRUN_EXIT, "timing bound exceeded: 600ms >= 500ms");
    assert_eq!(calls(vec![out(0, ""), over()]), (1, true));
    assert_eq!(calls(vec![over(), over(), out(0, "")]), (3, true));
    assert_eq!(calls(vec![over(), over(), over(), out(0, "")]), (3, false));
    // A failed assertion whose output carries the marker text (a checkout
    // path, a backtrace) is judged at once.
    let mixed = "/home/timing bound exceeded/src/lib.rs: assertion failed: report.reaped";
    assert_eq!(calls(vec![out(101, mixed), out(0, "")]), (1, false));
    assert!(!overran(&out(0, mixed)));
    assert_eq!(missed(Instant::now(), Duration::from_secs(60)), None);
    assert!(
        missed(
            Instant::now() - Duration::from_millis(10),
            Duration::from_millis(5)
        )
        .is_some()
    );
}

/// A run that ended at the deadline where the test expects another end: a
/// loaded host kept the worker past its 50/100 ms product deadline, which has
/// its own tests. Only that earns another run; every other end is judged at once.
fn starved(got: EndReason, expected: EndReason) -> bool {
    got == EndReason::Deadline && expected != EndReason::Deadline
}

/// A run that reached its deadline before the worker's Complete arrived, where
/// the test needs a Complete first.
fn cut_before_complete(completed: bool, got: EndReason) -> bool {
    !completed && got == EndReason::Deadline
}

/// A run that reached its deadline before the worker's `expected` bytes all
/// arrived; a deadline after them is the test's verdict.
fn cut_short(got: EndReason, bytes: usize, expected: usize) -> bool {
    got == EndReason::Deadline && bytes < expected
}

// 이것을 실패시키는 것: Deadline이 아닌 끝을 재시도하는 것, 기대한 Deadline을 재시도하는 것,
// Complete를 받은 뒤의 Deadline을 재시도하는 것, 바이트를 다 받은 뒤의 Deadline을 재시도하는 것.
#[test]
fn only_a_deadline_the_test_did_not_expect_runs_again() {
    use EndReason::*;
    assert!(starved(Deadline, Protocol));
    assert!(starved(Deadline, Complete));
    assert!(!starved(Deadline, Deadline));
    assert!(!starved(Protocol, Complete));
    assert!(!starved(Resource, Deadline));
    assert!(cut_before_complete(false, Deadline));
    assert!(!cut_before_complete(true, Deadline));
    assert!(!cut_before_complete(false, Protocol));
    assert!(cut_short(Deadline, 9, 10));
    assert!(!cut_short(Deadline, 10, 10));
    assert!(!cut_short(Protocol, 9, 10));
}

fn passed(out: &std::process::Output) {
    assert!(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout)
                .contains("test result: ok. 1 passed; 0 failed;"),
        "{out:?}"
    );
}

// 이것을 실패시키는 것: SETSIGMASK 또는 SETSIGDEF를 없애거나 부모 신호 상태를 바꾸는 것.
#[test]
fn blocked_or_ignored_sigalrm_is_reset_at_spawn() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    passed(&isolated("inherited_alarm_child"));
}
#[test]
#[ignore = "isolates inherited process signal dispositions"]
fn inherited_alarm_child() {
    peer();
    for (blocked, ignored) in [(true, false), (false, true), (true, true)] {
        // SAFETY: initialized signal storage in an isolated process.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = if ignored {
            libc::SIG_IGN
        } else {
            libc::SIG_DFL
        };
        // SAFETY: writable mask.
        assert_eq!(unsafe { libc::sigemptyset(&mut action.sa_mask) }, 0);
        // SAFETY: isolated parent's SIGALRM disposition.
        assert_eq!(
            // SAFETY: isolated parent's SIGALRM disposition.
            unsafe { libc::sigaction(libc::SIGALRM, &action, std::ptr::null_mut()) },
            0
        );
        let mut mask = action.sa_mask;
        // SAFETY: initialized mask and valid signal.
        assert_eq!(unsafe { libc::sigaddset(&mut mask, libc::SIGALRM) }, 0);
        // SAFETY: isolated parent's thread signal mask.
        assert_eq!(
            // SAFETY: isolated parent's thread signal mask.
            unsafe {
                libc::pthread_sigmask(
                    if blocked {
                        libc::SIG_BLOCK
                    } else {
                        libc::SIG_UNBLOCK
                    },
                    &mask,
                    std::ptr::null_mut(),
                )
            },
            0
        );
        let (report, values) = run_peer("signals", true);
        assert_eq!(report.reason, EndReason::Complete);
        assert_eq!(values.len(), 1);
        // SAFETY: output pointers refer to valid initialized storage.
        assert_eq!(
            // SAFETY: output pointers refer to valid initialized storage.
            unsafe { libc::sigaction(libc::SIGALRM, std::ptr::null(), &mut action) },
            0
        );
        assert_eq!(
            action.sa_sigaction,
            if ignored {
                libc::SIG_IGN
            } else {
                libc::SIG_DFL
            }
        );
        // SAFETY: read-only mask query into valid storage.
        assert_eq!(
            // SAFETY: read-only mask query into valid storage.
            unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut mask) },
            0
        );
        // SAFETY: initialized mask.
        assert_eq!(
            // SAFETY: initialized mask.
            unsafe { libc::sigismember(&mask, libc::SIGALRM) } == 1,
            blocked
        );
    }
}

// 이것을 실패시키는 것: 자기 SIGKILL 허용을 지워 watchdog이 _exit fallback으로 끝나는 것.
#[test]
fn helper_watchdog_self_sigkill_still_works() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    use std::os::unix::process::ExitStatusExt;
    let out = isolated("filtered_watchdog_child");
    assert_eq!(out.status.signal(), Some(libc::SIGKILL), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("watchdog armed"));
}
#[test]
#[ignore = "intentionally killed under the helper filter"]
fn filtered_watchdog_child() {
    let _watchdog = helper_limits::start(Instant::now() - Duration::from_millis(1750)).unwrap();
    commands::helper_filter::install(None).unwrap();
    println!("watchdog armed");
    std::io::stdout().flush().unwrap();
    std::thread::sleep(Duration::from_secs(3));
    panic!("watchdog did not terminate");
}

// 이것을 실패시키는 것: publisher가 막힐 때 독립 collector/helper 종료 감시를 중단하는 것.
#[test]
fn publisher_stall_does_not_stop_watchdog() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    use std::os::unix::process::ExitStatusExt;
    // The kill and the stall are judged every time; only the 2 s bound,
    // which a loaded host can miss, earns another run.
    let elapsed = retry_overrun(
        OVERRUN_TRIES,
        || {
            let start = Instant::now();
            let out = isolated("stalled_publisher_child");
            assert_eq!(out.status.signal(), Some(libc::SIGKILL), "{out:?}");
            assert!(String::from_utf8_lossy(&out.stdout).contains("publisher entered"));
            start.elapsed()
        },
        |elapsed| *elapsed >= Duration::from_secs(2),
    );
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
}
#[test]
#[ignore = "publisher stalls while a live collector retains its lock"]
fn stalled_publisher_child() {
    let exe = peer();
    let watchdog = helper_limits::start(Instant::now() - Duration::from_millis(1500)).unwrap();
    let job = CollectorJob::fixture(
        exe.as_os_str(),
        OsStr::new("complete-live"),
        request(false),
        lock("publisher"),
        &watchdog,
        &SEGMENTS,
    )
    .unwrap();
    let handle = job
        .start(Box::new(|_| {
            println!("publisher entered");
            std::io::stdout().flush().unwrap();
            std::thread::sleep(Duration::from_secs(3));
            Ok(())
        }))
        .unwrap();
    commands::helper_filter::install(handle.child_pidfd()).unwrap();
    handle.confirm_confinement().unwrap();
    handle.finish();
    panic!("stalled helper survived");
}

// 이것을 실패시키는 것: 회수와 마지막 signal의 macOS 공유 직렬화를 제거하는 것.
#[cfg(target_os = "macos")]
#[test]
fn macos_signal_precedes_reap_and_never_targets_reused_pid() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    for _ in 0..40 {
        let (read, write) = collector_process::pipe().unwrap();
        let (input, output) = collector_process::pipe().unwrap();
        let mut child = collector_process::spawn_args(
            peer().as_os_str(),
            &[OsStr::new("exit")],
            &read,
            &output,
            &lock("reap-race"),
            collector_process::now_ns().unwrap() + 1_000_000_000,
        )
        .unwrap();
        let signal = child.signal_copy().unwrap();
        let observer = child.signal_copy().unwrap();
        let sender = std::thread::spawn(move || signal.signal(libc::SIGKILL).unwrap());
        let end = Instant::now() + Duration::from_secs(1);
        while !child.reap().unwrap() {
            assert!(Instant::now() < end);
            std::thread::yield_now();
        }
        sender.join().unwrap();
        assert!(observer.reaped());
        assert!(child.reap().unwrap());
        drop((write, input));
    }
}

// 이것을 실패시키는 것: 첫 완료한 초과 표본의 종료 요청 또는 32MiB 예산을 제거하는 것(실행: 예산 1024배 변이에서 Deadline만 남아 starved 상한 또는 reason 단언으로 실패).
#[cfg(target_os = "macos")]
#[test]
fn macos_first_completed_overlimit_sample_terminates() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    let mut samples = Vec::new();
    let mut overshoots = Vec::new();
    let mut intervals = Vec::new();
    let mut kill_delays = Vec::new();
    peer();
    // A runner that starves the worker for the whole 1 s registration budget
    // ends it by Deadline before any sample exists; that iteration says nothing
    // about the sampler and is retried. An over-limit sample that does not
    // signal, or a Resource end without a sample, still fails at once.
    let mut starved = 0;
    let mut iterations = 0;
    while iterations < 200 {
        assert!(starved <= 20, "worker starved in {starved} iterations");
        let start = Instant::now();
        // Exercise the real sampler/signal/reap path with its own finite
        // registration budget. The protocol's 50ms request deadline can win
        // before a loaded runner commits and samples 40MiB; it is tested
        // separately and must not be extended for this measurement.
        let watchdog = helper_limits::start(Instant::now()).unwrap();
        let (read, write) = collector_process::pipe().unwrap();
        let (input, output) = collector_process::pipe().unwrap();
        let mut child = collector_process::spawn_args(
            peer().as_os_str(),
            &[OsStr::new("sample-memory")],
            &read,
            &output,
            &lock("memory-sample"),
            watchdog.expires_ns(),
        )
        .unwrap();
        let registration = watchdog
            .register_collector(&child, collector_process::now_ns().unwrap() + 1_000_000_000)
            .unwrap();
        assert_eq!(
            commands::sys::write_fd(write.as_raw_fd(), &[1]),
            commands::sys::WriteOutcome::Done
        );
        // The registration budget ends the worker by 1 s; the helper's own 2 s
        // life is the outer bound.
        let end = Instant::now() + Duration::from_millis(1800);
        while !child.reap().unwrap() {
            assert!(Instant::now() < end, "overlimit worker was not reaped");
            std::thread::sleep(Duration::from_millis(2));
        }
        let observations = watchdog.observations.lock().unwrap().clone();
        let Some(over) = observations.iter().find(|v| v.1 > 0) else {
            assert_eq!(
                registration.reason(),
                Some(EndReason::Deadline),
                "actual overlimit sample"
            );
            starved += 1;
            continue;
        };
        assert!(
            over.2 >= over.0,
            "first completed overlimit sample must signal"
        );
        overshoots.push(over.1 as u128);
        kill_delays.push((over.2 - over.0) as u128 / 1000);
        intervals.extend(
            observations
                .windows(2)
                .map(|v| (v[1].0 - v[0].0) as u128 / 1000),
        );
        assert_eq!(registration.reason(), Some(EndReason::Resource));
        assert!(child.kill_requested());
        samples.push(start.elapsed().as_micros());
        iterations += 1;
        drop((registration, read, write, input, output));
    }
    distribution("spawn-to-termination us", &mut samples);
    distribution("footprint overshoot bytes", &mut overshoots);
    distribution("completed sample interval us", &mut intervals);
    distribution("sample-to-kill-request us", &mut kill_delays);
}

fn distribution(name: &str, values: &mut [u128]) {
    assert!(!values.is_empty(), "measurement must actually run");
    values.sort_unstable();
    println!(
        "{name}: count={} p50={} p95={} max={}",
        values.len(),
        values[values.len() / 2],
        values[values.len() * 95 / 100],
        values[values.len() - 1]
    );
}

struct FixedClock(snapshot::Clock);
impl snapshot::ClockSource for FixedClock {
    fn observe(&mut self) -> Result<snapshot::Clock, snapshot::ClockError> {
        Ok(self.0)
    }
}

// 이것을 실패시키는 것: 검증 전 생성, Invalid/만료 안전 화면 누락, mask0/redraw 생성 또는 TSYNC 전 감독 시작 누락.
#[test]
fn verified_screen_spawns_once_before_helper_tsync() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    for case in [
        "valid",
        "invalid",
        "invalid-last-good",
        "expired",
        "product",
        "narrow",
        "git-only",
        "dir-only",
        "time-only",
        "cold",
        "empty",
        "redraw",
        "unsafe-runtime",
        "unsafe-context",
        "unsafe-screen",
    ] {
        let out = spawned(Command::new(std::env::current_exe().unwrap()))
            .args([
                "--exact",
                "verified_screen_child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("C1_CASE", case)
            .output()
            .unwrap();
        eprintln!("{case}: {}", String::from_utf8_lossy(&out.stderr));
        passed(&out);
    }
}

// 이것을 실패시키는 것: refresh callback 안에서 수집 완료를 기다려 snapshot lock을 연장하는 것.
#[test]
fn snapshot_lock_is_not_extended_by_collection() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    let out = spawned(Command::new(std::env::current_exe().unwrap()))
        .args([
            "--exact",
            "verified_screen_child",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("C1_CASE", "snapshot-lock")
        .output()
        .unwrap();
    passed(&out);
}

#[test]
#[ignore = "isolates helper limits and TSYNC around the real refresh broker"]
#[allow(clippy::disallowed_methods, reason = "test-only child configuration")]
fn verified_screen_child() {
    use bingsu_core::envelope::Envelope;
    use commands::{
        helper,
        refresh::{self, RefreshRequest, RefreshResult},
        runtime_root::Pinned,
        sys,
    };
    use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
    let case = std::env::var("C1_CASE").unwrap();
    // A cached target/ can hold this folder from an earlier run whose process
    // had the same pid; start from an empty one.
    let root = peer().parent().unwrap().join("refresh");
    match std::fs::remove_dir_all(&root) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!("{}: {error}", root.display()),
    }
    std::fs::create_dir(&root).unwrap();
    for name in ["runtime", "config", "state"] {
        std::fs::create_dir(root.join(name)).unwrap();
        std::fs::set_permissions(root.join(name), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let source = root.join("config/config.toml");
    let template = match case.as_str() {
        "git-only" => Some("{git}{char}"),
        "dir-only" => Some("{dir}{char}"),
        "time-only" => Some("{time}{char}"),
        "empty" => Some("{char}"),
        _ => None,
    };
    let text = template.map_or_else(
        || "icons='ascii'\n".to_owned(),
        |t| format!("icons='ascii'\n[style]\ntemplate='{t}'\n[layout.when.narrow.style]\ntemplate='{t}'\n"),
    );
    std::fs::write(&source, text).unwrap();
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o600)).unwrap();
    let now = commands::collector_supervisor::fixture_clock().unwrap();
    let metadata = std::fs::metadata(root.join("runtime")).unwrap();
    let mut refresh_request = RefreshRequest {
        runtime: Pinned {
            path: root.join("runtime"),
            dev: metadata.dev(),
            ino: metadata.ino(),
        },
        config_written: root.join("config"),
        config_canonical: root.join("config"),
        config_root_shape_only: false,
        state_root: root.join("state"),
        home: root.clone(),
        me: sys::current_uid(),
        user: sys::passwd_entry(sys::current_uid()).unwrap().name,
        version: [0, 3, 0].into(),
        build: Some([1; 40]),
        process_started: now,
    };
    if case != "cold" {
        assert!(matches!(
            refresh::refresh(refresh_request.clone(), &mut FixedClock(now)),
            RefreshResult::Published { .. }
        ));
    }
    let context = snapshot::context_components(
        refresh_request.config_canonical.as_os_str().as_bytes(),
        refresh_request.state_root.as_os_str().as_bytes(),
    )
    .unwrap()
    .iter()
    .fold(root.join("runtime"), |path, name| path.join(name));
    if matches!(
        case.as_str(),
        "invalid" | "invalid-last-good" | "unsafe-screen"
    ) {
        std::fs::write(&source, "broken = [").unwrap();
    }
    if case == "invalid-last-good" {
        std::fs::remove_file(context.join("snapshot")).unwrap();
    }
    let unsafe_path = match case.as_str() {
        "unsafe-runtime" => Some(root.join("runtime")),
        "unsafe-context" => Some(context.clone()),
        "unsafe-screen" => Some(context.join("snapshot")),
        _ => None,
    };
    if let Some(path) = &unsafe_path {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o777)).unwrap();
    }
    let mut observed = now;
    if case == "expired" {
        observed.now += 10_000_000_000;
        refresh_request.process_started = observed;
    }
    let envelope = Envelope {
        config_root: Some(
            refresh_request
                .config_canonical
                .as_os_str()
                .as_bytes()
                .to_vec(),
        ),
        state_root: Some(refresh_request.state_root.as_os_str().as_bytes().to_vec()),
        pwd: Some(b"/repo".to_vec()),
        width: if case == "narrow" { 20 } else { 80 },
        redraw: case == "redraw",
        ..Envelope::default()
    };
    let watchdog = helper_limits::start(Instant::now()).unwrap();
    let (release, released) = std::sync::mpsc::sync_channel(1);
    let (entered, entering) = std::sync::mpsc::sync_channel(1);
    let mut released = Some(released);
    let mut handle = None;
    let mut spawns = 0;
    let mut confined = false;
    let result = refresh::refresh_broker(
        refresh_request.clone(),
        &mut FixedClock(observed),
        &mut |_, display, clock, _| {
            let verified_ns = collector_process::now_ns().unwrap();
            let selected = helper::selected_request(
                &collection::selection::PRODUCT,
                &envelope,
                display,
                clock,
            )?;
            if let Some(mut request) = selected {
                assert!(!confined);
                assert_eq!(
                    request.binding.mask,
                    match case.as_str() {
                        "git-only" => 8,
                        "dir-only" => 2,
                        _ => 10,
                    }
                );
                // Selection above uses the real screen and PRODUCT grant. The
                // protocol peer below is the existing deterministic bit31 worker.
                request.binding.mask = 1 << 31;
                request.binding.build_id = BuildId([7; 32]);
                spawns += 1;
                let held_lock = lock("screen");
                let spawning_ns = collector_process::now_ns().unwrap();
                eprintln!(
                    "lifecycle: verified_to_spawn_ns={}",
                    spawning_ns - verified_ns
                );
                let job = CollectorJob::fixture(
                    peer().as_os_str(),
                    OsStr::new("normal"),
                    request,
                    held_lock,
                    &watchdog,
                    &SEGMENTS,
                )?;
                let released = released.take().unwrap();
                let entered = entered.clone();
                handle = Some(job.start(Box::new(move |_| {
                    entered.send(()).unwrap();
                    released.recv().unwrap();
                    Ok(())
                }))?);
            }
            helper_limits::install(&watchdog)?;
            commands::helper_filter::install(handle.as_ref().and_then(|h| h.child_pidfd()))?;
            confined = true;
            if let Some(handle) = &handle {
                handle.confirm_confinement()?;
            }
            Ok(())
        },
    );
    let expected = usize::from(matches!(
        case.as_str(),
        "valid"
            | "invalid"
            | "invalid-last-good"
            | "expired"
            | "snapshot-lock"
            | "product"
            | "narrow"
            | "git-only"
            | "dir-only"
    ));
    eprintln!("E4 {case}: helper collector spawns={spawns}");
    assert_eq!(spawns, expected, "{case}: {result:?}");
    if let Some(handle) = handle {
        entering.recv_timeout(Duration::from_millis(300)).unwrap();
        // The publisher is blocked, but refresh already released its own lock.
        let snapshot_lock = File::open(context.join("snapshot.lock")).unwrap();
        // SAFETY: separate description, nonblocking lock proves refresh returned.
        let rc = unsafe { libc::flock(snapshot_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(rc, 0, "snapshot lock outlived refresh");
        release.send(()).unwrap();
        let report = handle.finish();
        assert_eq!(report.reason, EndReason::Complete);
        assert!(report.reaped);
    }
}

// 이것을 실패시키는 것: helper 사망 때 worker가 셸 pipe를 붙들거나 고아 타이머/close-only 잠금을 잃는 것.
#[test]
fn helper_exit_and_worker_orphan_do_not_hold_shell() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    use std::os::unix::process::ExitStatusExt;
    for cause in ["kill", "panic", "filter", "stall"] {
        let path = peer().parent().unwrap().join(format!("orphan-{cause}"));
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .unwrap();
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .unwrap();
        drop(file);
        let start = Instant::now();
        let out = spawned(Command::new(std::env::current_exe().unwrap()))
            .args([
                "--exact",
                "orphan_helper_child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("C1_ORPHAN_LOCK", &path)
            .env("C1_DEATH", cause)
            .output()
            .unwrap();
        assert!(
            start.elapsed() < Duration::from_millis(800),
            "{cause}: shell waited for worker"
        );
        match cause {
            "kill" | "stall" => assert_eq!(out.status.signal(), Some(libc::SIGKILL), "{out:?}"),
            "panic" => assert!(!out.status.success()),
            _ => passed(&out),
        }
        let competing = File::open(&path).unwrap();
        #[cfg(target_os = "macos")]
        if cause == "kill" || cause == "stall" {
            // SAFETY: separate description must remain excluded by the live orphan.
            let rc = unsafe { libc::flock(competing.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            assert_eq!(rc, -1, "{cause}: live worker lost its inherited lock");
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EWOULDBLOCK)
            );
        }
        let end = Instant::now() + Duration::from_millis(1300);
        loop {
            // SAFETY: separate description; success proves all inherited locks closed.
            if unsafe { libc::flock(competing.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                break;
            }
            assert!(
                Instant::now() < end,
                "orphan retained lock after fallback timer"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
#[test]
#[ignore = "helper death fixture with an independently timed worker"]
#[allow(clippy::disallowed_methods, reason = "test-only child configuration")]
fn orphan_helper_child() {
    use std::io::Read;
    let lock = File::open(std::env::var_os("C1_ORPHAN_LOCK").unwrap()).unwrap();
    // SAFETY: own fixture lock.
    assert_eq!(
        // SAFETY: own fixture lock.
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let (read, _write) = collector_process::pipe().unwrap();
    let (mut input, output) = collector_process::pipe().unwrap();
    let exe = std::env::current_exe().unwrap();
    let child = collector_process::spawn_args(
        exe.as_os_str(),
        &[
            OsStr::new("--exact"),
            OsStr::new("orphan_worker_child"),
            OsStr::new("--ignored"),
            OsStr::new("--nocapture"),
            OsStr::new("--test-threads=1"),
        ],
        &read,
        &output,
        &lock,
        collector_process::now_ns().unwrap() + 1_500_000_000,
    )
    .unwrap();
    drop(output);
    let mut message = Vec::new();
    while !message.ends_with(b"orphan ready\n") {
        let mut byte = [0];
        assert_eq!(
            input.read(&mut byte).unwrap(),
            1,
            "worker did not arm fallback"
        );
        message.push(byte[0]);
        assert!(message.len() < 4096);
    }
    match std::env::var("C1_DEATH").unwrap().as_str() {
        "kill" => {
            // SAFETY: isolated fixture kills itself only.
            let pid = unsafe { libc::getpid() };
            // SAFETY: own process; no destructors run.
            unsafe { libc::kill(pid, libc::SIGKILL) };
            loop {
                // SAFETY: wait for own uncatchable signal without running Drop.
                unsafe { libc::pause() };
            }
        }
        "panic" => panic!("injected helper panic"),
        "filter" => drop(child),
        "stall" => {
            let _watchdog =
                helper_limits::start(Instant::now() - Duration::from_millis(1750)).unwrap();
            let _child = child;
            std::thread::sleep(Duration::from_secs(3));
            panic!("helper lifetime not enforced");
        }
        _ => unreachable!(),
    }
}
#[test]
#[ignore = "real worker orphan guard and fd contract, with no product fixture switch"]
fn orphan_worker_child() {
    worker_sys::orphan_guard().unwrap();
    let _fds = worker_sys::validate_worker_fds().unwrap();
    println!("orphan ready");
    std::io::stdout().flush().unwrap();
    std::thread::sleep(Duration::from_secs(3));
    panic!("worker fallback timer did not terminate");
}

// 이것을 실패시키는 것: pidfd 확보 실패 후 감독을 계속하거나 직계 자식을 정리·회수하지 않는 것.
#[cfg(target_os = "linux")]
#[test]
fn no_pidfd_means_no_collector() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    passed(&isolated("pidfd_failure_child"));
}
#[cfg(target_os = "linux")]
#[test]
#[ignore = "injects pidfd_open refusal in an isolated process"]
fn pidfd_failure_child() {
    use std::io::Read;
    let exe = peer().clone();
    let mut code = [
        libc::sock_filter {
            code: 0x20,
            jt: 0,
            jf: 0,
            k: 0,
        },
        libc::sock_filter {
            code: 0x15,
            jt: 0,
            jf: 1,
            k: libc::SYS_pidfd_open as u32,
        },
        libc::sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
        },
        libc::sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ALLOW,
        },
    ];
    let program = libc::sock_fprog {
        len: code.len() as u16,
        filter: code.as_mut_ptr(),
    };
    // SAFETY: isolated fixture removes its own privileges.
    assert_eq!(
        // SAFETY: isolated fixture removes its own privileges.
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) },
        0
    );
    // SAFETY: initialized fixed test filter and supported operation.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            0,
            &program,
        )
    };
    assert_eq!(rc, 0);
    let (read, _write) = collector_process::pipe().unwrap();
    let (mut input, output) = collector_process::pipe().unwrap();
    let result = collector_process::spawn_args(
        exe.as_os_str(),
        &[OsStr::new("idle")],
        &read,
        &output,
        &lock("pidfd-failed"),
        collector_process::now_ns().unwrap() + 500_000_000,
    );
    assert!(matches!(result,Err(error) if error.raw_os_error()==Some(libc::EPERM)));
    drop(output);
    assert_eq!(
        input.read(&mut [0]).unwrap(),
        0,
        "cleanup must close the child pipe"
    );
    // SAFETY: isolated fixture owns no other child; no competing waiter.
    let rc = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
    assert_eq!(rc, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
}

// 이것을 실패시키는 것: 정상 fixture의 회수를 생략하거나 완료 회차 수를 줄이는 것,
// OwnedChild::reap의 waitid를 지워 죽인 worker를 좀비로 남기는 것.
#[test]
fn four_hundred_requests_leave_no_workers_or_zombies() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    passed(&isolated("four_hundred_child"));
}
#[test]
#[ignore = "isolates the kernel child census after 400 exchanges, killed ones included"]
fn four_hundred_child() {
    // Every tenth exchange ends in a kill at the product deadlines: no Ready
    // (Ready deadline), an Update and then silence (request deadline), or a
    // protocol error while the worker keeps running (supervisor kill).
    let killed_modes = [
        ("idle", EndReason::Deadline),
        ("timeout", EndReason::Deadline),
        ("first-invalid", EndReason::Protocol),
    ];
    let (mut completed, mut killed) = (0, [0; 3]);
    for index in 0..400 {
        if index % 10 == 5 {
            let kind = index / 10 % killed_modes.len();
            let (mode, reason) = killed_modes[kind];
            let (report, _, _) = retry_overrun(
                OVERRUN_TRIES,
                || run_peer_timed(mode, true, None),
                |(report, _, _)| starved(report.reason, reason),
            );
            assert_eq!(report.reason, reason, "{mode}: {report:?}");
            assert!(report.reaped && report.kill_requested, "{mode}: {report:?}");
            killed[kind] += 1;
            continue;
        }
        let (report, values, _) = run_peer_timed("normal", true, GENEROUS);
        assert_eq!(report.reason, EndReason::Complete);
        assert!(report.reaped && !report.kill_requested, "{report:?}");
        assert_eq!(values.len(), 1);
        completed += 1;
    }
    assert_eq!(completed, 360, "the full lifecycle workload must run");
    assert!(killed.iter().all(|&count| count > 0), "{killed:?}");
    // SAFETY: this isolated fixture owns no other children or waiters.
    let rc = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
    assert_eq!(rc, -1, "a worker or zombie remains");
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
}

// 이것을 실패시키는 것: handle Drop에서 발행 취소·종료 요청을 제거하는 것.
#[test]
fn dropping_supervision_cancels_without_publication() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    passed(&isolated("dropped_handle_child"));
}
#[test]
#[ignore = "isolates cancellation failure from the test runner lifetime"]
fn dropped_handle_child() {
    peer();
    let watchdog = helper_limits::start(Instant::now()).unwrap();
    let job = CollectorJob::fixture(
        peer().as_os_str(),
        OsStr::new("normal"),
        request(false),
        lock("drop"),
        &watchdog,
        &SEGMENTS,
    )
    .unwrap();
    let (send, received) = std::sync::mpsc::channel();
    let handle = job
        .start(Box::new(move |_| {
            send.send(()).unwrap();
            Ok(())
        }))
        .unwrap();
    drop(handle);
    assert!(matches!(
        received.recv_timeout(Duration::from_millis(300)),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
    ));
}

// 이것을 실패시키는 것: watchdog 등록 실패 뒤에도 요청·감독을 시작하는 것.
#[test]
fn watchdog_registration_failure_is_fail_closed() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    peer();
    let watchdog = helper_limits::start(Instant::now()).unwrap();
    let first = CollectorJob::fixture(
        peer().as_os_str(),
        OsStr::new("idle"),
        request(false),
        lock("registration-first"),
        &watchdog,
        &SEGMENTS,
    )
    .unwrap();
    let second = CollectorJob::fixture(
        peer().as_os_str(),
        OsStr::new("normal"),
        request(false),
        lock("registration-second"),
        &watchdog,
        &SEGMENTS,
    );
    assert!(matches!(second,Err(error) if error.to_string()=="collector already registered"));
    drop(first);
}

// 이것을 실패시키는 것: 감독 스레드 생성 실패에서 이미 생성된 자식 정리를 생략하는 것.
#[cfg(target_os = "linux")]
#[test]
fn supervisor_thread_failure_reaps_the_child() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    passed(&isolated("thread_failure_child"));
}
#[cfg(target_os = "linux")]
#[test]
#[ignore = "the helper filter deliberately refuses supervisor thread creation"]
fn thread_failure_child() {
    peer();
    let watchdog = helper_limits::start(Instant::now()).unwrap();
    let job = CollectorJob::fixture(
        peer().as_os_str(),
        OsStr::new("idle"),
        request(false),
        lock("thread-failure"),
        &watchdog,
        &SEGMENTS,
    )
    .unwrap();
    commands::helper_filter::install(job.child_pidfd()).unwrap();
    assert!(
        job.start(Box::new(|_| panic!("failed supervisor published")))
            .is_err()
    );
    // SAFETY: isolated fixture has no other children or competing waiters.
    let rc = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
    assert_eq!(rc, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
}

// 이것을 실패시키는 것: 실제 EINTR을 자원 실패로 처리하거나 poll을 중단한 뒤 마감을 늘리는 것.
#[test]
fn interrupted_poll_preserves_absolute_deadline() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    passed(&retry_overrun(
        OVERRUN_TRIES,
        || isolated("interrupted_poll_child"),
        overran,
    ));
}
#[test]
#[ignore = "isolates a non-restarting signal handler and interrupts the supervisor poll"]
fn interrupted_poll_child() {
    extern "C" fn received(_: libc::c_int) {}
    peer();
    // SAFETY: integer-only signal action with no restart flag, local to this process.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = received as *const () as usize;
    // SAFETY: initialized writable signal mask.
    assert_eq!(unsafe { libc::sigemptyset(&mut action.sa_mask) }, 0);
    // SAFETY: the handler has the required C ABI and does no work.
    assert_eq!(
        // SAFETY: process-local handler with the required C ABI.
        unsafe { libc::sigaction(libc::SIGUSR1, &action, std::ptr::null_mut()) },
        0
    );
    let watchdog = helper_limits::start(Instant::now()).unwrap();
    let started = Instant::now();
    let job = CollectorJob::fixture(
        peer().as_os_str(),
        OsStr::new("drip"),
        request(false),
        lock("interrupt"),
        &watchdog,
        &SEGMENTS,
    )
    .unwrap();
    let handle = job
        .start(Box::new(|_| panic!("incomplete Ready published")))
        .unwrap();
    handle.confirm_confinement().unwrap();
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(2));
        handle.fixture_interrupt();
    }
    let report = handle.finish();
    assert_eq!(report.reason, EndReason::Deadline);
    assert!(report.reaped && report.kill_requested);
    assert!(
        commands::collector_supervisor::POLL_INTERRUPTS.load(std::sync::atomic::Ordering::Relaxed)
            > 0,
        "the poll syscall must actually return EINTR"
    );
    within(started, Duration::from_millis(500));
}

// 이것을 실패시키는 것: 정적 C peer의 payload·길이가 같은 요청 binding의 Update 인코딩과 달라지는 것.
#[test]
fn baked_git_peer_frames_match_wire_encoding() {
    use bingsu_core::{
        field::{self, Field, FieldValue, Value},
        width::WidthProfile,
    };
    use collection::wire::Update;
    let mut request = request(false);
    request.binding.mask = 1 << 3;
    let decl = &field::BUILTIN[3];
    let mut fields = vec![Field::PENDING; decl.fields.len()];
    for (name, value) in [
        ("branch", Field::text(b"main", 256, WidthProfile::DEFAULT)),
        ("commit", Field::ABSENT),
        ("operation", Field::ABSENT),
        ("no_repo", Field::ABSENT),
        ("detached", Field::known(FieldValue::Bool(false))),
    ] {
        fields[decl.field_index(name).unwrap()] = value;
    }
    let initializer = |declaration: &str| {
        PEER.split_once(declaration)
            .unwrap()
            .1
            .split_once('{')
            .unwrap()
            .1
            .split_once('}')
            .unwrap()
            .0
    };
    let lengths: Vec<usize> = initializer("static const uint32_t git_lengths[]=")
        .split(',')
        .map(|n| n.trim().parse().unwrap())
        .collect();
    assert_eq!(lengths.len(), 4);
    for (index, stage) in [b"A", b"B", b"C", b"D"].into_iter().enumerate() {
        let names: &[&str] = match index {
            1 => &["staged", "modified", "untracked", "conflicted"],
            2 => &["ahead", "behind"],
            3 => &["stash"],
            _ => &[],
        };
        for name in names {
            fields[decl.field_index(name).unwrap()] = Field::known(FieldValue::Count {
                n: 0,
                saturated: false,
            });
        }
        if index == 1 {
            fields[decl.field_index("filtered").unwrap()] = Field::known(FieldValue::Bool(false));
        }
        fields[decl.field_index("stage").unwrap()] = Field::text(stage, 1, WidthProfile::DEFAULT);
        fields[decl.field_index("partial").unwrap()] = Field::known(FieldValue::Bool(index != 3));
        let payload = Update {
            segment: 3,
            value: Some(Value::new(b"", fields.clone())),
            facts: None,
        }
        .encode(&request.binding)
        .unwrap();
        let baked: Vec<u8> = initializer(&format!("static const unsigned char git_{index}[]="))
            .split(',')
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map(|n| n.parse().unwrap())
            .collect();
        assert_eq!(payload, baked, "stage {index} payload");
        assert_eq!(payload.len(), lengths[index], "stage {index} length");
    }
}

fn git_peer(
    mode: &str,
    generous: bool,
) -> (
    SupervisionReport,
    Vec<collection::response::Completed>,
    Vec<(u64, u64, u64)>,
) {
    let exe = peer();
    let watchdog = helper_limits::start(Instant::now()).unwrap();
    let mut request = request(false);
    request.binding.mask = 1 << 3;
    let (front, mut store) = D3FrontHarness::prepare(&request);
    let worker_lock = store.worker_lock().unwrap();
    let job = CollectorJob::fixture_timed(
        exe.as_os_str(),
        OsStr::new(mode),
        request,
        worker_lock,
        &watchdog,
        bingsu_core::field::BUILTIN,
        generous.then_some((800_000_000, 800_000_000)),
    )
    .unwrap();
    let values = Arc::new(Mutex::new(Vec::new()));
    let saved = values.clone();
    let handle = job
        .start(Box::new(move |completed| {
            store.publish(&completed)?;
            saved.lock().unwrap().push(completed);
            Ok(())
        }))
        .unwrap();
    handle.confirm_confinement().unwrap();
    let report = handle.finish();
    // Observe termination before publication reads/rendering can add latency.
    let reaped_ns = collector_process::now_ns().unwrap();
    if !generous && matches!(mode, "git-cutoff" | "git-updates") {
        assert_git_request_cutoff(&report, reaped_ns);
    }
    let values = values.lock().unwrap().clone();
    let saved_response = front.read_saved();
    assert_eq!(saved_response.as_ref(), values.first());
    let rendered = front.render_now();
    assert!(rendered.response.record.starts_with(b"B1"));
    assert_eq!(
        rendered.response.status,
        bingsu_core::status::Status::OK_NONE
    );
    assert!(String::from_utf8_lossy(&rendered.response.record).contains("D3-BEGIN"));
    assert!(String::from_utf8_lossy(&rendered.response.record).contains("D3-END"));
    if let Some(saved) = &saved_response {
        assert!(rendered.collection_reads > 0);
        assert_eq!(rendered.collection_bytes, saved.encode().unwrap().len());
        let different = front.render(
            b"/different-binding",
            commands::collector_supervisor::fixture_clock().unwrap(),
        );
        assert_eq!(different.collection_bytes, 0);
    } else {
        assert_eq!(rendered.collection_reads, 0);
    }
    #[cfg(target_os = "macos")]
    let observations = watchdog.observations.lock().unwrap().clone();
    #[cfg(not(target_os = "macos"))]
    let observations = Vec::new();
    (report, values, observations)
}
fn assert_git_request_cutoff(report: &SupervisionReport, reaped_ns: u64) {
    if let Some(ready) = report.lifecycle.ready {
        assert_eq!(report.lifecycle.request_deadline, Some(ready + 50_000_000));
        // 50ms request + 50ms scheduling/reaping margin. Count is an independent
        // guard even when the host pauses the supervisor near this time bound.
        let elapsed = reaped_ns - ready;
        let updates = report.frames.saturating_sub(
            1 + u16::from(report.progress.stage_a_complete), // Ready + Progress
        );
        eprintln!("D3 cutoff: ready_to_reaped_ns={elapsed} updates={updates}");
        assert!(
            updates <= 6,
            "10ms peer exceeded six Updates before cutoff: {updates}, {report:?}"
        );
        assert!(
            elapsed <= 100_000_000,
            "termination exceeded Ready + 50ms + 50ms margin: {elapsed}ns, {report:?}"
        );
    }
}

fn git_field<'a>(
    value: &'a collection::response::Completed,
    name: &str,
) -> &'a bingsu_core::field::Field {
    let index = bingsu_core::field::BUILTIN[3].field_index(name).unwrap();
    &value.updates[0].value.as_ref().unwrap().fields[index]
}
fn assert_git_a(value: &collection::response::Completed) {
    use bingsu_core::{field::Field, width::WidthProfile};
    assert_eq!(
        git_field(value, "stage"),
        &Field::text(b"A", 1, WidthProfile::DEFAULT)
    );
    assert_eq!(
        git_field(value, "branch"),
        &Field::text(b"main", 256, WidthProfile::DEFAULT)
    );
    assert_eq!(git_field(value, "staged"), &Field::PENDING);
    assert!(value.progress.stage_a_complete);
}

// 이것을 실패시키는 것: helper 마감에서 검증된 A를 버리거나 Update마다 50ms를 다시 줌.
#[test]
fn x08_stage_a_survives_fifty_ms_cutoff() {
    let _guard = commands::sys::test_inherited_fd_lock();
    let mut observed_a = false;
    // Product deadline: loaded hosts may terminate before A. Those attempts
    // must remain unpublished; at least one attempt must exercise preservation.
    for _ in 0..8 {
        let (report, values, _) = git_peer("git-cutoff", false);
        assert_eq!(report.reason, EndReason::Deadline, "{report:?}");
        assert!(report.kill_requested && report.reaped);
        if let (Some(start), Some(end)) =
            (report.lifecycle.ready, report.lifecycle.request_deadline)
        {
            assert_eq!(end - start, 50_000_000);
        }
        if let Some(value) = values.first() {
            assert_eq!(
                git_field(value, "branch"),
                &bingsu_core::field::Field::text(
                    b"main",
                    256,
                    bingsu_core::width::WidthProfile::DEFAULT
                )
            );
            assert_eq!(
                git_field(value, "staged"),
                &bingsu_core::field::Field::PENDING
            );
            assert_eq!(report.progress, value.progress);
            observed_a = true;
            break;
        }
        assert!(!report.progress.stage_a_complete);
    }
    assert!(
        observed_a,
        "no attempt reached A under the product deadline"
    );
}

// 이것을 실패시키는 것: 지속적인 정상 Update에 따라 helper/watchdog 마감을 연장.
#[test]
fn stage_updates_do_not_extend_deadline() {
    let _guard = commands::sys::test_inherited_fd_lock();
    let (report, values, _) = git_peer("git-updates", false);
    assert_eq!(report.reason, EndReason::Deadline, "{report:?}");
    assert!(report.kill_requested && report.reaped);
    if let (Some(start), Some(end)) = (report.lifecycle.ready, report.lifecycle.request_deadline) {
        assert_eq!(end - start, 50_000_000);
    }
    // The exact count depends on scheduling; git_peer bounds it at six Updates
    // and checks termination within Ready + 50ms + a 50ms scheduling margin.
    if let Some(value) = values.first() {
        assert_eq!(value.reason, EndReason::Deadline);
    }
}

// 이것을 실패시키는 것: 잘린 B·panic으로 A를 교체하거나 검증 전 Progress를 성공으로 기록.
#[test]
fn git_stream_failures_preserve_only_validated_stages() {
    let _guard = commands::sys::test_inherited_fd_lock();
    for mode in [
        "git-partial",
        "git-panic",
        "git-forged-progress",
        "git-before-exit",
        "git-normal",
    ] {
        let (report, values, _) = git_peer(mode, true);
        assert!(report.reaped, "{mode}: {report:?}");
        if matches!(mode, "git-forged-progress" | "git-before-exit") {
            assert_eq!(report.reason, EndReason::Protocol);
            assert!(values.is_empty());
            assert!(!report.progress.stage_a_complete);
        } else if mode == "git-normal" {
            assert_eq!(report.reason, EndReason::Complete);
            assert_eq!(values.len(), 1);
            assert_eq!(report.frames, 7); // Ready + 4 updates + Progress + Complete.
            assert!(report.progress.stage_a_complete);
        } else {
            assert_eq!(report.reason, EndReason::Protocol);
            assert_eq!(values.len(), 1);
            assert_git_a(&values[0]);
            assert!(report.progress.stage_a_complete);
        }
    }
}

// 이것을 실패시키는 것: 실제 footprint 초과를 놓치거나 첫 Update 전 실패를 앞단 실패로 전파.
#[cfg(target_os = "macos")]
#[test]
fn git_memory_limits_preserve_front() {
    let _guard = commands::sys::test_inherited_fd_lock();
    for mode in ["git-memory", "git-memory-before"] {
        let (report, values, observations) = git_peer(mode, true);
        assert_eq!(report.reason, EndReason::Resource, "{report:?}");
        assert!(report.kill_requested && report.reaped);
        if mode == "git-memory" {
            assert_eq!(values.len(), 1);
            assert_git_a(&values[0]);
        } else {
            assert!(values.is_empty());
            assert!(!report.progress.stage_a_complete);
        }
        let first = observations
            .iter()
            .find(|sample| sample.1 > 0)
            .expect("real overlimit sample");
        assert!(first.2 >= first.0);
        eprintln!(
            "D3 {mode}: overshoot_bytes={} sample_to_kill_ns={}",
            first.1,
            first.2 - first.0
        );
    }
}

// Test-owned publication -> real filesystem -> front continuation harness.
// This uses the shipped core reader/renderer with an explicit test catalog.
// It does not exercise prompt_read.rs's private prefetch executor or enable the
// shipped PRODUCT mask. Builtin Git rendering remains disabled until E2; this
// checks exact stored Git evidence and normal front reads/output independently.
// All filesystem facts below come from the retained fd.
struct D3FrontHarness {
    runtime: std::path::PathBuf,
    binding: bingsu_core::collection::wire::Binding,
    config: bingsu_core::config::compile::CompiledConfig,
}

struct D3FrontRead {
    response: bingsu_core::front::staged::Response,
    collection_reads: usize,
    collection_bytes: usize,
}

impl D3FrontHarness {
    fn prepare(
        request: &bingsu_core::collection::wire::Request,
    ) -> (Self, commands::collection_store::CollectionStore) {
        use bingsu_core::{
            collection::selection::Catalog,
            color::palette::Mode,
            config::{
                compile::BUILTIN_TOML,
                report::report,
                source::{ExtendsRef, FileKey, OpenError, Opened, Resolver, Trust},
            },
            snapshot::{self, Marker, Snapshot},
        };
        use std::os::{fd::AsFd, unix::fs::PermissionsExt};

        struct NoSources;
        impl Resolver for NoSources {
            fn open(&mut self, _: &Opened, _: &ExtendsRef) -> Result<Opened, OpenError> {
                panic!("D3 builtin fixture has no config includes")
            }
        }
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let runtime = std::env::temp_dir().join(format!(
            "bingsu-d3-front-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ));
        std::fs::create_dir(&runtime).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
        let runtime = runtime.canonicalize().unwrap();
        let root = std::fs::File::open(&runtime).unwrap();
        let binding = request.binding.clone();
        // These lifecycle fixtures intentionally use no home/unique request.
        assert_eq!(binding.path_query, Default::default());
        assert_eq!(binding.mask, 1 << 3);
        let context = commands::snapshot_store::CheckedContextFd::under_runtime(
            &root,
            &binding.config,
            &binding.state,
            commands::sys::current_uid(),
            true,
        )
        .unwrap();
        let context_fd = commands::snapshot_store::context_dir_for_test(&context);
        let clock = commands::collector_supervisor::fixture_clock().unwrap();
        let mut config = report(
            vec![Opened {
                key: FileKey { dev: 1, ino: 1 },
                bytes: BUILTIN_TOML.as_bytes().to_vec(),
                trust: Trust::Executable,
                display: vec![],
            }],
            &mut NoSources,
            [0, 3, 0],
            Mode::Dark,
        )
        .snapshot
        .unwrap();
        let snapshot = Snapshot {
            id: binding.snapshot,
            config: config.clone(),
            metadata: snapshot::encode_metadata(b"D3 fixture").unwrap(),
        };
        config.bands.clear();
        config.band_order.clear();
        config.collect_mask = 1 << 3;
        config.variants = vec![
            bingsu_core::template::compile::compile(
                "D3-BEGIN {git.branch} | {git.staged} D3-END",
                bingsu_core::field::BUILTIN,
            )
            .unwrap(),
        ];
        let marker = Marker {
            id: binding.snapshot,
            seq: 1,
            verified_at: clock.now,
            kind: binding.clock_kind,
            domain: binding.domain,
            resume: binding.resume,
            invalid: false,
        };
        // Fixture setup only. Publication under test is CollectionStore::publish.
        let context_path = snapshot::context_components(&binding.config, &binding.state)
            .unwrap()
            .into_iter()
            .fold(runtime.clone(), |path, name| path.join(name));
        for (name, bytes) in [
            (
                "snapshot",
                snapshot.encode(binding.clock_kind, binding.resume).unwrap(),
            ),
            ("marker", marker.encode().to_vec()),
        ] {
            let path = context_path.join(name);
            std::fs::write(&path, bytes).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        // Confirm the filesystem fixture is accessible through the same checked
        // context capability subsequently given to the publication store.
        commands::sys::open_data_at_nofollow(context_fd.as_fd(), std::ffi::OsStr::new("snapshot"))
            .unwrap();
        let catalog = Catalog {
            segments: bingsu_core::field::BUILTIN,
            workers: 1 << 3,
        };
        let store = commands::collection_store::CollectionStore::fixture(
            &context,
            &binding,
            clock,
            catalog.segments,
            None,
        )
        .unwrap();
        (
            Self {
                runtime,
                binding,
                config,
            },
            store,
        )
    }

    fn read_saved(&self) -> Option<bingsu_core::collection::response::Completed> {
        use std::os::fd::AsFd;
        let root = std::fs::File::open(&self.runtime).unwrap();
        let context = commands::snapshot_store::CheckedContextFd::under_runtime(
            &root,
            &self.binding.config,
            &self.binding.state,
            commands::sys::current_uid(),
            false,
        )
        .unwrap();
        let mut dir = commands::snapshot_store::context_dir_for_test(&context);
        let address = bingsu_core::collection::cwd_hash::address(&self.binding.cwd);
        for name in ["collections-v1", address.as_str(), "store"] {
            dir = commands::sys::open_dir_at_nofollow(dir.as_fd(), std::ffi::OsStr::new(name))
                .unwrap();
        }
        let (_, bytes) = commands::collection_store::read_checked(
            &dir,
            "response",
            bingsu_core::collection::wire::STREAM_MAX,
            commands::sys::current_uid(),
        )
        .unwrap()?;
        let completed = bingsu_core::collection::response::Completed::decode(&bytes).unwrap();
        assert!(completed.binding.matches(&self.binding));
        Some(completed)
    }

    fn render_now(&self) -> D3FrontRead {
        self.render(
            &self.binding.cwd,
            commands::collector_supervisor::fixture_clock().unwrap(),
        )
    }

    fn render(&self, cwd: &[u8], entry: bingsu_core::snapshot::Clock) -> D3FrontRead {
        use bingsu_core::{
            collection::{selection::Catalog, wire::STREAM_MAX},
            front::staged::{self, FdFacts, Observation, Operation, Slot, Step},
        };
        use std::{
            ffi::OsStr,
            fs::File,
            io::{Read, Seek},
            os::{
                fd::{AsFd, AsRawFd},
                unix::{ffi::OsStrExt, fs::MetadataExt},
            },
        };
        let facts = |file: &File| -> std::io::Result<FdFacts> {
            let metadata = file.metadata()?;
            Ok(FdFacts {
                entry: commands::sys::fd_facts(file.as_fd())?,
                local: commands::sys::fd_is_local(file.as_raw_fd()),
                nlink: metadata.nlink(),
                size: metadata.len(),
            })
        };
        let metadata = self.runtime.metadata().unwrap();
        let mut runtime_arg =
            format!("--runtime-root={}:{}:", metadata.dev(), metadata.ino()).into_bytes();
        runtime_arg.extend(self.runtime.as_os_str().as_bytes());
        let mut args: Vec<Vec<u8>> = [
            "--ctx", "1", "--record", "B1", "--width", "160", "--shell", "bash",
        ]
        .into_iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();
        args.push(runtime_arg);
        args.push([b"--config-root=", self.binding.config.as_slice()].concat());
        args.push([b"--state-root=", self.binding.state.as_slice()].concat());
        args.push(b"--pwd".to_vec());
        args.push(cwd.to_vec());
        let raw = args.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let mut plan = staged::prepare(&raw)
            .with_entry(entry)
            .with_build_id(self.binding.build_id)
            .with_catalog(
                Catalog {
                    segments: bingsu_core::field::BUILTIN,
                    workers: 1 << 3,
                },
                self.config.clone(),
            );
        let mut slots: [Option<File>; 3] = std::array::from_fn(|_| None);
        let mut collections: [Option<File>; 3] = std::array::from_fn(|_| None);
        let mut previous = None;
        let mut reading_collection = false;
        let mut collection_reads = 0;
        let mut collection_bytes = 0;
        for _ in 0..20_000 {
            let effect = match staged::next(&mut plan, previous.take()) {
                Step::Done(observed) => {
                    return D3FrontRead {
                        response: staged::finish(plan, observed),
                        collection_reads,
                        collection_bytes,
                    };
                }
                Step::Read(effect) => effect,
            };
            if let Some(prefetch) = plan.prefetch(&effect) {
                let opened = (|| -> Option<File> {
                    let mut dir = slots[prefetch.parent().index()]
                        .as_ref()?
                        .try_clone()
                        .ok()?;
                    for name in prefetch.collection_components()? {
                        dir = commands::sys::open_dir_at_nofollow(dir.as_fd(), OsStr::new(&name))
                            .ok()?;
                        if !prefetch.accepts_collection_directory(facts(&dir).ok()?) {
                            return None;
                        }
                    }
                    Some(dir)
                })();
                if let Some(dir) = opened {
                    for (index, name) in ["response", "previous"].into_iter().enumerate() {
                        collections[index] = commands::collection_store::read_checked(
                            &dir,
                            name,
                            STREAM_MAX,
                            commands::sys::current_uid(),
                        )
                        .ok()
                        .flatten()
                        .and_then(|(mut file, _bytes)| {
                            let copy = [
                                bingsu_core::front::staged::CollectionCopy::Current,
                                bingsu_core::front::staged::CollectionCopy::Previous,
                            ][index];
                            if !prefetch.accepts_collection(copy, facts(&file).ok()?) {
                                return None;
                            }
                            file.rewind().ok()?;
                            Some(file)
                        });
                    }
                }
            }
            previous = Some(match effect.operation() {
                Operation::Uid => Observation::Uid(commands::sys::current_uid()),
                Operation::Clock => {
                    Observation::Clock(commands::collector_supervisor::fixture_clock().ok())
                }
                Operation::OpenDirectory { parent, name, into } => {
                    let opened = match parent {
                        None => File::open(OsStr::from_bytes(name)),
                        Some(parent) => commands::sys::open_dir_at_nofollow(
                            slots[parent.index()].as_ref().unwrap().as_fd(),
                            OsStr::from_bytes(name),
                        ),
                    };
                    match opened {
                        Ok(file) => {
                            assert!(slots[into.index()].replace(file).is_none());
                            Observation::Opened
                        }
                        Err(_) => Observation::Failed,
                    }
                }
                Operation::OpenFile { parent, name, into } => {
                    reading_collection = false;
                    match commands::sys::open_data_at_nofollow(
                        slots[parent.index()].as_ref().unwrap().as_fd(),
                        OsStr::from_bytes(name),
                    ) {
                        Ok(file) => {
                            assert!(slots[into.index()].replace(file).is_none());
                            Observation::Opened
                        }
                        Err(_) => Observation::Failed,
                    }
                }
                Operation::OpenCollection(copy) => match collections[copy.index()].take() {
                    Some(file) => {
                        reading_collection = true;
                        assert!(slots[Slot::File.index()].replace(file).is_none());
                        Observation::Opened
                    }
                    None => Observation::Failed,
                },
                Operation::Inspect(slot) => match facts(slots[slot.index()].as_ref().unwrap()) {
                    Ok(facts) => Observation::Facts(facts),
                    Err(_) => Observation::Failed,
                },
                Operation::Read { slot, len } => {
                    let mut bytes = vec![0; *len];
                    match slots[slot.index()].as_mut().unwrap().read(&mut bytes) {
                        Ok(n) => {
                            if reading_collection {
                                collection_reads += 1;
                                collection_bytes += n;
                            }
                            bytes.truncate(n);
                            Observation::Bytes(bytes)
                        }
                        Err(_) => Observation::Failed,
                    }
                }
                Operation::Close(slot) => {
                    drop(slots[slot.index()].take());
                    Observation::Closed
                }
            });
        }
        panic!("D3 front continuation did not terminate")
    }
}

impl Drop for D3FrontHarness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.runtime);
    }
}

#[test]
#[ignore = "release 200-run supervisor/wire/publication observations, not Git computation"]
fn release_git_lifecycle_observations() {
    let _guard = commands::sys::test_inherited_fd_lock();
    peer();
    let mut ready = Vec::new();
    let mut exchange = Vec::new();
    let mut exit = Vec::new();
    let mut complete = 0;
    for iteration in 0..201 {
        let (report, _, _) = git_peer("git-normal", false);
        if report.reason == EndReason::Complete {
            complete += usize::from(iteration > 0);
        }
        let life = report.lifecycle;
        let values = [
            life.ready
                .zip(life.spawn_enter)
                .map(|(end, start)| u128::from(end.saturating_sub(start))),
            life.completed
                .zip(life.request_sent)
                .map(|(end, start)| u128::from(end.saturating_sub(start))),
            life.lock_closed
                .zip(life.spawn_enter)
                .map(|(end, start)| u128::from(end.saturating_sub(start))),
        ];
        if iteration == 0 {
            println!("D3_LIFECYCLE cold_ready_exchange_exit_ns={values:?}");
        } else {
            if let Some(n) = values[0] {
                ready.push(n);
            }
            if let Some(n) = values[1] {
                exchange.push(n);
            }
            if let Some(n) = values[2] {
                exit.push(n);
            }
        }
    }
    println!("D3_LIFECYCLE_RAW ready_ns={ready:?} exchange_ns={exchange:?} exit_ns={exit:?}");
    distribution("D3 Ready ns", &mut ready);
    distribution("D3 request-to-Complete ns (wire peer)", &mut exchange);
    distribution("D3 spawn-to-lock-close ns", &mut exit);
    println!("D3_LIFECYCLE complete={complete}/200");

    let (_, completed, _) = git_peer("git-normal", true);
    let mut request = request(false);
    request.binding.mask = 1 << 3;
    let (front, mut store) = D3FrontHarness::prepare(&request);
    store.publish(&completed[0]).unwrap();
    let mut reads = Vec::new();
    let mut renders = Vec::new();
    for iteration in 0..201 {
        let start = Instant::now();
        let saved = front.read_saved().unwrap();
        let read_ns = start.elapsed().as_nanos();
        assert_eq!(saved, completed[0]);
        let start = Instant::now();
        let rendered = front.render_now();
        let render_ns = start.elapsed().as_nanos();
        assert_eq!(
            rendered.response.status,
            bingsu_core::status::Status::OK_NONE
        );
        assert!(rendered.collection_reads > 0);
        if iteration == 0 {
            println!("D3_FRONT cold_read_render_ns=[{read_ns},{render_ns}]");
        } else {
            reads.push(read_ns);
            renders.push(render_ns);
        }
    }
    println!("D3_FRONT raw_read_ns={reads:?} raw_render_ns={renders:?}");
    distribution("D3 saved response read ns", &mut reads);
    distribution("D3 staged front render ns", &mut renders);
}

// 이것을 실패시키는 것: 마감 종료를 Protocol로 합치거나 마감 코드로 잘린/잘못된 프레임을 통과시키는 것.
#[test]
fn stage_deadline_exit_preserves_protocol_validation() {
    // run_peer spawns the peer, like the other callers that run in the
    // shared test process (see sys::test_inherited_fd_lock).
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    for (mode, expected, count) in [
        ("stage-deadline", EndReason::Deadline, 1),
        ("stage-failure", EndReason::Protocol, 1),
        ("deadline-truncated", EndReason::Protocol, 1),
        ("deadline-invalid", EndReason::Protocol, 1),
        ("deadline-before-ready", EndReason::Protocol, 0),
    ] {
        let (report, values) = run_peer(mode, true);
        assert_eq!(report.reason, expected, "{mode}");
        assert!(report.reaped, "{mode}");
        assert_eq!(values.len(), count, "{mode}");
        if let Some(value) = values.first() {
            assert_eq!(value.reason, expected, "{mode}");
        }
    }
}

struct WorkerDeadlineBreaker {
    root: PathBuf,
    runtime: File,
    clock: snapshot::Clock,
}
impl WorkerDeadlineBreaker {
    fn new(name: &str) -> Self {
        let root = peer().parent().unwrap().join(name);
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let runtime = File::open(&root).unwrap();
        Self {
            root,
            runtime,
            clock: commands::collector_supervisor::fixture_clock().unwrap(),
        }
    }
    fn begin(&self, sequence: u64, elapsed: u64) -> commands::collection_breaker::Decision {
        commands::collection_breaker::fixture_begin(
            &self.runtime,
            Some(b"0123456789abcdef0123456789abcdef"),
            Some(sequence),
            b"/repo",
            snapshot::Clock {
                now: self.clock.now + elapsed,
                ..self.clock
            },
        )
    }
    fn run(&self, sequence: u64, stage_a_complete: bool) {
        let commands::collection_breaker::Decision::Run(Some(ticket)) =
            self.begin(sequence, sequence)
        else {
            panic!("expected persisted admission for run {sequence}");
        };
        let mode = if stage_a_complete {
            "git-deadline-after-a"
        } else {
            "git-deadline-before-a"
        };
        let (report, _, _) = git_peer(mode, true);
        assert_eq!(report.reason, EndReason::Deadline, "{report:?}");
        // A supervisor timeout must not stand in for the peer's exit 75.
        assert!(report.reaped && !report.kill_requested, "{report:?}");
        assert_eq!(report.frames, if stage_a_complete { 4 } else { 2 });
        assert_eq!(report.progress.stage_a_complete, stage_a_complete);
        assert_eq!(report.progress.device, Some(9));
        let (progress, reason) = report.breaker_observation();
        ticket
            .finish(
                progress,
                reason,
                snapshot::Clock {
                    now: self.clock.now + sequence,
                    ..self.clock
                },
            )
            .unwrap();
    }
}
impl Drop for WorkerDeadlineBreaker {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

// 이것을 실패시키는 것: worker exit 75를 Protocol로 되돌리거나 A 완료 전 Deadline을 breaker 실패에서 제외하는 것.
#[test]
fn three_worker_deadlines_before_a_block_for_five_minutes() {
    use commands::collection_breaker::Decision;
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    let breaker = WorkerDeadlineBreaker::new("worker-deadline-block");
    for sequence in 1..=3 {
        breaker.run(sequence, false);
    }
    assert!(matches!(breaker.begin(4, 4), Decision::Blocked));
    let expiry = 3 + collection::breaker::BLOCK_NS;
    assert!(matches!(breaker.begin(4, expiry - 1), Decision::Blocked));
    assert!(matches!(breaker.begin(4, expiry), Decision::Run(Some(_))));
}

// 이것을 실패시키는 것: exit 75의 Deadline을 검증된 stage_a_complete보다 우선하여 실패 횟수 초기화를 건너뛰는 것.
#[test]
fn worker_deadline_after_a_resets_failure_count() {
    let _inherited_fds = commands::sys::test_inherited_fd_lock();
    let breaker = WorkerDeadlineBreaker::new("worker-deadline-reset");
    breaker.run(1, false);
    breaker.run(2, false);
    breaker.run(3, true);
    // Reset must clear both earlier failures, not just forgive this run.
    for sequence in 4..=6 {
        breaker.run(sequence, false);
    }
    assert!(matches!(
        breaker.begin(7, 7),
        commands::collection_breaker::Decision::Blocked
    ));
}
