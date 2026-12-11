use super::*;

fn fds(pid: libc::pid_t) -> Vec<i32> {
    let mut v: Vec<i32> = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_str().unwrap().parse().unwrap())
        .collect();
    v.sort_unstable();
    v
}

// GATE-CMD-FDS(감독 칸): 감독은 정확히 {0,1,2,3,4,5}이고 envp가 비어 있다. 도우미가 close-on-exec 없이
// 쥔 fd도 넘어가지 않는다. 이것을 실패시키는 것: spawn_with의 close_rest 훑기를 지우는 것.
#[test]
fn test_supervisor_gets_exactly_six_fds() {
    let _inherited_fds = super::super::sys::test_inherited_fd_lock();
    let mut raw = [0; 2];
    // SAFETY: writable storage; deliberately without O_CLOEXEC.
    assert_eq!(unsafe { libc::pipe(raw.as_mut_ptr()) }, 0);
    // Above every target number, so no dup2 hides them.
    let raw = raw.map(|fd| {
        // SAFETY: `fd` is open; F_DUPFD leaves the copy inheritable.
        let high = unsafe { libc::fcntl(fd, libc::F_DUPFD, 50) };
        // SAFETY: the low number is closed once.
        unsafe { libc::close(fd) };
        high
    });
    let (a, b) = pipe().unwrap();
    let (c, _d) = pipe().unwrap();
    let sleep = c"/bin/sleep";
    let args = [b"sleep".to_vec(), b"5".to_vec()];
    let mut child = spawn_supervisor(sleep, &args, &a, &b, &c, None, u64::MAX).unwrap();
    // The spawn is synchronous; give exec a moment to settle the table.
    std::thread::sleep(std::time::Duration::from_millis(50));
    let seen = fds(child.pid);
    let environ = std::fs::read(format!("/proc/{}/environ", child.pid)).unwrap();
    let _ = child.signal(libc::SIGKILL);
    while !child.reap().unwrap() {}
    for fd in raw {
        // SAFETY: closes the test's own pipe ends once.
        unsafe { libc::close(fd) };
    }
    assert_eq!(seen, [0, 1, 2, 3, 4, 5]);
    assert!(environ.is_empty());
}

// GATE-CMD-FDS(원자 경로): 세션 cgroup 부모가 있으면 정확히 {0..6}. 이것을 실패시키는 것:
// spawn_supervisor의 `dups.extend(cgroup…)`를 지우는 것({0..5}가 됨).
#[test]
fn test_supervisor_gets_seven_fds_on_the_atomic_path() {
    let _inherited_fds = super::super::sys::test_inherited_fd_lock();
    let (a, b) = pipe().unwrap();
    let (c, _d) = pipe().unwrap();
    let (parent, _e) = pipe().unwrap();
    let args = [b"sleep".to_vec(), b"5".to_vec()];
    let mut child =
        spawn_supervisor(c"/bin/sleep", &args, &a, &b, &c, Some(&parent), u64::MAX).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(50));
    let seen = fds(child.pid);
    let _ = child.signal(libc::SIGKILL);
    while !child.reap().unwrap() {}
    assert_eq!(seen, [0, 1, 2, 3, 4, 5, 6]);
}

fn sleeper(
    go: &dyn Fn() -> bool,
    cgroup: Option<std::os::fd::BorrowedFd<'_>>,
) -> io::Result<Spawned> {
    let args = [b"sleep".to_vec(), b"5".to_vec()];
    spawn(c"/bin/sleep", &args, b"input", u64::MAX, go, cgroup)
}

/// The clone3 path without a cgroup; `None` where clone3 is refused
/// (a default container's seccomp profile answers ENOSYS), except in the
/// privileged cell, where CI asserts these tests pass.
fn clone3_sleeper() -> Option<Spawned> {
    let args = [b"sleep".to_vec(), b"5".to_vec()];
    let (input_read, input_write) = pipe().unwrap();
    drop(input_write);
    let (stdout, stdout_write) = pipe().unwrap();
    let (status, status_write) = pipe().unwrap();
    match clone_into(
        c"/bin/sleep",
        &args,
        &[(&stdout_write, 1), (&status_write, 2), (&input_read, 3)],
        None,
        u64::MAX,
        &|| true,
    ) {
        Ok(child) => Some(Spawned {
            child,
            stdout,
            status,
        }),
        // In the privileged cell clone3 must work: a refusal there fails.
        Err(e)
            if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EPERM))
                && !super::super::command_cgroup::cell::privileged() =>
        {
            eprintln!("clone3 unavailable here: {e}");
            None
        }
        Err(e) => panic!("{e}"),
    }
}

fn end(mut s: Spawned) {
    let _ = s.child.signal(libc::SIGKILL);
    while !s.child.reap().unwrap() {}
}

// clone3 경로의 중계도 정확히 {0,1,2,3}, 빈 envp, 작업 폴더 "/". 호출 쪽에 close-on-exec 없는 fd가 열려
// 있어도(멀티스레드 시험 하네스, 다른 스레드의 fd) 넘어가지 않는다. 이것을 실패시키는 것: exec_child가 마지막
// 이동(fd 3)을 건너뛰는 것({0,1,2}가 됨), exec_child의 close_range를 지우는 것(아래 상속 fd가 넘어감),
// exec_child의 chdir을 지우는 것(시험 프로세스 폴더에서 시작).
#[test]
fn test_clone3_relay_gets_exactly_four_fds() {
    let _inherited_fds = super::super::sys::test_inherited_fd_lock();
    // An inheritable descriptor in the caller, as another thread may hold one.
    let (keep, _w) = pipe().unwrap();
    // SAFETY: `keep` is open; F_DUPFD leaves the copy inheritable.
    let open = unsafe { libc::fcntl(keep.as_raw_fd(), libc::F_DUPFD, 60) };
    assert!(open >= 60);
    // Owned at once: a panic below still closes it before the lock goes.
    // SAFETY: a fresh duplicate nothing else owns.
    let open = unsafe { std::os::fd::OwnedFd::from_raw_fd(open) };
    let spawned = clone3_sleeper();
    drop(open);
    let Some(s) = spawned else { return };
    std::thread::sleep(std::time::Duration::from_millis(50));
    let seen = fds(s.child.pid);
    let environ = std::fs::read(format!("/proc/{}/environ", s.child.pid)).unwrap();
    let cwd = std::fs::read_link(format!("/proc/{}/cwd", s.child.pid)).unwrap();
    end(s);
    assert_eq!(seen, [0, 1, 2, 3]);
    assert!(environ.is_empty());
    assert_eq!(cwd, std::path::Path::new("/"));
}

// exec 실패는 상태 파이프의 SPAWN_FAILED 1바이트(대상 실행으로 읽히지 않음). 이것을 실패시키는 것:
// spawn_failed의 write를 지우는 것(바이트 없는 EOF).
#[test]
fn test_clone3_exec_failure_is_reported() {
    let _inherited_fds = super::super::sys::test_inherited_fd_lock();
    let (input_read, _w) = pipe().unwrap();
    let (_stdout, stdout_write) = pipe().unwrap();
    let (status, status_write) = pipe().unwrap();
    let args = [b"missing".to_vec()];
    let child = match clone_into(
        c"/nonexistent/bingsu-missing",
        &args,
        &[(&stdout_write, 1), (&status_write, 2), (&input_read, 3)],
        None,
        u64::MAX,
        &|| true,
    ) {
        Ok(c) => c,
        Err(e)
            if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EPERM))
                && !super::super::command_cgroup::cell::privileged() =>
        {
            return;
        }
        Err(e) => panic!("{e}"),
    };
    drop(status_write);
    let mut child = child;
    while !child.reap().unwrap() {}
    let mut code = Vec::new();
    use std::io::Read;
    (&status).read_to_end(&mut code).unwrap();
    assert_eq!(code, [SPAWN_FAILED]);
    assert_eq!(child.exit_code(), Some(127));
}

// go()가 거짓이면 clone3을 부르지 않는다. 이것을 실패시키는 것: clone_into의 go() 검사를 지우는 것
// (Interrupted 대신 자식이 생김).
#[test]
fn test_clone3_waits_for_go() {
    let _inherited_fds = super::super::sys::test_inherited_fd_lock();
    let (input_read, _w) = pipe().unwrap();
    let (_o, stdout_write) = pipe().unwrap();
    let (_s, status_write) = pipe().unwrap();
    let args = [b"sleep".to_vec(), b"5".to_vec()];
    let r = clone_into(
        c"/bin/sleep",
        &args,
        &[(&stdout_write, 1), (&status_write, 2), (&input_read, 3)],
        None,
        u64::MAX,
        &|| false,
    );
    match r {
        Err(e) => assert_eq!(e.kind(), io::ErrorKind::Interrupted),
        Ok(mut c) => {
            let _ = c.signal(libc::SIGKILL);
            while !c.reap().unwrap() {}
            panic!("spawned without go");
        }
    }
}

// 원자 경로: 중계는 처음부터 그 cgroup 안에서 시작한다. 이것을 실패시키는 것: clone_into에서
// CLONE_INTO_CGROUP을 빼는 것(시험 프로세스의 cgroup에서 시작).
#[test]
#[ignore = "runs in the cgroup cells (BINGSU_CGROUP_CELL)"]
fn test_clone3_starts_inside_the_cgroup() {
    if !super::super::command_cgroup::cell::privileged() {
        return;
    }
    let _inherited_fds = super::super::sys::test_inherited_fd_lock();
    let (p, _dir) = super::super::command_cgroup::cell::parent("clone3");
    let unit = p.join("u0000000000000001");
    std::fs::create_dir(&unit).unwrap();
    let cg = std::fs::File::open(&unit).unwrap();
    use std::os::fd::AsFd;
    let s = sleeper(&|| true, Some(cg.as_fd())).unwrap();
    let line = std::fs::read_to_string(format!("/proc/{}/cgroup", s.child.pid)).unwrap();
    end(s);
    let rel = unit
        .strip_prefix("/sys/fs/cgroup")
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert_eq!(line.trim_end(), format!("0::/{rel}"));
    std::fs::remove_dir(&unit).unwrap();
    std::fs::remove_dir(&p).unwrap();
}
