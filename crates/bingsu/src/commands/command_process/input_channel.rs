use super::*;

fn mode(file: &File) -> libc::mode_t {
    // SAFETY: a zeroed stat is a valid out-parameter.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `file` is open and `st` is writable.
    assert_eq!(unsafe { libc::fstat(file.as_raw_fd(), &mut st) }, 0);
    st.st_mode & libc::S_IFMT
}

// 이것을 실패시키는 것: macOS에서 감독 통로(허가·결과)를 파이프로 두는 것(512바이트에 머문 파이프는 가득 차도
// poll이 쓰기 가능이라 해 쓰는 쪽이 마감까지 CPU를 다 씀), Linux에서 소켓으로 바꾸는 것(seccomp 표와 strace
// 게이트가 보는 Linux 동작이 바뀜), 양쪽 끝의 close-on-exec를 빼는 것.
#[test]
fn the_supervisor_channel_is_a_socket_on_macos_and_a_pipe_elsewhere() {
    let (read, write) = channel().unwrap();
    let want = if cfg!(target_os = "macos") {
        libc::S_IFSOCK
    } else {
        libc::S_IFIFO
    };
    assert_eq!((mode(&read), mode(&write)), (want, want));
    for f in [&read, &write] {
        // SAFETY: a flag query on an open descriptor.
        let flags = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
    }
}

/// What one end sees when the other closes: (poll revents for the
/// reader, the reads, the writer's poll revents and write error).
fn closing(make: fn() -> io::Result<(File, File)>, data: bool) -> (i16, Vec<isize>, i16, i32) {
    let (read, write) = make().unwrap();
    if data {
        // SAFETY: three readable bytes into an empty channel.
        let n = unsafe { libc::write(write.as_raw_fd(), b"abc".as_ptr().cast(), 3) };
        assert_eq!(n, 3);
    }
    drop(write);
    let mut p = [libc::pollfd {
        fd: read.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }];
    // SAFETY: one valid pollfd.
    assert_eq!(unsafe { libc::poll(p.as_mut_ptr(), 1, 1_000) }, 1);
    let mut buf = [0u8; 16];
    let reads = (0..2)
        .map(|_| {
            // SAFETY: `buf` is writable for its length.
            unsafe { libc::read(read.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) }
        })
        .collect();
    let (read2, write2) = make().unwrap();
    drop(read2);
    let mut q = [libc::pollfd {
        fd: write2.as_raw_fd(),
        events: libc::POLLOUT,
        revents: 0,
    }];
    // SAFETY: one valid pollfd.
    assert_eq!(unsafe { libc::poll(q.as_mut_ptr(), 1, 1_000) }, 1);
    // SAFETY: one readable byte; SIGPIPE is ignored by the Rust runtime.
    let n = unsafe { libc::write(write2.as_raw_fd(), b"x".as_ptr().cast(), 1) };
    assert_eq!(n, -1);
    let errno = io::Error::last_os_error().raw_os_error().unwrap();
    (p[0].revents, reads, q[0].revents, errno)
}

// 감독은 허가 통로의 끝(EOF)을 "도우미가 죽음"으로, 도우미는 결과 통로의 끝을 "감독이 끝남"으로 읽는다. 소켓이
// 닫히는 모습은 파이프와 같아야 한다: 읽는 쪽은 POLLIN·POLLHUP와 남은 바이트 뒤 0, 쓰는 쪽은 POLLHUP와 EPIPE.
// 이것을 실패시키는 것: 통로를 datagram 소켓으로 만드는 것(닫혀도 read가 0을 주지 않음), 닫는 쪽을 shutdown만
// 하는 것.
#[test]
fn a_closed_channel_end_reads_as_a_closed_pipe() {
    // No other test's child may inherit an end before close-on-exec is
    // set (macOS sets it after socketpair): a copy keeps the end open.
    let _inherited_fds = crate::commands::sys::test_inherited_fd_lock();
    for data in [false, true] {
        let got = closing(channel, data);
        assert_eq!(got, closing(pipe, data), "{data}");
        let reads: &[isize] = if data { &[3, 0] } else { &[0, 0] };
        assert_eq!(got.1, reads);
        assert_ne!(got.0 & (libc::POLLIN | libc::POLLHUP), 0);
        assert_eq!(got.3, libc::EPIPE);
    }
}

// 이것을 실패시키는 것: macOS에서 입력 통로를 pipe로 두는 것(파이프가 512 B로 줄면 작은 입력도 못 씀), Linux에서
// 소켓으로 바꾸는 것(seccomp 표와 Linux의 동작이 바뀜), 양쪽 끝의 close-on-exec를 빼는 것(다른 relay가 쓰기 끝을
// 물려받아 EOF가 오지 않음).
#[test]
fn the_input_channel_is_a_socket_on_macos_and_a_pipe_elsewhere() {
    let (read, write) = input_ends().unwrap();
    let want = if cfg!(target_os = "macos") {
        libc::S_IFSOCK
    } else {
        libc::S_IFIFO
    };
    assert_eq!((mode(&read), mode(&write)), (want, want));
    for f in [&read, &write] {
        // SAFETY: a flag query on an open descriptor.
        let flags = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
    }
}

// 이것을 실패시키는 것: macOS에서 SO_SNDBUF를 올리지 않는 것(이 시험이 도는 어떤 환경에서도 보내는 쪽 버퍼가
// 작으면 가장 큰 입력이 한 번에 안 들어감), 버퍼를 가장 큰 입력보다 작게 두는 것.
#[cfg(target_os = "macos")]
#[test]
fn the_input_socket_sends_the_largest_input_in_one_buffer() {
    let (_read, write) = input_ends().unwrap();
    let mut size: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `size` and `len` are writable and `len` is its size.
    let rc = unsafe {
        libc::getsockopt(
            write.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&mut size as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    assert_eq!(rc, 0);
    assert!(
        usize::try_from(size).unwrap() >= bingsu_core::handoff::RELAY_INPUT_MAX,
        "{size}"
    );
}

// 이것을 실패시키는 것: 가장 큰 입력(RELAY_INPUT_MAX)이 비어 있는 입력 통로에 한 번에 안 들어가는 것. 파이프가
// 512 B로 줄어든 macOS에서는 pipe를 쓰면 실패한다.
#[test]
fn the_largest_input_fits_one_write_into_the_empty_channel() {
    let (_read, write) = input_ends().unwrap();
    super::super::collector_process::nonblocking(&write).unwrap();
    let input = vec![b'x'; bingsu_core::handoff::RELAY_INPUT_MAX];
    // SAFETY: `input` is readable for its length.
    let n = unsafe { libc::write(write.as_raw_fd(), input.as_ptr().cast(), input.len()) };
    assert_eq!(usize::try_from(n).ok(), Some(input.len()), "{n}");
}

// A relay stand-in reads the input to the end; the supervisor wrote it all and closed.
// 이것을 실패시키는 것: 큰 입력이 중계(`wc -c <&3`)에 온전히 도착하지 않는 것, 쓰기 끝을 닫지 않아 EOF가 오지 않는 것
// (10 s 상한에서 실패).
#[test]
fn a_relay_reads_a_largest_input_to_end_of_file() {
    let _inherited_fds = crate::commands::sys::test_inherited_fd_lock();
    use std::io::Read as _;
    use std::time::{Duration, Instant};
    let input = vec![b'x'; bingsu_core::handoff::RELAY_INPUT_MAX];
    let args: Vec<Vec<u8>> = ["sh", "-c", "wc -c <&3"]
        .iter()
        .map(|a| a.as_bytes().to_vec())
        .collect();
    let mut s = spawn(c"/bin/sh", &args, &input, u64::MAX, &|| true, None).unwrap();
    let end = Instant::now() + Duration::from_secs(10);
    while !s.child.reap().unwrap() {
        assert!(Instant::now() < end, "the relay never saw end of input");
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut out = String::new();
    s.stdout.read_to_string(&mut out).unwrap();
    assert_eq!(out.trim(), input.len().to_string());
}
