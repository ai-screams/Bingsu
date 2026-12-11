use super::*;

// 이것을 실패시키는 것: store/lock/dirfd 생성·재열기·복제에서 CLOEXEC를 빼는 것.
#[test]
fn store_files_and_directory_streams_are_cloexec() {
    use std::os::fd::{AsFd, AsRawFd};
    let path = std::env::temp_dir().join(format!("bingsu-cloexec-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let search = open_dir_at_search_nofollow(None, path.as_os_str()).unwrap();
    let dir = open_dir_at_nofollow(search.as_fd(), std::ffi::OsStr::new(".")).unwrap();
    let name = std::ffi::OsStr::new("data");
    let created = create_file_at(dir.as_fd(), name, 0o600).unwrap();
    let read = open_data_at_nofollow(dir.as_fd(), name).unwrap();
    let append = open_append_at(dir.as_fd(), name).unwrap();
    let lock_name = std::ffi::OsStr::new("lock");
    let lock = open_lock_at(dir.as_fd(), lock_name).unwrap();
    let reopened_lock = open_lock_at(dir.as_fd(), lock_name).unwrap();
    let clone = read.try_clone().unwrap();
    let cursor = DirectoryCursor::open(dir.as_fd()).unwrap();
    let cloexec = |fd| {
        // SAFETY: every queried descriptor is owned by this test and live.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0, "fd {fd}");
    };
    for file in [
        &search,
        &dir,
        &created,
        &read,
        &append,
        &lock,
        &reopened_lock,
        &clone,
    ] {
        cloexec(file.as_raw_fd());
    }
    // SAFETY: cursor owns a live directory stream for the duration of the query.
    cloexec(unsafe { libc::dirfd(cursor.0) });
    drop(cursor);
    std::fs::remove_dir_all(path).unwrap();
}

// Without a folder only an absolute name may be opened; a relative one
// would otherwise resolve against the current directory.
// 이것을 실패시키는 것: `dir = None`의 상대 경로 가드를 빼는 것(AT_FDCWD로 cwd가 열린다).
#[test]
fn open_at_refuses_relative_name_without_folder() {
    let got = open_at(
        None,
        std::ffi::OsStr::new("."),
        SEARCH_ONLY | libc::O_DIRECTORY,
    );
    assert!(got.is_err());
}
