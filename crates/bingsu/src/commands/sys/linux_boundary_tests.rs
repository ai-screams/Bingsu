use super::*;

// 이것을 실패시키는 것: Linux ACL의 확장·없음·조회 실패를 같은 결과로 처리하는 것.
#[test]
fn posix_acl_errors_do_not_grant_trust() {
    for (n, errno, want) in [
        (12, 0, AclFacts::PosixExtended),
        (0, libc::EIO, AclFacts::None),
        (-1, libc::ENODATA, AclFacts::None),
        (-1, libc::ENOTSUP, AclFacts::None),
        (-1, libc::EACCES, AclFacts::Unknown),
        (-1, libc::EIO, AclFacts::Unknown),
    ] {
        // SAFETY: libc's errno slot is local to this test thread.
        unsafe { *errno_location() = errno };
        assert_eq!(posix_acl_answer(n), want, "n={n} errno={errno}");
    }
}

// file capability가 없다고 아는 것은 ENODATA·EOPNOTSUPP뿐이다. 이것을 실패시키는 것: 다른 errno(EIO,
// EACCES, 오래된 errno)를 없음으로 보는 것, 길이 0인 속성을 없음으로 보는 것, 길이가 있는데 errno만 보는 것.
#[test]
fn capability_errors_do_not_grant_trust() {
    for (n, errno, want) in [
        (20, None, false),
        (0, None, false),
        (20, Some(libc::ENODATA), false),
        (-1, Some(libc::ENODATA), true),
        (-1, Some(libc::EOPNOTSUPP), true),
        (-1, Some(libc::EACCES), false),
        (-1, Some(libc::EIO), false),
        (-1, None, false),
    ] {
        assert_eq!(capability_answer(n, errno), want, "n={n} errno={errno:?}");
    }
}

// 이것을 실패시키는 것: Linux f_type 마스크·로컬 판정 또는 실패 fd의 None을 없애는 것.
#[test]
fn linux_filesystem_identity_and_errors() {
    // SAFETY: initialized value used only as an input to the pure classifier.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    for (magic, want) in [(0xef53u64, true), (0x6969, false), (0xdead, false)] {
        st.f_type = magic as _;
        assert_eq!(f_type_is_local(&st), want);
        st.f_type = (magic | (1u64 << 32)) as _;
        assert_eq!(f_type_is_local(&st), want);
    }
    assert_eq!(fd_is_local(-1), None);
}
