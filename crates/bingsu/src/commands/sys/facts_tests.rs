use super::*;
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

// 이것을 실패시키는 것: 열린 fd의 정체·소유자·그룹·mode·소유권 집행·ACL을 다른 값으로 보고하는 것.
#[test]
fn descriptor_facts_match_the_open_entry() {
    let path = std::env::temp_dir().join(format!("bingsu-r2-facts-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o750)).unwrap();
    let dir = open_dir_at_search_nofollow(None, path.as_os_str()).unwrap();
    let md = dir.metadata().unwrap();
    let got = fd_facts(dir.as_fd()).unwrap();
    assert_eq!((got.dev, got.ino), (md.dev(), md.ino()));
    assert_eq!(
        (got.uid, got.gid, got.mode),
        (md.uid(), md.gid(), md.mode())
    );
    assert_eq!(got.ownership, Some(true));
    assert_eq!(got.acl, AclFacts::None);
    std::fs::remove_dir(&path).unwrap();
}

// 이것을 실패시키는 것: 경로에서만 ACL을 읽고 열린 search fd의 쓰기 ACL을 빠뜨리는 것.
#[cfg(target_os = "macos")]
#[test]
fn descriptor_acl_reports_write_permission() {
    let _inherited_fds = crate::commands::sys::test_inherited_fd_lock();
    let path = std::env::temp_dir().join(format!("bingsu-r2-acl-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let dir = open_dir_at_search_nofollow(None, path.as_os_str()).unwrap();
    assert!(
        std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow write"])
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(fd_facts(dir.as_fd()).unwrap().acl, AclFacts::AllowsWrite);
    assert_eq!(acl_facts(&path), AclFacts::AllowsWrite);
    std::fs::remove_dir(&path).unwrap();
}
