use super::*;

// 이것을 실패시키는 것: MNT_LOCAL 비트를 보지 않는 것(네트워크 FS를 로컬로 봄).
#[test]
fn mnt_local_bit_decides() {
    assert!(!flags_are_local(0));
    assert!(!flags_are_local(0x1));
    assert!(flags_are_local(libc::MNT_LOCAL as u32 | 0x1));
    assert_eq!(fs_is_local(std::path::Path::new("/")), Some(true));
}

// `everyone` (gid 12) lists no members and is nobody's primary group;
// the system computes its members (nobody, daemon, ...). Called with the
// gid of a real group-writable folder.
// 이것을 실패시키는 것: 시스템 판정(mbr_check_membership)을 빼고 gr_mem·기본 gid만 보는 것,
// gr_mem 배열을 정렬된 포인터로 읽는 것(debug에서 misaligned 패닉).
#[test]
fn computed_group_everyone_has_others() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let d = std::env::temp_dir().join(format!("bingsu-everyone-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::os::unix::fs::chown(&d, None, Some(12)).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o775)).unwrap();
    let gid = std::fs::metadata(&d).unwrap().gid();
    let me = passwd_entry(current_uid()).unwrap().name;
    let mut groups = crate::commands::group_policy::SystemGroups::new(&me);
    assert_eq!(groups.gid(gid), bingsu_core::fs_trust::Group::HasOthers);
    let users = local_users();
    // Exact repeats from getpwent are dropped: on this Mac every account
    // comes twice, and every kept entry differs in name or primary gid.
    // 이것을 실패시키는 것: 열거 결과의 중복을 없애지 않는 것(질의가 두 배).
    let users = users.unwrap();
    let mut keys: Vec<_> = users.iter().map(|u| (u.name.clone(), u.gid)).collect();
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), users.len());
    std::fs::remove_dir_all(&d).unwrap();
}
