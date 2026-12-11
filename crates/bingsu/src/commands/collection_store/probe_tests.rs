use super::*;
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::PathBuf,
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "b2-helper-probe-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
    fn fd(&self) -> File {
        File::open(&self.0).unwrap()
    }
    fn namespace(&self) -> PathBuf {
        self.0.join("collector-probes-v1")
    }
    fn root(&self) -> PathBuf {
        self.namespace().join("open-flags/root")
    }
    fn retired(&self) -> Vec<PathBuf> {
        fs::read_dir(self.namespace())
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.file_name().unwrap() != "open-flags")
            .collect()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// 이것을 실패시키는 것: 검증된 fixture 재사용 대신 매번 교체하거나 불안전 부모를 허용하는 것.
#[test]
fn probe_fixture_is_private_bounded_and_reusable() {
    let f = Fixture::new();
    let first = prepare_collector_probe(&f.fd()).unwrap();
    let second = prepare_collector_probe(&f.fd()).unwrap();
    assert_eq!(
        first.metadata().unwrap().ino(),
        second.metadata().unwrap().ino()
    );
    let bytes: u64 = [
        "value",
        "dir/file",
        "hard",
        "hard2",
        "dir/inner",
        "dir/up",
        "linkdir",
        "absolute",
        "escape",
    ]
    .into_iter()
    .map(|p| fs::symlink_metadata(f.root().join(p)).unwrap().len())
    .sum();
    assert!(bytes <= 4096);
    assert!(!f.0.join("contexts-v2").exists());
    fs::set_permissions(f.namespace(), fs::Permissions::from_mode(0o777)).unwrap();
    assert!(prepare_collector_probe(&f.fd()).is_err());
    fs::set_permissions(f.namespace(), fs::Permissions::from_mode(0o700)).unwrap();
}

// 이것을 실패시키는 것: 쓰기/검증 실패 전에 최종 이름을 게시하거나 실패한 staging을 회수하지 않는 것.
#[test]
fn interrupted_probe_creation_recovers_on_next_call() {
    for fail_at in 0..3 {
        let f = Fixture::new();
        let mut count = 0;
        let mut write = |fd, bytes: &[u8]| {
            let current = count;
            count += 1;
            if current == fail_at {
                sys::WriteOutcome::Failed
            } else {
                sys::write_fd(fd, bytes)
            }
        };
        assert!(collector_probe::prepare(&f.fd(), &mut write, &mut |_| {}).is_err());
        assert!(!f.namespace().join("open-flags").exists());
        assert!(f.retired().is_empty());
        let recovered = prepare_collector_probe(&f.fd()).unwrap();
        assert_eq!(fs::read(f.root().join("value")).unwrap(), b"inside");
        assert_eq!(
            recovered.metadata().unwrap().ino(),
            fs::metadata(f.root()).unwrap().ino()
        );
    }
    let f = Fixture::new();
    // Even a writer reporting success must pass the same sentinel check
    // as a reused final fixture before the final name becomes visible.
    assert!(
        collector_probe::prepare(&f.fd(), &mut |_, _| sys::WriteOutcome::Done, &mut |_| {},)
            .is_err()
    );
    assert!(!f.namespace().join("open-flags").exists());
    prepare_collector_probe(&f.fd()).unwrap();
}

// 이것을 실패시키는 것: 경쟁 게시자가 승자의 inode를 덮어쓰거나 패자의 staging을 남기는 것.
#[test]
fn racing_probe_publisher_preserves_winner_and_removes_own_stage() {
    let f = Fixture::new();
    let mut winner = None;
    // Deterministically pause A after verification; B sees A's locked stage,
    // builds independently and publishes first. A must lose RENAME_EXCL.
    let root = collector_probe::prepare(&f.fd(), &mut sys::write_fd, &mut |event| {
        if event == "before_publish" {
            assert_eq!(f.retired().len(), 1);
            winner = Some(std::thread::scope(|scope| {
                scope
                    .spawn(|| prepare_collector_probe(&f.fd()).unwrap())
                    .join()
                    .unwrap()
            }));
            assert_eq!(f.retired().len(), 1, "B must not reclaim A's live stage");
        }
    })
    .unwrap();
    assert_eq!(
        root.metadata().unwrap().ino(),
        winner.unwrap().metadata().unwrap().ino()
    );
    assert!(f.retired().is_empty());
}

// 이것을 실패시키는 것: 변조된 최종 namespace를 신뢰하거나 그 자리에서 sentinel을 고치는 것.
#[test]
fn tampered_probe_is_moved_aside_and_reclaimed() {
    let f = Fixture::new();
    let fd = f.fd();
    for tamper in 0..4 {
        let old_root = prepare_collector_probe(&fd).unwrap();
        match tamper {
            0 => fs::write(f.root().join("value"), b"spoof!").unwrap(),
            1 => {
                fs::remove_file(f.root().join("dir/inner")).unwrap();
                symlink("../hard", f.root().join("dir/inner")).unwrap();
            }
            2 => fs::set_permissions(
                f.root().parent().unwrap(),
                fs::Permissions::from_mode(0o777),
            )
            .unwrap(),
            _ => {
                fs::remove_file(f.root().join("value")).unwrap();
                symlink("hard", f.root().join("value")).unwrap();
            }
        }
        let old_inode = old_root.metadata().unwrap().ino();
        let mut quarantined = false;
        let fresh = collector_probe::prepare(&fd, &mut sys::write_fd, &mut |event| {
            if event == "quarantined" {
                quarantined = true;
                assert!(!f.namespace().join("open-flags").exists());
                let aside = f.retired();
                assert_eq!(aside.len(), 1);
                assert_eq!(
                    fs::metadata(aside[0].join("root")).unwrap().ino(),
                    old_inode
                );
                if tamper == 0 {
                    assert_eq!(fs::read(aside[0].join("root/value")).unwrap(), b"spoof!");
                }
            }
        })
        .unwrap();
        assert!(quarantined);
        assert_ne!(fresh.metadata().unwrap().ino(), old_inode);
        assert_eq!(fs::read(f.root().join("value")).unwrap(), b"inside");
        assert_eq!(f.retired().len(), 1);
        prepare_collector_probe(&fd).unwrap();
        assert!(f.retired().is_empty());
    }
}

// 이것을 실패시키는 것: 죽은 helper의 staging을 회수하지 않거나 격리 항목 상한을 무시하는 것.
#[test]
fn abandoned_stages_are_reclaimed_and_asides_are_bounded() {
    let f = Fixture::new();
    prepare_collector_probe(&f.fd()).unwrap();
    // On-disk state of a helper killed after create_file_at, before write.
    let stale = f.namespace().join(".stage-killed");
    fs::create_dir(&stale).unwrap();
    fs::create_dir(stale.join("root")).unwrap();
    fs::write(stale.join("root/value"), []).unwrap();
    let canary = f.0.join("canary");
    fs::create_dir(&canary).unwrap();
    fs::write(canary.join("value"), b"untouched").unwrap();
    symlink(&canary, stale.join("root/escape")).unwrap();
    prepare_collector_probe(&f.fd()).unwrap();
    assert!(!stale.exists());
    assert_eq!(fs::read(canary.join("value")).unwrap(), b"untouched");
    // Unreclaimable (over-depth) asides keep their slots.
    for i in 0..collector_probe::MAX_RETIRED {
        fs::create_dir_all(f.namespace().join(format!(".aside-{i}/a/b/c/d"))).unwrap();
    }
    fs::write(f.root().join("value"), b"spoof!").unwrap();
    assert!(matches!(
        prepare_collector_probe(&f.fd()),
        Err(StoreError::Busy)
    ));
    assert_eq!(f.retired().len(), collector_probe::MAX_RETIRED);
    assert_eq!(fs::read(f.root().join("value")).unwrap(), b"spoof!");
    fs::remove_dir_all(f.namespace().join(".aside-0")).unwrap();
    fs::remove_dir_all(f.namespace().join(".aside-1")).unwrap();
    prepare_collector_probe(&f.fd()).unwrap();
    assert_eq!(f.retired().len(), collector_probe::MAX_RETIRED - 1);
}
