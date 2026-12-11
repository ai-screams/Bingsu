use super::*;

/// A file of exactly this size reads `FAULT_AFTER` bytes, then fails (EIO).
const FAULT_SIZE: u64 = 240 * 1024 + 1;
const FAULT_AFTER: usize = 240 * 1024;
thread_local! {
    static FAULTY_READS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

pub(super) fn faulty_read(
    file: &mut std::fs::File,
    limit: u64,
    bytes: &mut Vec<u8>,
) -> Option<std::io::Result<usize>> {
    if file.metadata().ok()?.len() != FAULT_SIZE {
        return None;
    }
    FAULTY_READS.with(|n| n.set(n.get() + 1));
    let want = FAULT_AFTER.min(usize::try_from(limit).unwrap_or(usize::MAX));
    let before = bytes.len();
    bytes.resize(before + want, 0);
    if let Err(e) = file.read_exact(&mut bytes[before..]) {
        return Some(Err(e));
    }
    Some(Err(std::io::Error::from_raw_os_error(libc::EIO)))
}

// R 거부는 걸쇠와 별개로 세션을 미완료로 둔다. 걸쇠를 끈 계수기로 거부 뒤의 후보가 통과하게 해도, 뿌리
// 후보 거부와 extends 항목 거부 각각이 Incomplete로 끝난다.
// 이것을 실패시키는 것: 두 R 거부 경로에서 `self.complete = false`를 빼는 것(걸쇠만 믿게 됨).
#[test]
fn r_refusals_leave_the_session_incomplete_without_the_latch() {
    use crate::commands::io_meter::{AXIS_CAPS, AxisCaps, TestCaps};
    let mut seen = Vec::new();
    for (case, r, text) in [
        ("root candidate", 1, "icons = \"ascii\"\n"),
        (
            "extends entry",
            3,
            "extends = [\"$A\", \"$B\"]\nicons = \"ascii\"\n",
        ),
    ] {
        let fx = Fx::new(&format!("unlatched-r-{r}"));
        fx.put(&fx.root.join("config.toml"), text);
        let _caps = TestCaps::unlatched(AxisCaps { r, ..AXIS_CAPS });
        let (g, l) = fx.read(None);
        seen.push((case, l.verified(&g.files, g.succeeded)));
    }
    assert_eq!(
        seen,
        [
            ("root candidate", Verified::Incomplete),
            ("extends entry", Verified::Incomplete)
        ]
    );
}

// 앞부분을 읽고 오류로 끝나는 읽기도 읽은 바이트를 B에 센다. 240 KiB를 읽고 EIO인 shape-only 참조 10개는
// 2 MiB에 닿는 9번째에서 걸쇠가 걸리고, 10번째는 열지 않는다.
// 이것을 실패시키는 것: read_to_end가 성공할 때만 B를 세는 것(10개 모두 읽고 B는 config.toml 몫만 남음).
#[test]
fn failing_reads_still_count_their_bytes() {
    let fx = Fx::new("failing-reads");
    let refs: Vec<String> = (0..10)
        .map(|i| {
            let p = fx.home.join(format!("t{i}.toml"));
            fx.put(&p, &"#".repeat(FAULT_SIZE as usize));
            format!("{:?}", p.display().to_string())
        })
        .collect();
    fx.put(
        &fx.root.join("config.toml"),
        &format!("extends = [{}]\n", refs.join(", ")),
    );
    FAULTY_READS.with(|n| n.set(0));
    let (r, l) = fx.read(None);
    let attempts = FAULTY_READS.with(std::cell::Cell::get);
    let used = l.io_used()[HelperAxis::B as usize];
    assert_eq!(attempts, 9);
    assert!(used <= crate::commands::io_meter::AXIS_CAPS.b, "{used}");
    assert_eq!(l.verified(&r.files, r.succeeded), Verified::Incomplete);
}
use bingsu_core::config::source::{Found, load};
use bingsu_core::diag::{Diagnostic, SourceId};

// Tests exercise S3a graph loading only. S3b must separately verify
// compiled execution units and pass its actual snapshot outcome.
struct GraphResult {
    files: Vec<Found>,
    order: Vec<SourceId>,
    diagnostics: Vec<Diagnostic>,
    succeeded: bool,
}

fn read_graph(roots: Vec<Root>, loader: &mut Loader) -> GraphResult {
    match load(roots, loader, [0, 3, 0]) {
        Ok(r) => GraphResult {
            files: r.files,
            order: r.order,
            diagnostics: r.warnings,
            succeeded: true,
        },
        Err(mut e) => {
            e.errors.extend(e.warnings);
            GraphResult {
                files: e.files,
                order: Vec::new(),
                diagnostics: e.errors,
                succeeded: false,
            }
        }
    }
}
use bingsu_core::config::source::Status;
use bingsu_core::diag_codes as codes;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

struct Fx {
    base: PathBuf,
    root: PathBuf,
    home: PathBuf,
}

impl Fx {
    fn new(tag: &str) -> Self {
        let d = std::env::temp_dir().join(format!("bingsu-cl-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let base = std::fs::canonicalize(&d).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let root = base.join("config");
        let home = base.join("home");
        std::fs::create_dir_all(root.join("conf.d")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        Self { base, root, home }
    }

    fn put(&self, p: &Path, text: &str) -> PathBuf {
        std::fs::write(p, text).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
        p.to_path_buf()
    }

    fn loader(&self, record: Option<Record>) -> Loader {
        let me = sys::current_uid();
        let mut loader = Loader::new(Places {
            config_root: crate::commands::init::roots::ConfigRootPin::check(
                &self.root,
                me,
                &mut SystemGroups::new(&sys::passwd_entry(me).unwrap().name),
            )
            .unwrap(),
            home: self.home.clone(),
            me,
            user: sys::passwd_entry(me).unwrap().name,
        });
        loader.record = record;
        loader
    }

    /// The root at 0775 with group members the system could not
    /// confirm: init keeps it as a shape-only root.
    /// Group members unknown for the root folder only.
    fn root_unknown(&self) -> UnknownAt {
        let md = std::fs::metadata(&self.root).unwrap();
        UnknownAt(md.dev(), md.ino())
    }

    fn shape_only_loader(&self, record: Option<Record>) -> Loader {
        std::fs::set_permissions(&self.root, std::fs::Permissions::from_mode(0o775)).unwrap();
        let me = sys::current_uid();
        let pin = crate::commands::init::roots::ConfigRootPin::check(
            &self.root,
            me,
            &mut self.root_unknown(),
        )
        .unwrap();
        assert!(pin.shape_only);
        let mut loader = Loader::new(Places {
            config_root: pin,
            home: self.home.clone(),
            me,
            user: sys::passwd_entry(me).unwrap().name,
        });
        loader.record = record;
        loader.groups = Some(std::cell::RefCell::new(Box::new(self.root_unknown())));
        loader
    }

    fn read(&self, record: Option<Record>) -> (GraphResult, Loader) {
        let mut l = self.loader(record);
        let roots = l.roots(b"");
        let r = read_graph(roots, &mut l);
        (r, l)
    }
}

struct UnknownAt(u64, u64);
impl GroupOracle for UnknownAt {
    fn group_write(&mut self, at: &bingsu_core::fs_trust::Facts) -> bingsu_core::fs_trust::Group {
        if (at.dev, at.ino) == (self.0, self.1) {
            bingsu_core::fs_trust::Group::Unknown
        } else {
            bingsu_core::fs_trust::Group::HasOthers
        }
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn trust_of(r: &GraphResult, end: &str) -> Option<(Trust, Status)> {
    r.files
        .iter()
        .find(|f| f.opened.display.ends_with(end.as_bytes()))
        .map(|f| (f.trust, f.status))
}

fn codes_of(r: &GraphResult) -> Vec<bingsu_core::diag::DiagCode> {
    r.diagnostics.iter().map(|d| d.code).collect()
}

const CMD: &str = "[segment.\"custom/k\"]\nkind = \"command\"\ncommand = [\"k\"]\n[layout.line1]\nleft = [\"custom/k\", \"dir\"]\n";

// 합치는 순서와 신뢰: 내장 → config.toml → conf.d 이름순 → config.local.toml, 뿌리 아래 안전한 파일은 Executable,
// 남이 쓸 수 있으면 Unsafe(그 명령은 실행 안 함), 뿌리 밖 extends는 ShapeOnly.
// 이것을 실패시키는 것: conf.d 순서를 바꾸는 것, 안전 검사를 빼거나 뿌리 밖 파일에 실행 신뢰를 주는 것.
#[test]
fn roots_in_order_with_their_trust() {
    let fx = Fx::new("order");
    fx.put(
        &fx.root.join("config.toml"),
        "extends = [\"~/theme.toml\"]\n",
    );
    fx.put(&fx.root.join("conf.d/b.toml"), "");
    fx.put(&fx.root.join("conf.d/a.toml"), CMD);
    fx.put(&fx.root.join("conf.d/.hidden.toml"), "");
    fx.put(&fx.root.join("config.local.toml"), "");
    fx.put(&fx.home.join("theme.toml"), "[colors]\nmode = \"dark\"\n");
    let (r, l) = fx.read(None);
    let order: Vec<String> = r
        .order
        .iter()
        .map(|id| String::from_utf8_lossy(&r.files[id.0 as usize].opened.display).into_owned())
        .collect();
    let tails: Vec<&str> = order
        .iter()
        .map(|p| p.rsplit('/').next().unwrap())
        .collect();
    assert_eq!(
        tails,
        [
            "(built-in)",
            "theme.toml",
            "config.toml",
            "a.toml",
            "b.toml",
            "config.local.toml"
        ]
    );
    assert_eq!(
        trust_of(&r, "theme.toml"),
        Some((Trust::ShapeOnly, Status::Applied))
    );
    assert_eq!(
        trust_of(&r, "a.toml"),
        Some((Trust::Executable, Status::Applied))
    );
    assert!(l.untrusted.is_empty());
    // The same file writable by others: kept, named, not run.
    std::fs::set_permissions(
        fx.root.join("conf.d/a.toml"),
        std::fs::Permissions::from_mode(0o646),
    )
    .unwrap();
    let (r, l) = fx.read(None);
    assert_eq!(
        trust_of(&r, "a.toml"),
        Some((Trust::Unsafe, Status::Applied))
    );
    assert!(matches!(l.untrusted[0].2, Untrusted::Unsafe(Refusal::Last)));
}

fn applied_names(r: &GraphResult) -> Vec<String> {
    r.order
        .iter()
        .map(|id| {
            let shown =
                String::from_utf8_lossy(&r.files[id.0 as usize].opened.display).into_owned();
            shown.rsplit('/').next().unwrap().to_owned()
        })
        .collect()
}

// JSON 설정은 TOML과 같은 자리에서 같은 신뢰로 읽힌다: config.json, conf.d의 `.json`(이름순으로 `.toml`과 섞임),
// config.local.json. 이것을 실패시키는 것: conf.d에서 `.json`을 빼는 것, 뿌리 이름에 config.json을 넣지 않는
// 것, JSON 파일을 TOML로 읽는 것(그 명령이 E101로 실패), 섞인 conf.d를 형식별로 따로 정렬하는 것.
#[test]
fn json_files_take_the_toml_places() {
    let fx = Fx::new("json-places");
    fx.put(
        &fx.root.join("config.json"),
        "{\"colors\": {\"mode\": \"dark\"}}",
    );
    fx.put(&fx.root.join("conf.d/b.toml"), "");
    fx.put(
            &fx.root.join("conf.d/a.json"),
            "{\"segment\": {\"custom/k\": {\"kind\": \"command\", \"command\": [\"k\"]}}, \"layout\": {\"line1\": {\"left\": [\"custom/k\", \"dir\"]}}}",
        );
    fx.put(&fx.root.join("conf.d/c.json"), "{}");
    fx.put(&fx.root.join("config.local.json"), "{}");
    let (r, l) = fx.read(None);
    assert!(r.succeeded, "{:?}", r.diagnostics);
    assert_eq!(
        applied_names(&r),
        [
            "(built-in)",
            "config.json",
            "a.json",
            "b.toml",
            "c.json",
            "config.local.json"
        ]
    );
    assert_eq!(
        trust_of(&r, "a.json"),
        Some((Trust::Executable, Status::Applied))
    );
    assert!(l.untrusted.is_empty());
    assert!(
        !codes_of(&r).contains(&codes::TOML_SYNTAX),
        "{:?}",
        r.diagnostics
    );
}

// YAML 설정은 conf.d의 `.yaml`·`.yml`(이름순으로 다른 형식과 섞임)과 extends로만 읽는다. 뿌리 이름
// config.yaml·config.local.yaml은 읽지 않으므로 helper의 파일 확인도 늘지 않는다. 이것을 실패시키는 것: conf.d에서
// `.yaml`이나 `.yml`을 빼는 것, YAML 파일을 TOML로 읽는 것(E101), 읽는 쪽에 YAML 파서를 주지 않는 것(E107),
// 뿌리 config.yaml을 읽는 것.
#[test]
fn yaml_files_are_read_from_conf_d_and_extends_only() {
    let fx = Fx::new("yaml-places");
    fx.put(&fx.root.join("config.yaml"), "colors: {mode: light}\n");
    fx.put(
        &fx.root.join("config.local.yaml"),
        "colors: {mode: light}\n",
    );
    fx.put(&fx.root.join("conf.d/b.toml"), "");
    fx.put(
            &fx.root.join("conf.d/a.yaml"),
            "segment:\n  custom/k: {kind: command, command: [k]}\nlayout:\n  line1:\n    left: [custom/k, dir]\nextends: [shared.yml]\n",
        );
    fx.put(
        &fx.root.join("conf.d/shared.yml"),
        "colors:\n  mode: dark\n",
    );
    fx.put(&fx.root.join("conf.d/c.yml"), "# nothing yet\n");
    let (r, l) = fx.read(None);
    assert!(r.succeeded, "{:?}", r.diagnostics);
    assert_eq!(
        applied_names(&r),
        ["(built-in)", "shared.yml", "a.yaml", "b.toml", "c.yml"]
    );
    assert_eq!(
        trust_of(&r, "a.yaml"),
        Some((Trust::Executable, Status::Applied))
    );
    assert!(l.untrusted.is_empty());
    assert!(codes_of(&r).is_empty(), "{:?}", r.diagnostics);
}

// 한 자리에 두 형식이 함께 있으면 어느 것도 읽지 않고 읽기 전체가 실패한다(E308). 이것을 실패시키는 것: 둘 중
// 하나를 골라 읽는 것, 지역 자리(config.local)를 검사하지 않는 것, 공존 오류를 자리·파일의 신뢰로 낮추는 것
// (남이 쓸 수 있는 두 파일이면 경고로 내려감).
#[test]
fn two_formats_in_one_place_read_neither() {
    // Both files writable by others too: unsafe files must not turn the
    // conflict into a warning.
    for (toml, json, mode) in [
        ("config.toml", "config.json", 0o644),
        ("config.local.toml", "config.local.json", 0o644),
        ("config.toml", "config.json", 0o646),
    ] {
        let fx = Fx::new("two-formats");
        fx.put(&fx.root.join(toml), "[colors]\nmode = \"dark\"\n");
        fx.put(&fx.root.join(json), "{}");
        for name in [toml, json] {
            std::fs::set_permissions(fx.root.join(name), std::fs::Permissions::from_mode(mode))
                .unwrap();
        }
        let (r, _) = fx.read(None);
        assert!(!r.succeeded, "{toml}");
        let d = r
            .diagnostics
            .iter()
            .find(|d| d.code == codes::TWO_FORMATS)
            .unwrap_or_else(|| panic!("{toml}: {:?}", r.diagnostics));
        let arg = |k: &str| {
            d.args
                .iter()
                .find(|a| a.name == k)
                .map(|a| a.value.clone())
                .unwrap()
        };
        assert!(
            arg("path").ends_with(json) && arg("other").ends_with(toml),
            "{d:?}"
        );
        assert!(!applied_names(&r).iter().any(|n| n == toml || n == json));
    }
}

// 이것을 실패시키는 것: 네 경우의 답을 바꾸는 것, 첫 이름이 있을 때 둘째 이름을 보지 않는 것(helper가
// 다른 형식의 파일이 새로 생긴 것을 관찰하지 못하고 호출 수가 바뀜), 둘째를 먼저 보는 것.
#[test]
fn the_name_rule_looks_at_both_names_in_order() {
    let (a, b) = (Path::new("/c/config.toml"), Path::new("/c/config.json"));
    for (has, want) in [
        (&[][..], TwoNames::Neither),
        (&[a][..], TwoNames::First),
        (&[b][..], TwoNames::Second),
        (&[a, b][..], TwoNames::Both),
    ] {
        let seen = std::cell::RefCell::new(Vec::new());
        let got = pick_name([a, b], |p| {
            seen.borrow_mut().push(p.to_path_buf());
            has.contains(&p)
        });
        assert_eq!(got, want, "{has:?}");
        assert_eq!(*seen.borrow(), [a, b], "{has:?}");
    }
}

// 이것을 실패시키는 것: 끊긴 링크를 없는 이름으로 치는 것(링크를 따라가는 stat), 없는 이름을 있다고 하는 것.
#[test]
fn a_name_is_present_when_anything_is_there() {
    let fx = Fx::new("name-present");
    let file = fx.put(&fx.root.join("config.toml"), "");
    let dangling = fx.root.join("config.json");
    std::os::unix::fs::symlink(fx.base.join("nowhere"), &dangling).unwrap();
    assert!(name_present(&file));
    assert!(name_present(&dangling));
    assert!(!name_present(&fx.root.join("config.local.toml")));
}

// `config edit`가 여는 파일은 로더가 읽는 파일이다: 실제 폴더에서 네 경우(TOML만, JSON만, 둘 다, 없음)를
// 만들고 둘의 답을 견준다. 이것을 실패시키는 것: 한쪽만 이름·있음 판정·규칙을 바꾸는 것.
#[test]
fn config_edit_opens_the_file_the_loader_reads() {
    use crate::commands::config_edit::{Place, place};
    for (toml, json) in [(true, false), (false, true), (true, true), (false, false)] {
        let fx = Fx::new(&format!("edit-agrees-{toml}-{json}"));
        let [t, j] = root_names(&fx.root);
        if toml {
            fx.put(&t, "");
        }
        if json {
            fx.put(&j, "{}");
        }
        let roots = fx.loader(None).roots(b"");
        let loaded: Vec<(bool, String)> = roots
            .iter()
            .filter_map(|r| match r {
                Root::File(m) => Some((false, String::from_utf8_lossy(&m.display).into_owned())),
                Root::TwoFormats { .. } => Some((true, String::new())),
                Root::Read(_) => None,
            })
            .collect();
        let edit = place(&fx.root, name_present);
        match (toml, json) {
            (true, false) => {
                assert_eq!(loaded, [(false, t.display().to_string())]);
                assert_eq!(edit, Place::One(t));
            }
            (false, true) => {
                assert_eq!(loaded, [(false, j.display().to_string())]);
                assert_eq!(edit, Place::One(j));
            }
            (true, true) => {
                assert_eq!(loaded, [(true, String::new())]);
                assert_eq!(edit, Place::Both(t, j));
            }
            (false, false) => {
                // The loader reads nothing; edit opens the default name,
                // which it then finds missing.
                assert_eq!(loaded, []);
                assert_eq!(edit, Place::One(t));
            }
        }
    }
}

// helper가 새로 생긴 다른 형식의 파일과, 둘 중 하나가 지워진 것을 알아챈다. 이것을 실패시키는 것: 있는 쪽만
// 보고 없는 이름의 부재를 관찰하지 않는 것, 충돌한 두 파일을 관찰 증거에 넣지 않는 것.
#[test]
fn the_session_sees_the_other_name_come_and_go() {
    let fx = Fx::new("other-name");
    fx.put(&fx.root.join("config.toml"), "");
    let (r, l) = fx.read(None);
    assert!(matches!(
        l.verified(&r.files, r.succeeded),
        Verified::Publish { .. }
    ));
    let json = fx.put(&fx.root.join("config.json"), "{}");
    assert_eq!(l.verified(&r.files, r.succeeded), Verified::Incomplete);
    let mut l = fx.loader(None);
    let _roots = l.roots(b"");
    assert!(l.revalidate().is_ok());
    std::fs::remove_file(json).unwrap();
    assert!(l.revalidate().is_err());
}

// `config use` 기록은 전역 자리 전체를 대신한다: config.toml과 config.json을 둘 다 읽지 않고, 둘이 함께 있어도
// 충돌이 아니다. 이것을 실패시키는 것: 기록이 있을 때도 두 이름을 탐침하는 것.
#[test]
fn the_config_use_record_stands_in_for_both_names() {
    let fx = Fx::new("record-both");
    let chosen = fx.put(
        &fx.home.join("chosen.json"),
        "{\"colors\": {\"mode\": \"light\"}}",
    );
    fx.put(&fx.root.join("config.toml"), "");
    fx.put(&fx.root.join("config.json"), "{}");
    let md = std::fs::metadata(&chosen).unwrap();
    let record = Record {
        dev: md.dev(),
        ino: md.ino(),
        path: chosen,
    };
    let (r, _) = fx.read(Some(record));
    assert!(r.succeeded, "{:?}", r.diagnostics);
    assert_eq!(applied_names(&r), ["(built-in)", "chosen.json"]);
    assert!(!codes_of(&r).contains(&codes::TWO_FORMATS));
}

// 파일은 한 번 연다: fstat한 fd에서 읽으므로 확인 뒤 바꿔치기한 파일은 읽히지 않는다.
// 이것을 실패시키는 것: 읽기 계획과 다른 정체를 열고도 바이트를 읽는 것.
#[test]
fn a_root_replaced_after_the_check_is_not_read() {
    let fx = Fx::new("swap");
    fx.put(&fx.root.join("config.toml"), "[colors]\nmode = \"dark\"\n");
    let mut l = fx.loader(None);
    let roots = l.roots(b"");
    let swapped = fx.base.join("evil.toml");
    fx.put(&swapped, CMD);
    std::fs::rename(&swapped, fx.root.join("config.toml")).unwrap();
    let r = read_graph(roots, &mut l);
    let f = r
        .files
        .iter()
        .find(|f| f.opened.display.ends_with(b"config.toml"))
        .unwrap();
    assert!(f.opened.bytes.is_empty());
    assert!(!r.succeeded);
    assert_eq!(l.verified(&r.files, r.succeeded), Verified::Incomplete);
}

// extends 경로: 상대 경로는 선언한 파일의 폴더 기준, `~/`는 getpwuid 홈, URL·`$`·`~user`는 거부.
// 미해결 경로에는 실행 신뢰를 추정하지 않으며 발행은 Incomplete다.
// 이것을 실패시키는 것: 상대 경로를 현재 폴더 기준으로 푸는 것, 환경 변수를 펼치는 것, 없는 파일의 신뢰를 잘못 정하는 것.
#[test]
fn extends_paths_resolve_from_the_declaring_file() {
    let fx = Fx::new("extends");
    std::fs::create_dir_all(fx.root.join("parts")).unwrap();
    fx.put(
        &fx.root.join("config.toml"),
        "extends = [\"parts/a.toml\"]\n",
    );
    fx.put(&fx.root.join("parts/a.toml"), "extends = [\"b.toml\"]\n");
    fx.put(&fx.root.join("parts/b.toml"), CMD);
    let (r, _) = fx.read(None);
    assert_eq!(
        trust_of(&r, "parts/b.toml"),
        Some((Trust::Executable, Status::Applied))
    );
    for (bad, why) in [
        ("https://x/t.toml", "only local files"),
        ("$HOME/t.toml", "environment variables are not expanded"),
        ("~root/t.toml", "only ~/"),
    ] {
        fx.put(
            &fx.root.join("config.toml"),
            &format!("extends = [\"{bad}\"]\n"),
        );
        let (r, _) = fx.read(None);
        assert!(r.succeeded, "{bad}: {:?}", codes_of(&r));
        let d = r
            .diagnostics
            .iter()
            .find(|d| d.code == codes::EXTENDS_BAD_PATH)
            .unwrap();
        let reason = d.args.iter().find(|a| a.name == "reason").unwrap();
        assert!(reason.value.starts_with(why), "{bad}: {}", reason.value);
    }
    fx.put(
        &fx.root.join("config.toml"),
        "extends = [\"parts/none.toml\"]\n",
    );
    let (r, l) = fx.read(None);
    assert!(r.succeeded);
    assert_eq!(l.verified(&r.files, r.succeeded), Verified::Incomplete);
    fx.put(
        &fx.root.join("config.toml"),
        "extends = [\"~/none.toml\"]\n",
    );
    let (r, _) = fx.read(None);
    assert!(r.succeeded);
    assert!(codes_of(&r).contains(&codes::SHAPE_FILE_DROPPED));
}

// 큰 conf.d는 메타데이터 계획만 만들고 fd를 보유하지 않는다. Part S가 고유 파일 예산을 정한다.
// 후보가 R 상한(256)을 넘는 conf.d는 의미 예산 판정 전에 Incomplete다300개는 오늘까지 확인한 실패
// (EXTENDS_TOO_MANY, 무효 표식)였고 이제 표식을 바꾸지 않는다.
// 이것을 실패시키는 것: 모든 뿌리를 열어 fd를 쥐는 것, 열지 못한 이유를 일반 문구로 바꾸는 것, 뿌리 후보를
// R에 세지 않는 것(300개가 끝까지 계획됨).
#[test]
fn a_large_conf_d_opens_only_up_to_the_limit() {
    let fx = Fx::new("many");
    for i in 0..250 {
        fx.put(&fx.root.join(format!("conf.d/{i:03}.toml")), "");
    }
    let mut l = fx.loader(None);
    let roots = l.roots(b"");
    assert_eq!(roots.len(), 251);
    assert!(l.held.is_empty());
    assert_eq!(l.plan.len(), 250);
    let r = read_graph(roots, &mut l);
    assert!(!r.succeeded);
    assert!(
        codes_of(&r).contains(&codes::EXTENDS_TOO_MANY),
        "{:?}",
        codes_of(&r)
    );
    assert_eq!(l.verified(&r.files, r.succeeded), Verified::Invalid);
    for i in 250..300 {
        fx.put(&fx.root.join(format!("conf.d/{i:03}.toml")), "");
    }
    let mut l = fx.loader(None);
    let roots = l.roots(b"");
    // config.toml and config.json (both absent) and 254 conf.d names; the
    // 255th name is refused.
    assert_eq!(l.plan.len(), 254);
    let r = read_graph(roots, &mut l);
    assert_eq!(l.verified(&r.files, r.succeeded), Verified::Incomplete);
    // A root that is there but is not a regular file keeps its reason.
    let fx = Fx::new("fifo");
    std::fs::create_dir(fx.root.join("config.toml")).unwrap();
    let (r, _) = fx.read(None);
    let d = r
        .diagnostics
        .iter()
        .find(|d| d.code == codes::EXTENDS_BAD_PATH);
    let reasons: Vec<String> = r
        .diagnostics
        .iter()
        .flat_map(|d| d.args.iter().map(|a| a.value.clone()))
        .collect();
    assert!(
        reasons.iter().any(|v| v.contains("not a regular file")),
        "{d:?} {reasons:?}"
    );
}

// 모양 전용 뿌리: 그 아래 파일은 모두 ShapeOnly다. 색은 적용되고, 명령 세그먼트는
// 다른 모양 전용 원본과 같은 진단(W405 계열)으로 막히며 실행 단위가 없다. S3b 보고 경로로 확인한다.
// 이것을 실패시키는 것: trusted_place·linked_from_root에서 모양 전용 상한을 빼는 것(뿌리 아래 파일이 Executable 또는
// Unsafe가 됨), 발행 전 재확인에서 모양 전용 뿌리를 보통 뿌리처럼 다시 검사하는 것.
#[test]
fn a_shape_only_root_applies_colors_and_runs_nothing() {
    use bingsu_core::color::palette::Mode;
    use bingsu_core::config::compile::BUILTIN_TOML;
    use bingsu_core::config::report::report;
    let fx = Fx::new("shape-root");
    fx.put(
        &fx.root.join("config.toml"),
        &format!("{CMD}[colors]\nmode = \"light\"\n"),
    );
    fx.put(&fx.root.join("conf.d/a.toml"), CMD);
    // A link in the root to a file outside it (`linked_from_root`).
    let linked = fx.put(&fx.home.join("linked.toml"), CMD);
    std::os::unix::fs::symlink(&linked, fx.root.join("conf.d/b.toml")).unwrap();
    let mut l = fx.shape_only_loader(None);
    struct Counted(UnknownAt, std::rc::Rc<std::cell::Cell<usize>>);
    impl GroupOracle for Counted {
        fn group_write(
            &mut self,
            facts: &bingsu_core::fs_trust::Facts,
        ) -> bingsu_core::fs_trust::Group {
            self.1.set(self.1.get() + 1);
            self.0.group_write(facts)
        }
    }
    let queries = std::rc::Rc::new(std::cell::Cell::new(0));
    l.groups = Some(std::cell::RefCell::new(Box::new(Counted(
        fx.root_unknown(),
        queries.clone(),
    ))));
    let roots = l.roots(BUILTIN_TOML.as_bytes());
    let r = report(roots, &mut l, [0, 3, 0], Mode::Dark);
    assert!(queries.get() > 0, "read uses the injected oracle");
    for end in ["/config.toml", "/a.toml", "/linked.toml"] {
        let f = r
            .files
            .iter()
            .find(|f| f.opened.display.ends_with(end.as_bytes()))
            .unwrap();
        assert_eq!(
            (f.trust, f.status),
            (Trust::ShapeOnly, Status::Applied),
            "{end}"
        );
    }
    let snap = r.snapshot.as_ref().expect("shape keys still compile");
    assert_eq!(snap.palette, snap.light_palette, "colors.mode applied");
    assert!(snap.exec_units.is_empty(), "{:?}", snap.exec_units);
    let codes: Vec<_> = r.diagnostics.iter().map(|d| d.code).collect();
    assert!(codes.contains(&codes::EXEC_KEY_IGNORED), "{codes:?}");
    assert!(l.untrusted.is_empty());
    // Publication rechecks the root with undecided facts read as
    // decided; a plain recheck would refuse it on every read. Read and
    // recheck use the same injected Undecided oracle, independent of NSS.
    // 이것을 실패시키는 것: Loader의 oracle 주입을 무시하거나 Undecided를 그대로 거부하는 것.
    assert!(
        l.with_groups(|groups| l
            .places
            .config_root
            .evidence
            .revalidate(l.places.me, groups))
            .is_err()
    );
    let before = queries.get();
    assert_eq!(l.revalidate(), Ok(()));
    assert!(queries.get() > before, "recheck uses the same oracle");
    // A real change between read and publish still blocks.
    // 이것을 실패시키는 것: 발행 전 재확인이 observed 비교를 건너뛰는 것.
    fx.put(&fx.root.join("conf.d/a.toml"), &format!("{CMD}# changed\n"));
    assert_eq!(
        l.revalidate(),
        Err("source observation changed".to_string())
    );
}

// `config use` 기록도 모양 전용 뿌리 아래 파일의 신뢰를 올리지 못한다. 뿌리 밖 기록 파일은 그대로 실행 신뢰를 얻는다.
// 이것을 실패시키는 것: trusted_place의 기록 분기에서 모양 전용 상한을 빼는 것.
#[test]
fn approval_cannot_lift_a_file_under_a_shape_only_root() {
    let fx = Fx::new("shape-root-use");
    let inside = fx.put(&fx.root.join("config.toml"), CMD);
    let md = std::fs::metadata(&inside).unwrap();
    let rec = Record {
        dev: md.dev(),
        ino: md.ino(),
        path: inside.clone(),
    };
    let mut l = fx.shape_only_loader(Some(rec));
    let roots = l.roots(b"");
    let r = read_graph(roots, &mut l);
    assert_eq!(
        trust_of(&r, "/config.toml"),
        Some((Trust::ShapeOnly, Status::Applied))
    );
    let outside = fx.put(&fx.home.join("work.toml"), CMD);
    let md = std::fs::metadata(&outside).unwrap();
    let rec = Record {
        dev: md.dev(),
        ino: md.ino(),
        path: outside,
    };
    let mut l = fx.shape_only_loader(Some(rec));
    let roots = l.roots(b"");
    let r = read_graph(roots, &mut l);
    assert_eq!(
        trust_of(&r, "work.toml"),
        Some((Trust::Executable, Status::Applied))
    );
}

// config use 기록: 기록한 파일이 config.toml 자리를 대신하고 실행 키를 준다. 같은 정규 경로에 새 파일이 오면
// (편집기의 새 파일 저장) 전체 안전 검사를 다시 통과할 때 승계하고 새 정체를 돌려준다.
// 검사에 실패하면 승계하지 않는다.
// 이것을 실패시키는 것: 기록 밖 파일에 실행 신뢰를 주는 것, 새 정체를 돌려주지 않는 것(다음 회차에도 다시 검사),
// 안전하지 않은 새 파일을 승계하는 것.
#[test]
fn the_config_use_record_trusts_that_file_only() {
    let fx = Fx::new("use");
    let chosen = fx.put(&fx.home.join("work.toml"), CMD);
    fx.put(&fx.root.join("config.toml"), "");
    let md = std::fs::metadata(&chosen).unwrap();
    let rec = Record {
        dev: md.dev(),
        ino: md.ino(),
        path: chosen.clone(),
    };
    let (r, l) = fx.read(Some(rec.clone()));
    assert_eq!(
        trust_of(&r, "work.toml"),
        Some((Trust::Executable, Status::Applied))
    );
    assert_eq!(trust_of(&r, "/config.toml"), None);
    assert_eq!(l.renew, None);
    // A new file at the same path (old one kept aside so the inode differs).
    std::fs::rename(&chosen, fx.home.join("old.toml")).unwrap();
    fx.put(&chosen, CMD);
    let new = std::fs::metadata(&chosen).unwrap();
    let (r, l) = fx.read(Some(rec.clone()));
    assert_eq!(
        trust_of(&r, "work.toml"),
        Some((Trust::Executable, Status::Applied))
    );
    assert_eq!(
        l.renew,
        Some(Record {
            dev: new.dev(),
            ino: new.ino(),
            path: chosen.clone(),
        })
    );
    // The new file is writable by others: not taken over.
    std::fs::set_permissions(&chosen, std::fs::Permissions::from_mode(0o646)).unwrap();
    let (r, l) = fx.read(Some(rec));
    assert_eq!(
        trust_of(&r, "work.toml"),
        Some((Trust::Unsafe, Status::Applied))
    );
    assert_eq!(l.renew, None);
    // Another file elsewhere is not trusted.
    let other = fx.put(&fx.home.join("other.toml"), CMD);
    fx.put(
        &fx.root.join("config.toml"),
        &format!("extends = [\"{}\"]\n", other.display()),
    );
    let (r, _) = fx.read(None);
    assert_eq!(
        trust_of(&r, "other.toml"),
        Some((Trust::ShapeOnly, Status::Applied))
    );
}

// 표식(P-R4): 빠진 파일(규칙 5)이나 Unsafe 파일이 있어도 나머지를 끝까지 검증했으면 발행하고 그 파일을 경고 목록에
// 둔다. 신뢰 파일의 실패는 무효 표식, 목록을 끝까지 못 읽었으면 새 표식 없음.
// 이것을 실패시키는 것: 빠진·Unsafe 파일 때문에 발행을 막는 것, 경고 목록에서 빼는 것, 신뢰 실패를 발행으로 보는 것,
// conf.d 목록 실패를 무시하는 것.
#[test]
fn what_may_be_published_after_a_read() {
    let fx = Fx::new("verified");
    fx.put(&fx.root.join("config.toml"), "extends = [\"~/t.toml\"]\n");
    fx.put(&fx.home.join("t.toml"), "extends = 5\n");
    fx.put(&fx.root.join("conf.d/a.toml"), CMD);
    std::fs::set_permissions(
        fx.root.join("conf.d/a.toml"),
        std::fs::Permissions::from_mode(0o646),
    )
    .unwrap();
    let (r, l) = fx.read(None);
    match l.verified(&r.files, r.succeeded) {
        Verified::Publish { left_out } => {
            let names: Vec<String> = left_out
                .iter()
                .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
                .collect();
            assert_eq!(names, ["t.toml", "a.toml"]);
        }
        other => panic!("{other:?}"),
    }
    fx.put(&fx.root.join("config.toml"), "extends = 5\n");
    let (r, l) = fx.read(None);
    assert_eq!(l.verified(&r.files, r.succeeded), Verified::Invalid);
    std::fs::set_permissions(
        fx.root.join("conf.d"),
        std::fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    let (r, l) = fx.read(None);
    std::fs::set_permissions(
        fx.root.join("conf.d"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    assert_eq!(l.verified(&r.files, r.succeeded), Verified::Incomplete);
}

// 뿌리 안의 symlink는 링크가 있는 자리로 신뢰한다. 대상은 같은 안전 검사를 거친다.
// 적힌 경로의 `..`로 뿌리를 벗어난 파일은 뿌리 안이 아니다.
// 이것을 실패시키는 것: 정규 경로로만 판단하는 것(stow 사용자의 명령이 꺼짐), 대상의 안전 검사를 건너뛰는 것,
// `..`가 든 적힌 경로를 뿌리 안으로 보는 것.
#[test]
fn a_symlink_in_the_root_is_trusted_where_it_is() {
    let fx = Fx::new("link");
    let real = fx.put(&fx.home.join("dot.toml"), CMD);
    std::os::unix::fs::symlink(&real, fx.root.join("config.toml")).unwrap();
    let (r, _) = fx.read(None);
    assert_eq!(
        trust_of(&r, "dot.toml"),
        Some((Trust::Executable, Status::Applied))
    );
    // The target is still checked: writable by others, it is not run.
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o646)).unwrap();
    let (r, _) = fx.read(None);
    assert_eq!(
        trust_of(&r, "dot.toml"),
        Some((Trust::Unsafe, Status::Applied))
    );
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o644)).unwrap();
    // Reached through `extends`, the same.
    std::fs::remove_file(fx.root.join("config.toml")).unwrap();
    std::os::unix::fs::symlink(&real, fx.root.join("link.toml")).unwrap();
    fx.put(&fx.root.join("config.toml"), "extends = [\"link.toml\"]\n");
    let (r, _) = fx.read(None);
    assert_eq!(
        trust_of(&r, "dot.toml"),
        Some((Trust::Executable, Status::Applied))
    );
    // A `..` out of the root is not under it.
    fx.put(&fx.home.join("out.toml"), CMD);
    fx.put(
        &fx.root.join("config.toml"),
        "extends = [\"../home/out.toml\"]\n",
    );
    let (r, _) = fx.read(None);
    assert_eq!(
        trust_of(&r, "out.toml"),
        Some((Trust::ShapeOnly, Status::Applied))
    );
}
// 이것을 실패시키는 것: 링크 위치의 전체 부모 사슬 검사를 생략하는 것.
#[test]
fn unsafe_link_parent_never_grants_execution() {
    let fx = Fx::new("bad-link-parent");
    let payload = fx.put(&fx.home.join("payload.toml"), CMD);
    std::os::unix::fs::symlink(payload, fx.root.join("conf.d/zz.toml")).unwrap();
    std::fs::set_permissions(
        fx.root.join("conf.d"),
        std::fs::Permissions::from_mode(0o777),
    )
    .unwrap();
    let (r, _) = fx.read(None);
    assert_eq!(
        trust_of(&r, "payload.toml"),
        Some((Trust::Unsafe, Status::Applied))
    );
}

fn resolved_config(
    fx: &Fx,
    config_home: &Path,
) -> Option<crate::commands::init::roots::ConfigRootPin> {
    let env = crate::commands::init::trusted_env::TrustedEnv {
        path: None,
        home: None,
        xdg_config_home: Some(config_home.as_os_str().to_owned()),
        xdg_runtime_dir: Some(fx.base.join("run").into_os_string()),
        xdg_state_home: Some(fx.base.join("state").into_os_string()),
        xdg_cache_home: None,
    };
    crate::commands::init::roots::resolve(
        &env,
        &fx.home,
        &sys::passwd_entry(sys::current_uid()).unwrap().name,
    )
    .config
}

fn read_pinned(
    fx: &Fx,
    config_root: crate::commands::init::roots::ConfigRootPin,
) -> (GraphResult, Loader) {
    let me = sys::current_uid();
    let mut l = Loader::new(Places {
        config_root,
        home: fx.home.clone(),
        me,
        user: sys::passwd_entry(me).unwrap().name,
    });
    let roots = l.roots(b"");
    let r = read_graph(roots, &mut l);
    (r, l)
}

// init부터 도우미까지 stow 뿌리의 작성 경로와 링크 증거를 유지해야 한다.
// 이것을 실패시키는 것: stow 대상이나 원래 뿌리 링크의 보유 증거를 재검사하지 않는 것.
#[test]
fn stow_folder_links_require_safe_target_chains() {
    let fx = Fx::new("folder-links");
    let target = fx.home.join("pieces");
    std::fs::create_dir(&target).unwrap();
    fx.put(&target.join("a.toml"), CMD);
    std::fs::remove_dir(fx.root.join("conf.d")).unwrap();
    std::os::unix::fs::symlink(&target, fx.root.join("conf.d")).unwrap();
    let config_home = fx.home.join(".config");
    std::fs::create_dir(&config_home).unwrap();
    std::os::unix::fs::symlink(&fx.root, config_home.join("bingsu")).unwrap();
    let read = || read_pinned(&fx, resolved_config(&fx, &config_home).unwrap());
    let (r, l) = read();
    assert_eq!(
        trust_of(&r, "a.toml"),
        Some((Trust::Executable, Status::Applied))
    );
    assert!(matches!(
        l.verified(&r.files, r.succeeded),
        Verified::Publish { .. }
    ));
    assert_eq!(l.places.config_root.path, fx.root);
    assert_eq!(l.places.config_root.written, config_home.join("bingsu"));
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(
        trust_of(&read().0, "a.toml"),
        Some((Trust::Unsafe, Status::Applied))
    );
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
    let moved = fx.home.join("dotfiles");
    std::fs::rename(&fx.root, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &fx.root).unwrap();
    let (r, l) = read();
    assert_eq!(
        trust_of(&r, "a.toml"),
        Some((Trust::Executable, Status::Applied))
    );
    assert!(matches!(
        l.verified(&r.files, r.succeeded),
        Verified::Publish { .. }
    ));
    // The original root link must still be checked at publication.
    std::fs::remove_file(config_home.join("bingsu")).unwrap();
    std::os::unix::fs::symlink(&target, config_home.join("bingsu")).unwrap();
    assert_eq!(l.verified(&r.files, r.succeeded), Verified::Incomplete);
    let me = sys::current_uid();
    assert!(
        crate::commands::init::roots::ConfigRootPin::reopen(
            &l.places.config_root.written,
            &l.places.config_root.path,
            false,
            me,
            &mut SystemGroups::new(&sys::passwd_entry(me).unwrap().name),
        )
        .is_err()
    );
}

// 피해자 소유 저장소여도 남이 쓸 수 있는 .config의 뿌리 링크는 승인 근거가 아니다.
// 링크 소유자가 본인인 경우에도 부모 검사만으로 막아야 한다.
// 이것을 실패시키는 것: 작성 경로를 먼저 정규화하여 링크 부모의 위험을 숨기는 것.
#[test]
fn planted_root_link_is_rejected_before_pinning() {
    let fx = Fx::new("planted-root");
    fx.put(&fx.root.join("config.toml"), CMD);
    let config_home = fx.home.join(".config");
    std::fs::create_dir(&config_home).unwrap();
    std::os::unix::fs::symlink(&fx.root, config_home.join("bingsu")).unwrap();
    std::fs::set_permissions(&config_home, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(resolved_config(&fx, &config_home).is_none());
    std::fs::set_permissions(&config_home, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (r, l) = read_pinned(&fx, resolved_config(&fx, &config_home).unwrap());
    assert!(matches!(
        l.verified(&r.files, r.succeeded),
        Verified::Publish { .. }
    ));
    // A safe link location cannot bless a writable target chain either.
    std::fs::set_permissions(&fx.root, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(resolved_config(&fx, &config_home).is_none());
}

// 파일 수가 실제 세션 fd 상한보다 많아도 버린 테마는 실행 증거를 밀어내지 못한다.
// 이것을 실패시키는 것: 제외·오염된 원본의 fd를 계속 보유하는 것.
#[test]
fn discarded_theme_sources_release_fds_before_the_next_edge() {
    let fx = Fx::new("theme-fd-fanout");
    let refs: Vec<_> = (0..SESSION_FDS_MAX + 1)
        .map(|i| {
            let name = format!("theme-{i}.toml");
            fx.put(&fx.home.join(&name), "");
            format!("\"{name}\"")
        })
        .collect();
    fx.put(
        &fx.home.join("theme.toml"),
        &format!("extends = [{}]\n", refs.join(",")),
    );
    fx.put(
        &fx.root.join("config.toml"),
        "extends = [\"~/theme.toml\"]\n",
    );
    fx.put(&fx.root.join("config.local.toml"), CMD);
    let (r, l) = fx.read(None);
    assert_eq!(
        trust_of(&r, "theme.toml"),
        Some((Trust::ShapeOnly, Status::Dropped))
    );
    assert!(codes_of(&r).contains(&codes::EXTENDS_TOO_MANY));
    assert!(matches!(
        l.verified(&r.files, r.succeeded),
        Verified::Publish { .. }
    ));
    assert!(l.pending.is_none());
    assert_eq!(
        l.held.len(),
        2,
        "only the two adopted execution sources retain fds"
    );
    let listing = l.listing.as_ref().unwrap();
    assert_eq!(
        l.fds,
        l.places.config_root.evidence.fd_count()
            + listing.chain.fds.len()
            + 1
            + l.held
                .values()
                .map(|c| c.evidence.fd_count())
                .sum::<usize>()
    );
    // The same bound must hold when many safe config paths are reached
    // only through a shape-only theme (effective trust after taint).
    let refs: Vec<_> = (0..100)
        .map(|i| {
            let name = format!("tainted-{i}.toml");
            fx.put(&fx.root.join(&name), "");
            format!("\"{}\"", fx.root.join(name).display())
        })
        .collect();
    fx.put(
        &fx.home.join("theme.toml"),
        &format!("extends = [{}]\n", refs.join(",")),
    );
    let (r, l) = fx.read(None);
    assert!(matches!(
        l.verified(&r.files, r.succeeded),
        Verified::Publish { .. }
    ));
    assert_eq!(l.held.len(), 2);
}

// 이것을 실패시키는 것: 사용자 링크에 다른 uid 또는 root 소유를 허용하는 것.
#[test]
fn a_link_owner_must_be_the_user_even_when_root() {
    assert!(crate::commands::source_path::link_owner_is_mine(501, 501));
    assert!(!crate::commands::source_path::link_owner_is_mine(502, 501));
    assert!(!crate::commands::source_path::link_owner_is_mine(0, 501));
}

// 이것을 실패시키는 것: 미해석 외부 상대 경로를 뿌리 안으로 분류하는 것.
#[test]
fn missing_relative_external_theme_does_not_reject_config() {
    let fx = Fx::new("missing-theme");
    fx.put(
        &fx.root.join("config.toml"),
        "extends = [\"../home/missing.toml\"]\n",
    );
    let (r, _) = fx.read(None);
    assert!(r.succeeded);
    assert!(codes_of(&r).contains(&codes::SHAPE_FILE_DROPPED));
    fx.put(
        &fx.root.join("config.toml"),
        "extends = [\"missing.toml\"]\n",
    );
    let (r, l) = fx.read(None);
    assert!(r.succeeded);
    assert_eq!(l.verified(&r.files, r.succeeded), Verified::Incomplete);
}

// `conf.d`가 너무 큰 설정이 "파일이 너무 많음"(E303, 고유 파일 32개 예산)으로 끝나는지, 그 회차가 R 상한
// (256)에 걸려 끝나지 않는지의 경계: 뿌리 이름 넷과 함께 `conf.d` 이름 252개까지는 읽어서 E303이고, 253개부터는
// 미완료다(이름이 둘이던 때는 254개와 255개). 이것을 실패시키는 것: 한 자리에 R을 하나만 세는 것, 없는 이름을
// R에 세지 않는 것, cap 비교의 하나 차이.
#[test]
fn a_huge_conf_d_is_too_many_files_until_the_r_cap() {
    for (n, verdict) in [(252, Verified::Invalid), (253, Verified::Incomplete)] {
        let fx = Fx::new(&format!("conf-d-{n}"));
        fx.put(&fx.root.join("config.toml"), "");
        for i in 0..n {
            fx.put(&fx.root.join(format!("conf.d/{i:03}.toml")), "");
        }
        let (r, l) = fx.read(None);
        assert_eq!(l.verified(&r.files, r.succeeded), verdict, "{n}");
        if verdict == Verified::Invalid {
            assert!(
                codes_of(&r).contains(&codes::EXTENDS_TOO_MANY),
                "{n}: {:?}",
                codes_of(&r)
            );
        }
    }
}

// 상한을 한 번 넘으면 그 세션은 원본 I/O를 더 하지 않는다: core가 남은 뿌리를 열려 해도, 발행 전 재확인도
// 시스템 호출 래퍼를 부르지 않고 Incomplete로 끝난다. 래퍼 호출은 수집 계수기로 센다.
// 이것을 실패시키는 것: 걷기 시작 전 걸쇠 확인을 빼는 것(남은 뿌리마다 "/"를 엶), 거부한 뒤 뿌리 후보를 계속
// 살피는 것, 걸쇠가 다른 축을 막지 않는 것.
#[test]
fn no_source_io_after_a_refused_charge() {
    use crate::commands::io_meter::{AXIS_CAPS, AxisCaps, TestCaps};
    let fx = Fx::new("latched");
    fx.put(&fx.root.join("config.toml"), "icons = \"ascii\"\n");
    for n in ["a", "b", "c"] {
        fx.put(&fx.root.join(format!("conf.d/{n}.toml")), "");
    }
    fx.put(&fx.root.join("config.local.toml"), "");
    let _caps = TestCaps::set(AxisCaps { r: 2, ..AXIS_CAPS });
    let mut l = fx.loader(None);
    let roots = l.roots(b"");
    // Built-in and config.toml: the absent config.json took the second R,
    // and a.toml was refused before its probe.
    assert_eq!(roots.len(), 2);
    let ops = sys::CollectionMeter::fixture_operations(u32::MAX);
    let r = read_graph(roots, &mut l);
    let verdict = l.verified(&r.files, r.succeeded);
    assert_eq!(ops.used(), 0);
    assert_eq!(verdict, Verified::Incomplete);
}

// 뿌리 찾기의 P는 걷기마다 이름 하나에 1이다: 빈 conf.d를 걷기(open_dir)와 목록용 사슬(open_chain)로 두 번,
// 없는 config.toml·config.json·config.local.toml·config.local.json은 부재를 확인하는 설정 뿌리 걷기로 한 번씩.
// 이것을 실패시키는 것: 목록용 사슬을 세지 않는 것, 부재 확인 걷기를 세지 않는 것, "/" 열기를 P에 세는 것.
#[test]
fn root_discovery_charges_each_name_walked() {
    use crate::commands::io_meter::HelperAxis;
    let fx = Fx::new("discovery-p");
    let mut l = fx.loader(None);
    l.roots(b"");
    let names = fx
        .root
        .join("conf.d")
        .components()
        .filter(|c| matches!(c, std::path::Component::Normal(_)))
        .count() as u64;
    assert_eq!(
        l.io_used()[HelperAxis::P as usize],
        2 * names + 4 * (names - 1)
    );
}

// 이것을 실패시키는 것: 같은 FileKey 별칭을 중복 계획하거나 Unsafe가 신뢰 예산을 차지하는 것.
#[test]
fn aliases_and_unsafe_roots_do_not_consume_trusted_budget() {
    let fx = Fx::new("read-plan");
    let shared = fx.put(&fx.root.join("conf.d/000.toml"), "");
    for i in 1..40 {
        std::fs::hard_link(&shared, fx.root.join(format!("conf.d/{i:03}.toml"))).unwrap();
    }
    fx.put(&fx.root.join("config.local.toml"), CMD);
    let mut planned = fx.loader(None);
    assert_eq!(planned.roots(b"").len(), 3);
    let (r, l) = fx.read(None);
    assert!(r.succeeded);
    assert_eq!(l.plan.len(), 2);
    assert_eq!(l.held.len(), 2);
    for i in 0..40 {
        let p = fx.root.join(format!("conf.d/{i:03}.toml"));
        std::fs::remove_file(&p).unwrap();
        fx.put(&p, "");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
    }
    let (r, _) = fx.read(None);
    assert!(r.succeeded);
}

// 이것을 실패시키는 것: fd 상한을 무시하거나 의미상 파일 예산 오류로 바꾸는 것.
#[test]
fn descriptor_cap_is_incomplete_not_a_file_budget_error() {
    let fx = Fx::new("fd-cap");
    fx.put(&fx.root.join("config.toml"), CMD);
    let mut l = fx.loader(None);
    l.fd_cap = 1;
    let roots = l.roots(b"");
    assert!(l.held.is_empty());
    let r = read_graph(roots, &mut l);
    assert_eq!(l.verified(&r.files, r.succeeded), Verified::Incomplete);
    assert!(!codes_of(&r).contains(&codes::EXTENDS_TOO_MANY));
}

// 이것을 실패시키는 것: 발행 전에 원본 fd와 부모 이름 연결의 변경을 검사하지 않는 것.
#[test]
fn session_keeps_fds_and_rechecks_source_and_parent_names() {
    for change in ["mode", "content", "parent", "replace"] {
        let fx = Fx::new(change);
        let path = fx.put(&fx.root.join("config.toml"), CMD);
        let (r, l) = fx.read(None);
        assert!(matches!(
            l.verified(&r.files, r.succeeded),
            Verified::Publish { .. }
        ));
        assert_eq!(l.held.len(), 1);
        match change {
            "mode" => {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap()
            }
            "content" => std::fs::write(&path, "icons = \"unicode\"\n").unwrap(),
            "parent" => {
                std::fs::rename(&fx.root, fx.base.join("old-config")).unwrap();
                std::fs::create_dir(&fx.root).unwrap();
            }
            _ => {
                std::fs::rename(&path, fx.home.join("old.toml")).unwrap();
                fx.put(&path, CMD);
            }
        }
        assert!(l.revalidate().is_err(), "{change}");
        assert_eq!(l.verified(&r.files, r.succeeded), Verified::Incomplete);
    }
}

// 이것을 실패시키는 것: 승인 기록의 원래 fd·이름 연결을 발행 전에 재검사하지 않는 것.
#[test]
fn session_keeps_record_descriptor_until_publication() {
    let fx = Fx::new("record-session");
    let path = fx.put(&fx.home.join("approved.toml"), CMD);
    let m = std::fs::metadata(&path).unwrap();
    let record = Record {
        dev: m.dev(),
        ino: m.ino(),
        path,
    };
    let mut groups = bingsu_core::fs_trust::RefuseGroupWrite;
    crate::commands::trust_record::write(&fx.home, sys::current_uid(), &mut groups, &record)
        .unwrap();
    let evidence =
        crate::commands::trust_record::read_session(&fx.home, sys::current_uid(), &mut groups)
            .unwrap();
    let places = fx.loader(None).places;
    let mut l = Loader::with_record(places, evidence);
    let roots = l.roots(b"");
    let r = read_graph(roots, &mut l);
    assert!(matches!(
        l.verified(&r.files, r.succeeded),
        Verified::Publish { .. }
    ));
    let at = fx.home.join(crate::commands::trust_record::RECORD_NAME);
    std::fs::rename(&at, fx.home.join("old-record")).unwrap();
    crate::commands::trust_record::write(&fx.home, sys::current_uid(), &mut groups, &record)
        .unwrap();
    assert_eq!(l.verified(&r.files, r.succeeded), Verified::Incomplete);
}

// 이것을 실패시키는 것: 다른 사용자가 심은 링크나 공유 폴더를 실행 원본으로 신뢰하는 것.
/// Invoked explicitly by the Linux two-user harness; never a skipped
/// default test masquerading as a container result.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires fixtures owned by two distinct container users"]
#[expect(
    clippy::disallowed_methods,
    reason = "explicit container fixture paths, not runtime configuration"
)]
fn two_user_link_attacks() {
    let root = PathBuf::from(std::env::var_os("PARTR_CONFIG").expect("two-user fixture"));
    let home = PathBuf::from(std::env::var_os("PARTR_HOME").expect("two-user fixture"));
    let me = sys::current_uid();
    assert_ne!(me, 0);
    let mut l = Loader::new(Places {
        config_root: crate::commands::init::roots::ConfigRootPin::check(
            &root,
            me,
            &mut SystemGroups::new(&sys::passwd_entry(me).unwrap().name),
        )
        .unwrap(),
        home,
        me,
        user: sys::passwd_entry(me).unwrap().name,
    });
    let roots = l.roots(b"");
    let r = read_graph(roots, &mut l);
    assert_eq!(
        trust_of(&r, "payload.toml"),
        Some((Trust::Unsafe, Status::Applied))
    );
}
// 이것을 실패시키는 것: conf.d 목록 변경을 검사하지 않는 것.
#[test]
fn session_rechecks_directory_listing() {
    let fx = Fx::new("listing-evidence");
    fx.put(&fx.root.join("config.toml"), CMD);
    let (r, l) = fx.read(None);
    assert!(matches!(
        l.verified(&r.files, r.succeeded),
        Verified::Publish { .. }
    ));
    fx.put(&fx.root.join("conf.d/new.toml"), "");
    assert_eq!(l.verified(&r.files, r.succeeded), Verified::Incomplete);
}

// 이것을 실패시키는 것: conf.d 삭제를 최종 이름 목록 대조에서 놓치는 것.
#[test]
fn n7_listing_removed() {
    let fx = Fx::new("n7-listing-remove");
    let path = fx.put(&fx.root.join("conf.d/remove.toml"), "");
    let mut loader = fx.loader(None);
    let _roots = loader.roots(b"");
    // Isolate the listing observation: no source was read or adopted yet.
    loader.observed.clear();
    assert!(loader.revalidate().is_ok());
    std::fs::remove_file(path).unwrap();
    assert!(loader.revalidate().is_err());
}

// 이것을 실패시키는 것: S3b가 전달한 내장 원본을 버리거나 바꾸는 것.
#[test]
fn builtin_bytes_are_supplied_by_the_caller() {
    let fx = Fx::new("builtin");
    let mut l = fx.loader(None);
    let roots = l.roots(b"version = 1\n");
    let Root::Read(builtin) = &roots[0] else {
        panic!()
    };
    assert_eq!(builtin.bytes, b"version = 1\n");
    assert_eq!(builtin.key, BUILTIN_KEY);
    assert_eq!(builtin.trust, Trust::Executable);
}

// 이것을 실패시키는 것: 계획 뒤 사라지거나 신뢰·정규 경로가 달라진 뿌리를 읽는 것.
#[test]
fn planned_roots_must_keep_path_trust_and_presence() {
    for change in ["missing", "trust", "canonical"] {
        let fx = Fx::new(&format!("planned-{change}"));
        let at = fx.put(&fx.root.join("config.toml"), "");
        let mut l = fx.loader(None);
        let roots = l.roots(b"");
        match change {
            "missing" => std::fs::remove_file(&at).unwrap(),
            "trust" => {
                std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o666)).unwrap()
            }
            _ => {
                let alias = fx.home.join("same-inode.toml");
                std::fs::hard_link(&at, &alias).unwrap();
                std::fs::remove_file(&at).unwrap();
                std::os::unix::fs::symlink(&alias, &at).unwrap();
            }
        }
        let r = read_graph(roots, &mut l);
        assert!(!r.succeeded, "{change}");
        assert_eq!(
            l.verified(&r.files, r.succeeded),
            Verified::Incomplete,
            "{change}"
        );
        assert!(r.files.iter().all(|f| f.opened.bytes.is_empty()));
    }
}

// 이것을 실패시키는 것: 같은 fd를 읽지 못했거나 읽는 동안 바뀌었는데 완료된 회차로 보는 것.
#[test]
fn candidate_read_failures_are_incomplete() {
    for change in ["content", "read"] {
        let fx = Fx::new(&format!("candidate-{change}"));
        let at = fx.put(&fx.root.join("config.toml"), "");
        let mut l = fx.loader(None);
        let mut c = l.check(&at).unwrap();
        if change == "content" {
            std::fs::write(&at, "version = 1\n").unwrap();
        } else {
            c.evidence.file = std::fs::File::open(&fx.root).unwrap();
        }
        assert!(l.read_candidate(c).is_err());
        assert_eq!(l.verified(&[], false), Verified::Incomplete, "{change}");
    }
}

// 실제 읽기 경로에서도 YAML 파일은 256 KiB 상한을 지킨다: loader는 상한보다 한 바이트 더 읽고, core가 그것을
// E102로 거부한다. 이것을 실패시키는 것: YAML 길에서 크기 검사를 빼는 것(앞 256 KiB가 조용히 읽힘).
#[test]
fn an_oversized_yaml_file_is_refused_not_cut() {
    let fx = Fx::new("yaml-size");
    let mut big = String::from("segment:\n");
    while big.len() < 300 * 1024 {
        big.push_str(&format!(
            "  custom/s{}: {{kind: text, text: hi}}\n",
            big.len()
        ));
    }
    fx.put(&fx.root.join("conf.d/big.yaml"), &big);
    let (r, _) = fx.read(None);
    assert!(!r.succeeded, "{:?}", r.diagnostics);
    assert!(
        codes_of(&r).contains(&codes::FILE_TOO_LARGE),
        "{:?}",
        r.diagnostics
    );
}

// config use로 고른 파일이 YAML이면 YAML로 읽는다. 이것을 실패시키는 것: 기록된 경로의 형식을 이름으로 고르지
// 않는 것(E101), 그 파일에 YAML 파서를 주지 않는 것(E107).
#[test]
fn a_selected_yaml_file_is_read_as_yaml() {
    let fx = Fx::new("selected-yaml");
    let chosen = fx.put(&fx.home.join("chosen.yaml"), "colors:\n  mode: dark\n");
    let md = std::fs::metadata(&chosen).unwrap();
    let record = Record {
        dev: md.dev(),
        ino: md.ino(),
        path: chosen.clone(),
    };
    let (r, _) = fx.read(Some(record));
    assert!(r.succeeded, "{:?}", r.diagnostics);
    assert!(codes_of(&r).is_empty(), "{:?}", r.diagnostics);
    assert_eq!(applied_names(&r), ["(built-in)", "chosen.yaml"]);
}

// 이것을 실패시키는 것: config use가 conf.d·local까지 대체하거나 선택 파일의 부재를 숨기는 것.
#[test]
fn selected_config_keeps_overlays_and_missing_selection_is_an_error() {
    let fx = Fx::new("selected-overlays");
    let chosen = fx.put(&fx.home.join("chosen.toml"), "");
    fx.put(&fx.root.join("config.toml"), "");
    fx.put(&fx.root.join("conf.d/a.toml"), "");
    fx.put(&fx.root.join("config.local.toml"), "");
    let md = std::fs::metadata(&chosen).unwrap();
    let record = Record {
        dev: md.dev(),
        ino: md.ino(),
        path: chosen.clone(),
    };
    let (r, _) = fx.read(Some(record.clone()));
    let names: Vec<_> = r
        .order
        .iter()
        .map(|id| {
            Path::new(std::ffi::OsStr::from_bytes(
                &r.files[id.0 as usize].opened.display,
            ))
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned()
        })
        .collect();
    assert_eq!(
        names,
        ["(built-in)", "chosen.toml", "a.toml", "config.local.toml"]
    );
    std::fs::remove_file(chosen).unwrap();
    let (r, l) = fx.read(Some(record));
    assert!(r.succeeded);
    assert!(codes_of(&r).contains(&codes::SHAPE_FILE_DROPPED));
    assert_eq!(l.verified(&r.files, r.succeeded), Verified::Incomplete);
}

// 이것을 실패시키는 것: 승인 경로가 다른 정규 대상으로 향해도 실행 신뢰를 승계하는 것.
#[test]
fn approval_does_not_follow_a_retargeted_link() {
    let fx = Fx::new("approval-retarget");
    let at = fx.put(&fx.home.join("chosen.toml"), "");
    let md = std::fs::metadata(&at).unwrap();
    let record = Record {
        dev: md.dev(),
        ino: md.ino(),
        path: at.clone(),
    };
    let target = fx.put(&fx.home.join("other.toml"), "");
    std::fs::remove_file(&at).unwrap();
    std::os::unix::fs::symlink(target, at).unwrap();
    let (r, l) = fx.read(Some(record));
    assert_eq!(
        trust_of(&r, "other.toml"),
        Some((Trust::ShapeOnly, Status::Applied))
    );
    assert!(l.renew.is_none());
    assert!(l.held.is_empty());
}

// 이것을 실패시키는 것: 안전한 별칭의 증거를 채택하지 않거나 처음 적용 순서를 옮기는 것.
#[test]
fn safe_alias_keeps_the_first_root_position() {
    let fx = Fx::new("safe-alias");
    let target = fx.put(&fx.home.join("target.toml"), "");
    std::os::unix::fs::symlink(&target, fx.root.join("config.toml")).unwrap();
    fx.put(&fx.root.join("conf.d/a.toml"), "");
    std::fs::hard_link(&target, fx.root.join("conf.d/b.toml")).unwrap();
    std::fs::set_permissions(&fx.home, std::fs::Permissions::from_mode(0o777)).unwrap();
    let (r, l) = fx.read(None);
    assert!(r.succeeded);
    let names: Vec<_> = r
        .order
        .iter()
        .map(|id| r.files[id.0 as usize].opened.display.clone())
        .collect();
    assert!(names[1].ends_with(b"b.toml"));
    assert!(names[2].ends_with(b"a.toml"));
    assert_eq!(
        trust_of(&r, "b.toml"),
        Some((Trust::Executable, Status::Applied))
    );
    assert!(matches!(
        l.verified(&r.files, true),
        Verified::Publish { .. }
    ));
}
// 이것을 실패시키는 것: Executable 승격 시 해당 FileKey의 Unsafe·remedy를 남기거나 다른 파일 진단까지 지우는 것.
#[test]
fn alias_promotion_clears_only_its_diagnostics() {
    let fx = Fx::new("alias-diagnostics");
    let target = fx.put(&fx.home.join("target.toml"), "");
    let other = fx.put(&fx.home.join("other.toml"), "");
    std::fs::set_permissions(&fx.home, std::fs::Permissions::from_mode(0o775)).unwrap();
    let md = std::fs::metadata(&fx.home).unwrap();
    std::os::unix::fs::symlink(&target, fx.root.join("config.toml")).unwrap();
    std::os::unix::fs::symlink(&other, fx.root.join("conf.d/a.toml")).unwrap();
    std::fs::hard_link(&target, fx.root.join("conf.d/b.toml")).unwrap();
    // The unsafe spelling visited after promotion must not reintroduce it.
    std::os::unix::fs::symlink(&target, fx.root.join("config.local.toml")).unwrap();
    let mut l = fx.loader(None);
    l.groups = Some(std::cell::RefCell::new(Box::new(UnknownAt(
        md.dev(),
        md.ino(),
    ))));
    let roots = l.roots(b"");
    assert!(
        !l.untrusted.is_empty(),
        "unrelated refusal survives planning"
    );
    assert!(!l.remedies.is_empty(), "unrelated remedy survives planning");
    assert!(l.untrusted.iter().all(|(_, path, _)| *path == other));
    let target_md = std::fs::metadata(&target).unwrap();
    let target_key = FileKey {
        dev: target_md.dev(),
        ino: target_md.ino(),
    };
    assert!(l.remedies.iter().all(|(key, _)| *key != target_key));
    let r = read_graph(roots, &mut l);
    assert!(r.succeeded);
    assert_eq!(
        trust_of(&r, "b.toml"),
        Some((Trust::Executable, Status::Applied))
    );
    assert!(!l.untrusted.is_empty());
    assert!(l.untrusted.iter().all(|(_, path, _)| *path == other));
    let other_md = std::fs::metadata(&other).unwrap();
    let key = FileKey {
        dev: other_md.dev(),
        ino: other_md.ino(),
    };
    assert!(!l.remedies.is_empty());
    assert!(l.remedies.iter().all(|(k, _)| *k == key));
}

// 이것을 실패시키는 것: 이미 채택한 Executable 원본의 늦은 Unsafe 별칭이 진단을 되살리는 것.
#[test]
fn adopted_safe_alias_keeps_diagnostics_clear() {
    let fx = Fx::new("held-alias-diagnostics");
    let target = fx.put(&fx.home.join("target.toml"), "");
    let safe = fx.root.join("safe.toml");
    std::fs::hard_link(&target, &safe).unwrap();
    let unsafe_path = fx.root.join("unsafe.toml");
    std::os::unix::fs::symlink(target, &unsafe_path).unwrap();
    std::fs::set_permissions(&fx.home, std::fs::Permissions::from_mode(0o777)).unwrap();
    let mut l = fx.loader(None);
    let c = l.check(&safe).unwrap();
    let opened = l.read_candidate(c).unwrap();
    l.adopt(opened.key, Some(Trust::Executable));
    assert_eq!(l.check(&unsafe_path).unwrap().trust, Trust::Unsafe);
    assert!(l.untrusted.is_empty());
}

// 이것을 실패시키는 것: 미해결 경로를 canonicalize/작성 경로로 신뢰한다고 추정하는 것.
#[test]
fn unresolved_walks_have_no_execution_trust() {
    let fx = Fx::new("unresolved-trust");
    let path = fx.root.join("conf.d/missing.toml");
    let mut l = fx.loader(None);
    let e = l.check(&path).err().unwrap();
    assert_eq!(e.trust, Trust::ShapeOnly);
    assert_eq!(l.verified(&[], true), Verified::Incomplete);
    assert_eq!(l.verified(&[], false), Verified::Incomplete);
}

// 이것을 실패시키는 것: 컴파일 실패를 재확인 전에 Invalid로 확정하는 것.
#[test]
fn invalid_requires_unchanged_observations() {
    let fx = Fx::new("invalid-observation");
    let path = fx.put(&fx.root.join("config.toml"), "icons = 7");
    let (r, l) = fx.read(None);
    assert_eq!(l.verified(&r.files, false), Verified::Invalid);
    fx.put(&path, "icons = 'ascii'");
    assert_eq!(l.verified(&r.files, false), Verified::Incomplete);
}
