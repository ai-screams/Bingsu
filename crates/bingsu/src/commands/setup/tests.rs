use super::*;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

fn args(words: &[&str]) -> Vec<OsString> {
    words.iter().map(OsString::from).collect()
}

// 이것을 실패시키는 것: 인자 값 검사를 빼는 것(모르는 아이콘·모드·남는 단어를 받음), 값 없는 `--icons`를
// 받는 것, 아이콘 낱말 넷 중 하나를 받지 않거나 다른 집합으로 읽는 것, 거부 문구가 받는 낱말을 다 말하지
// 않는 것.
#[test]
fn arguments_are_read_strictly() {
    for icons in Icons::ALL {
        let a = parse(&args(&["--icons", icons.word()])).unwrap();
        assert_eq!(a.icons, Some(icons));
    }
    let e = parse(&args(&["--icons", "emoji"])).unwrap_err();
    assert_eq!(e, "--icons takes nerd, light, unicode or ascii");
    let words = Icons::ALL.map(Icons::word).join("|");
    let usage = crate::commands::usage::line(&["setup"]);
    assert!(usage.contains(&format!("[--icons {words}]")), "{usage}");
    let a = parse(&args(&["--yes", "--icons", "nerd", "--mode", "light"])).unwrap();
    assert_eq!(
        a,
        Args {
            yes: true,
            plain: false,
            no_motion: false,
            icons: Some(Icons::Nerd),
            mode: Some(Mode::Light)
        }
    );
    assert!(parse(&args(&["--plain"])).unwrap().plain);
    assert!(parse(&args(&["--no-motion"])).unwrap().no_motion);
    assert!(!parse(&args(&["--plain"])).unwrap().no_motion);
    for bad in [
        &["--icons", "emoji"][..],
        &["--icons", "Light"],
        &["--icons", "ASCII"],
        &["--icons", ""],
        &["--icons"],
        &["--yes", "--icons=light"],
        &["--mode", "dim"],
        &["--mode"],
        &["extra"],
        &["--yes", "--icons=nerd"],
    ] {
        assert!(parse(&args(bad)).is_err(), "{bad:?}");
    }
}

// 이것을 실패시키는 것: `--plain`, 이름 없는 TERM, 빈 TERM, `dumb`, 편집판보다 작은 창(가로 또는 세로), 크기를 모르는
// 창 가운데 하나라도 편집판으로 보내는 것, 세 값과 `--yes`가 다 있는데 묻는 것, 셋 중 하나가 빠졌는데 묻지 않는 것.
#[test]
fn plain_terminals_get_the_line_questions() {
    let a = |w: &[&str]| parse(&args(w)).unwrap();
    let fit = Some((80, 24));
    let xterm = Some(OsStr::new("xterm-256color"));
    assert_eq!(way(&a(&[]), xterm, fit), Way::Editor);
    assert_eq!(way(&a(&["--icons", "nerd"]), xterm, fit), Way::Editor);
    assert_eq!(way(&a(&["--yes"]), xterm, Some((40, 16))), Way::Editor);
    assert_eq!(way(&a(&["--plain"]), xterm, fit), Way::Lines);
    for term in [None, Some(OsStr::new("")), Some(OsStr::new("dumb"))] {
        assert_eq!(way(&a(&[]), term, fit), Way::Lines, "{term:?}");
    }
    for size in [None, Some((39, 24)), Some((80, 15)), Some((0, 0))] {
        assert_eq!(way(&a(&[]), xterm, size), Way::Lines, "{size:?}");
    }
    let all = ["--yes", "--icons", "ascii", "--mode", "dark"];
    assert_eq!(way(&a(&all), xterm, fit), Way::Given);
    assert_eq!(way(&a(&all), None, None), Way::Given);
    assert_eq!(way(&a(&all[..3]), xterm, fit), Way::Editor);
    assert_eq!(way(&a(&all[1..]), xterm, fit), Way::Editor);
    assert_eq!(
        way(&a(&["--yes", "--mode", "dark"]), xterm, fit),
        Way::Editor
    );
    let usage = crate::commands::usage::line(&["setup"]);
    assert!(usage.contains(" [--plain] "), "{usage}");
    assert!(usage.contains(" [--no-motion] "), "{usage}");
}

// 이것을 실패시키는 것: 터미널 없이 기본값을 조용히 고르는 것, 빠진 인자를 이름으로 알리지 않는 것,
// `--yes` 없이 쓰기로 넘어가는 것, 안내 끝의 사용법 줄을 빼는 것.
#[test]
fn without_a_terminal_all_three_must_be_given() {
    let all = Args {
        yes: true,
        icons: Some(Icons::Unicode),
        mode: Some(Mode::Auto),
        ..Args::default()
    };
    assert_eq!(
        complete(&all),
        Ok(Choices {
            icons: Icons::Unicode,
            mode: Mode::Auto
        })
    );
    let e = complete(&Args::default()).unwrap_err();
    assert!(e.contains("--yes, --icons, --mode"), "{e}");
    let usage = crate::commands::usage::line(&["setup"]);
    assert!(e.ends_with(&format!("\n{usage}")), "{e}");
    let e = complete(&Args {
        icons: Some(Icons::Nerd),
        ..Args::default()
    })
    .unwrap_err();
    assert!(
        e.contains("--yes, --mode") && !e.contains("--icons,"),
        "{e}"
    );
    let e = complete(&Args { yes: false, ..all }).unwrap_err();
    assert!(e.contains("needs --yes too"), "{e}");
}

// 이것을 실패시키는 것: 기본 답을 바꾸는 것(빈 줄은 예), 모르는 글자를 아니오로 치는 것, 입력 끝(Ctrl-D)을
// 답으로 치는 것.
#[test]
fn answers_default_to_the_first_choice() {
    assert_eq!(yes(Some(String::new()), true), Some(true));
    assert_eq!(yes(Some("y".into()), false), Some(true));
    assert_eq!(yes(Some("n".into()), true), Some(false));
    assert_eq!(yes(Some("what".into()), true), Some(true));
    assert_eq!(yes(None, true), None);
}

// 이것을 실패시키는 것: 다시 읽기가 달라졌을 때 "nothing written"을 빼는 것, 주석·빈 줄을 키로 내는 것, 키의
// 제어 바이트를 그대로 내는 것.
#[test]
fn a_changed_reading_says_what_it_would_have_written() {
    let w = changed_words("#:schema x\n# a note\n\n[style]\npreset = \"pill\"\nx = \"\x1b[2J\"\n");
    assert_eq!(
        w,
        "bingsu: settings changed while you edited; nothing written.\nThese are the keys it would have written:\n  [style]\n  preset = \"pill\"\n  x = \"[2J\"\n"
    );
}

// 이것을 실패시키는 것: 발행의 끝마다 문구를 바꾸는 것(바쁨을 실패로, 유효하지 않음을 적용으로), 빠진 파일을
// 알리지 않거나 그 경로의 제어 바이트를 그대로 내는 것, 그대로인 설정에 reload의 문구를 쓰지 않는 것.
#[test]
fn every_publication_ending_has_its_words() {
    let published = Applied::Published {
        generation: 3,
        left_out: vec![std::path::PathBuf::from("/c/x\u{1b}.toml")],
    };
    assert_eq!(
        applied_words(&published),
        "bingsu: applied; the next prompt shows it\nbingsu: left out, nothing in it runs: /c/x.toml\n"
    );
    assert_eq!(
        applied_words(&Applied::Unchanged { generation: 3 }),
        "bingsu: applied; the settings did not change (generation 3)\n"
    );
    assert_eq!(
        applied_words(&Applied::Invalid),
        "bingsu: not applied; the prompt keeps the last valid settings\n"
    );
    assert_eq!(
        applied_words(&Applied::Busy),
        "bingsu: saved; another refresh is running, so the next prompt picks it up\n"
    );
    for (a, m) in [
        (Applied::Incomplete, MsgId::ReloadIncomplete),
        (Applied::OverCap, MsgId::ReloadOverCap),
        (
            Applied::Unavailable(MsgId::NoRuntimeRoot),
            MsgId::NoRuntimeRoot,
        ),
    ] {
        assert_eq!(applied_words(&a), format!("{}\n", en(m)));
    }
}

// 이것을 실패시키는 것: 모양만 남긴 설정 폴더의 새 파일에 실행 신뢰를 주는 것(미리보기가 그 파일을 실행 가능하게
// 합침), 보통 폴더의 새 파일을 모양만으로 보는 것.
#[test]
fn the_new_file_takes_the_folder_trust() {
    assert_eq!(new_file_trust(true), Trust::ShapeOnly);
    assert_eq!(new_file_trust(false), Trust::Executable);
}

// 이것을 실패시키는 것: 두 번째 읽기에서 선택 기록을 읽지 못한 것을 "바뀜"이나 "같음"으로 보는 것(시작 때와 같은
// 거부여야 함), 선택의 종류나 경로가 바뀐 것, 출처가 바뀐 것을 같다고 보는 것.
#[test]
fn the_second_reading_is_judged_with_the_choice() {
    use super::super::trust_record::Record;
    use std::path::PathBuf;
    let chosen = |p: &str| {
        Selection::Chosen(Record {
            dev: 1,
            ino: 2,
            path: PathBuf::from(p),
        })
    };
    let none = Selection::None;
    assert_eq!(reread(&none, &none, true), Reread::Same);
    assert_eq!(reread(&none, &none, false), Reread::Changed);
    assert_eq!(
        reread(&none, &Selection::Incomplete, true),
        Reread::Unreadable
    );
    assert_eq!(reread(&none, &chosen("/a"), true), Reread::Changed);
    assert_eq!(reread(&chosen("/a"), &chosen("/b"), true), Reread::Changed);
    assert_eq!(reread(&chosen("/a"), &chosen("/a"), true), Reread::Same);
    let unusable = Selection::Unusable(String::from("x"));
    assert_eq!(reread(&none, &unusable, true), Reread::Changed);
}

// 이것을 실패시키는 것: 다른 사람이 바꿀 수 있는 폴더에 쓰도록 하는 것(편집판이 저장을 말해도 거부해야 함).
#[test]
fn only_a_folder_of_the_user_alone_is_written() {
    assert!(may_write(true));
    assert!(!may_write(false));
}

// 이것을 실패시키는 것: 쓸 수 없는 폴더를 편집판에서도 거부하는 것(읽기 전용으로 보여야 함), 다른 길에서 받아
// 쓰는 것, 쓸 수 있는 폴더를 거부하는 것.
#[test]
fn only_the_editor_shows_a_folder_it_may_not_write() {
    assert!(!refuses_folder(false, Way::Editor));
    assert!(refuses_folder(false, Way::Lines));
    assert!(refuses_folder(false, Way::Given));
    assert!(!refuses_folder(true, Way::Lines));
}

// 이것을 실패시키는 것: init이 고정한 값이 있는 셸과 없는 셸의 안내를 바꾸는 것.
#[test]
fn the_startup_note_says_whether_bingsu_runs_here() {
    assert_eq!(
        startup_note(true),
        "bingsu already runs in this shell or the shell that started it; this line is only for a new setup:"
    );
    assert_eq!(
        startup_note(false),
        "Add this to your shell's startup file to start bingsu:"
    );
}

// 이것을 실패시키는 것: 셸 이름 → 시작 줄 대응(fish만 다른 형식), 모르는 셸에서 한 줄만 내는 것.
#[test]
fn the_startup_line_follows_the_shell() {
    let line = |s: &str| startup_lines(Some(OsStr::new(s)));
    assert_eq!(line("/bin/zsh"), "eval \"$(bingsu init zsh)\"\n");
    assert_eq!(line("/usr/bin/bash"), "eval \"$(bingsu init bash)\"\n");
    assert_eq!(
        line("/opt/homebrew/bin/fish"),
        "bingsu init fish | source\n"
    );
    for unknown in [Some(OsStr::new("/bin/tcsh")), None] {
        let all = startup_lines(unknown);
        assert!(all.contains("# zsh\n") && all.contains("# fish\n") && all.contains("init bash"));
    }
}

fn scratch(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("bingsu-setup-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
    // `open_chain` follows no link, and `/var` is one on macOS.
    p.canonicalize().unwrap()
}

// 이것을 실패시키는 것: 이름 넣기를 `renameat`으로 바꾸는 것(먼저 만들어진 파일을 덮어씀: 검사와 생성 사이
// 경쟁), 만든 파일의 권한이 0600이 아닌 것, 임시 파일을 남기는 것, 이름을 넣은 뒤 그 경로의 폴더가 바뀐 것을
// "썼음"이나 flush 실패로 알리는 것, 그때 넣은 이름을 옛 폴더에 남기는 것, 다시 지우지 못했는데 지웠다고 하는 것
// (지우기 실패를 넣어 시험), 이미 없는 이름을 남았다고 하는 것, 남의 파일이 있을 때 폴더를 flush하는 것. 폴더에 `fsync`하지 않는 것과
// fsync 실패(`Unflushed`)는 시험할 수 없어 제외.
#[test]
fn a_file_that_appeared_first_is_never_replaced() {
    let dir = scratch("race");
    let chain = runtime_root::open_chain(&dir).unwrap();
    // The fixture makes the file after the caller's check, before the link.
    std::fs::write(dir.join(FILE), b"theirs\n").unwrap();
    let got = create(&chain, &dir, "ours\n").unwrap();
    assert_eq!(got, Created::Exists);
    // Someone else's file is not flushed: a folder that would fail it
    // changes nothing.
    let other = scratch("race-other");
    assert_eq!(create(&chain, &other, "ours\n").unwrap(), Created::Exists);
    assert_eq!(std::fs::read(dir.join(FILE)).unwrap(), b"theirs\n");
    let names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, [OsString::from(FILE)], "a temporary file was left");
    // Without a rival the file is made, private, and no temporary stays.
    std::fs::remove_file(dir.join(FILE)).unwrap();
    assert_eq!(create(&chain, &dir, "ours\n").unwrap(), Created::Wrote);
    let meta = std::fs::metadata(dir.join(FILE)).unwrap();
    assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
    assert_eq!(std::fs::read(dir.join(FILE)).unwrap(), b"ours\n");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    // The folder at the path is not the one written in (it was
    // replaced): the file is in the folder of the chain, and says so.
    std::fs::remove_file(dir.join(FILE)).unwrap();
    assert_eq!(create(&chain, &other, "ours\n").unwrap(), Created::Moved);
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        0,
        "taken back, no temporary left"
    );
    // No folder at the path any more: the same.
    let gone = other.join("gone");
    assert_eq!(create(&chain, &gone, "ours\n").unwrap(), Created::Moved);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    // Taking back fails: the file is said to be left, with why. A name
    // that is not there any more counts as taken back.
    let denied = |_: std::os::fd::BorrowedFd<'_>, _: &OsStr| {
        Err(std::io::Error::from_raw_os_error(libc::EACCES))
    };
    let left = create_with(&chain, &gone, "ours\n", denied).unwrap();
    assert!(
        matches!(&left, Created::Left(why) if why.contains("ermission denied")),
        "{left:?}"
    );
    assert_eq!(std::fs::read(dir.join(FILE)).unwrap(), b"ours\n");
    std::fs::remove_file(dir.join(FILE)).unwrap();
    let absent = |_: std::os::fd::BorrowedFd<'_>, _: &OsStr| {
        Err(std::io::Error::from_raw_os_error(libc::ENOENT))
    };
    assert_eq!(
        create_with(&chain, &gone, "ours\n", absent).unwrap(),
        Created::Moved
    );
    std::fs::remove_file(dir.join(FILE)).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&other);
}

// 이것을 실패시키는 것: 파일이 없을 때 `None`이 아닌 것, 링크를 따라가 읽는 것(`O_NOFOLLOW`),
// 파일이 있는데 있다고 알리지 않는 것.
#[test]
fn existing_is_none_only_when_there_is_no_file() {
    let dir = scratch("exists");
    let chain = runtime_root::open_chain(&dir).unwrap();
    assert!(matches!(existing(&chain), Ok(None)));
    std::fs::write(dir.join(FILE), b"icons = \"nerd\"\n").unwrap();
    assert_eq!(
        existing(&chain).unwrap().unwrap(),
        (FILE, b"icons = \"nerd\"\n".to_vec())
    );
    std::fs::remove_file(dir.join(FILE)).unwrap();
    std::os::unix::fs::symlink("/etc/hosts", dir.join(FILE)).unwrap();
    assert!(existing(&chain).is_err(), "a link is not read");
    let _ = std::fs::remove_dir_all(&dir);
}
