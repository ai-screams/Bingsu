//! `bingsu setup`: a first settings file, from two questions at most (icons,
//! background color) asked on the terminal (`/dev/tty`). The file is made
//! only when there is none: a temporary file in the settings folder
//! (`O_EXCL`, 0600), its data and the folder flushed, then `linkat`, which
//! cannot replace a name another process made in the meantime. When the
//! settings file is there, as `config.toml` or as `config.json` (one place,
//! and both names together are refused when settings are read), nothing is
//! written and only the differences from the starter are shown. The shell startup file is never edited: the line to
//! add is the only thing printed on stdout.
//!
//! Exit codes: 0 done (written, or already there), 1 refused or failed,
//! 2 usage, 130 cancelled.
use super::{
    clock::SystemClock,
    config_inspect::{self, Opening, Selection, open_loader},
    config_load::{TwoNames, name_present, pick_name},
    ctx::{self, Applied, EXIT_FAILED, EXIT_USAGE, User},
    group_policy::SystemGroups,
    init::{roots, trusted_env::TrustedEnv},
    messages::{MsgId, en},
    reload,
    runtime_root::{self, Chain, RootError},
    setup_screen::{self, Ended},
    setup_sources::{NewFile, Sources, Tape},
    sys,
    tty::{Answer, Tty},
};
use bingsu_core::color::osc11::{is_light, parse_osc11};
use bingsu_core::color::sgr::ColorDepth;
use bingsu_core::config::compile::BUILTIN_TOML;
use bingsu_core::config::source::Trust;
use bingsu_core::config::starter::{Choices, Icons, Mode, differences, starter};
use bingsu_core::fs_trust::Last;
use bingsu_core::icons::{IconSet, lookup};
use bingsu_core::setup_editor::model::{Given, Target};
use bingsu_core::setup_editor::screen::too_small;
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::ExitCode;

const FILE: &str = "config.toml";
/// The names of the one place `setup` writes: the file it makes, and the
/// JSON name that stands in the same place.
const NAMES: [&str; 2] = [FILE, "config.json"];
const CANCELLED: u8 = 130;

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Args {
    yes: bool,
    /// The line questions even where the editor could be drawn.
    plain: bool,
    /// The editor's opening drawn still (its end frame).
    no_motion: bool,
    icons: Option<Icons>,
    mode: Option<Mode>,
}

pub(super) fn parse(args: &[OsString]) -> Result<Args, String> {
    let mut out = Args::default();
    let mut it = args.iter().map(|a| a.to_str());
    while let Some(word) = it.next() {
        match word {
            Some("--yes") => out.yes = true,
            Some("--plain") => out.plain = true,
            Some("--no-motion") => out.no_motion = true,
            Some("--icons") => {
                let v = it.next().flatten().and_then(Icons::parse);
                out.icons = Some(v.ok_or("--icons takes nerd, light, unicode or ascii")?);
            }
            Some("--mode") => {
                let v = it.next().flatten().and_then(Mode::parse);
                out.mode = Some(v.ok_or("--mode takes auto, dark or light")?);
            }
            _ => return Err(super::usage::line(&["setup"])),
        }
    }
    Ok(out)
}

/// Without a terminal there is no one to ask: all three arguments must be
/// there (the defaults are never chosen silently, and `OSC 11` cannot be
/// asked). Names what is missing.
fn complete(a: &Args) -> Result<Choices, String> {
    let mut missing = Vec::new();
    if !a.yes {
        missing.push("--yes");
    }
    if a.icons.is_none() {
        missing.push("--icons");
    }
    if a.mode.is_none() {
        missing.push("--mode");
    }
    match (a.icons, a.mode) {
        (Some(icons), Some(mode)) if a.yes => Ok(Choices { icons, mode }),
        _ => Err(format!(
            "bingsu setup: there is no terminal to ask, so it needs {} too\n{}",
            missing.join(", "),
            super::usage::line(&["setup"])
        )),
    }
}

/// How the choices are made when there is a terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    /// All three given: nothing is asked.
    Given,
    /// The line questions: asked for, or a terminal the editor cannot draw
    /// on (no name, `dumb`, smaller than the editor, or of unknown size).
    Lines,
    /// The one-screen editor.
    Editor,
}

fn way(a: &Args, term: Option<&OsStr>, size: Option<(u16, u16)>) -> Way {
    if a.yes && a.icons.is_some() && a.mode.is_some() {
        return Way::Given;
    }
    let named = term.is_some_and(|t| !t.is_empty() && t != "dumb");
    let fits = size.is_some_and(|(cols, rows)| !too_small(cols, rows));
    if a.plain || !named || !fits {
        Way::Lines
    } else {
        Way::Editor
    }
}

fn yes(answer: Option<String>, default: bool) -> Option<bool> {
    match answer?.as_str() {
        "" => Some(default),
        "y" | "yes" => Some(true),
        "n" | "no" => Some(false),
        _ => Some(default),
    }
}

/// Question one: can the user see Nerd Font glyphs? `None`: cancelled.
fn ask_icons(tty: &Tty) -> Option<Icons> {
    let sample: String = ["sep.triangle.r", "readonly", "char.ok"]
        .iter()
        .filter_map(|n| lookup(n))
        .map(|i| format!("  {}", i.glyph(IconSet::Nerd)))
        .collect();
    tty.say(&format!(
        "These should look like three small symbols, not boxes or blanks:\n{sample}\nCan you see them? [Y/n] "
    ));
    Some(if yes(tty.line(), true)? {
        Icons::Nerd
    } else {
        Icons::Unicode
    })
}

/// Question two: the color mode. The terminal is asked for its background
/// first; a missing or unreadable answer leaves the question open.
fn ask_mode(tty: &Tty) -> Option<Mode> {
    let detected = match tty.ask_background() {
        Ok(Answer::Reply(b)) => {
            parse_osc11(&b).map(|c| if is_light(c) { Mode::Light } else { Mode::Dark })
        }
        Ok(Answer::Cancelled) => return None,
        Ok(Answer::Silent) | Err(_) => None,
    };
    let (default, note) = match detected {
        Some(m) => (m, format!(" (the terminal looks {})", m.word())),
        None => (Mode::Auto, " (the terminal did not say)".to_owned()),
    };
    tty.say(&format!(
        "Color mode{note}: [a]uto, [d]ark or [l]ight? [{}] ",
        &default.word()[..1]
    ));
    Some(match tty.line()?.as_str() {
        "a" | "auto" => Mode::Auto,
        "d" | "dark" => Mode::Dark,
        "l" | "light" => Mode::Light,
        _ => default,
    })
}

/// The line that starts bingsu in the shell named by `$SHELL`, or all three.
fn startup_lines(shell: Option<&OsStr>) -> String {
    use std::os::unix::ffi::OsStrExt;
    let base = shell.map(|s| s.as_bytes().rsplit(|&b| b == b'/').next().unwrap_or(b""));
    let line = |name: &str| match name {
        "fish" => "bingsu init fish | source".to_owned(),
        n => format!("eval \"$(bingsu init {n})\""),
    };
    match base {
        Some(b"zsh") => line("zsh") + "\n",
        Some(b"bash") => line("bash") + "\n",
        Some(b"fish") => line("fish") + "\n",
        _ => ["zsh", "bash", "fish"]
            .iter()
            .map(|n| format!("# {n}\n{}\n", line(n)))
            .collect(),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Created {
    Wrote,
    /// The file is there, but the folder could not be flushed: the name may
    /// not survive a crash.
    Unflushed,
    /// The folder found at the start is not the one at its path any more
    /// (or could not be confirmed): the file was taken back out of it.
    Moved,
    /// As `Moved`, but taking the file back failed (why): it is still in
    /// the folder found at the start.
    Left(String),
    /// `config.toml` appeared between the check and the link.
    Exists,
}

fn unique_name() -> OsString {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    format!(".{FILE}.setup-{}-{nanos}", std::process::id()).into()
}

/// `fsync` of the folder `chain` ends in. Opened again by its name with
/// `O_RDONLY | O_DIRECTORY`: on Linux a folder kept open as a search-only
/// (`O_PATH`) descriptor, as `open_chain` keeps it, cannot be synced
/// (EBADF). The folder found must be the one in the chain.
fn sync_folder(chain: &Chain, dir: &Path) -> Result<(), Created> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    // A folder that cannot be confirmed as the chain's counts as another:
    // only a failed `fsync` is a flush failure.
    let folder = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .map_err(|_| Created::Moved)?;
    let (Ok(a), Ok(b)) = (folder.metadata(), chain.last().metadata()) else {
        return Err(Created::Moved);
    };
    if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
        return Err(Created::Moved);
    }
    folder.sync_all().map_err(|_| Created::Unflushed)
}

/// Temporary file, data flushed, `linkat`, then the folder flushed. An error
/// means no file was made.
fn create(chain: &Chain, dir_path: &Path, text: &str) -> std::io::Result<Created> {
    create_with(chain, dir_path, text, sys::unlink_at)
}

/// `create`, taking a mislaid name back with `take_back` (a test makes it
/// fail).
fn create_with(
    chain: &Chain,
    dir_path: &Path,
    text: &str,
    take_back: impl Fn(std::os::fd::BorrowedFd<'_>, &OsStr) -> std::io::Result<()>,
) -> std::io::Result<Created> {
    let dir = chain.last();
    let tmp = unique_name();
    let file = sys::create_file_at(dir.as_fd(), &tmp, 0o600)?;
    let made = (|| {
        if sys::write_fd(file.as_raw_fd(), text.as_bytes()) != sys::WriteOutcome::Done {
            return Err(std::io::Error::other("write"));
        }
        file.sync_all()?;
        match sys::link_at(dir.as_fd(), &tmp, OsStr::new(FILE)) {
            Ok(()) => Ok(Created::Wrote),
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(Created::Exists),
            Err(e) => Err(e),
        }
    })();
    let _ = sys::unlink_at(dir.as_fd(), &tmp);
    let made = made?;
    match (made, sync_folder(chain, dir_path)) {
        // The name went into a folder no longer at its path: take it back,
        // so nothing setup wrote stays where the reader does not look.
        // Taken back only when the name is gone: unlinked, or not there.
        (Created::Wrote, Err(Created::Moved)) => {
            Ok(match take_back(dir.as_fd(), OsStr::new(FILE)) {
                Ok(()) => Created::Moved,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Created::Moved,
                Err(e) => Created::Left(e.to_string()),
            })
        }
        (Created::Wrote, Err(other)) => Ok(other),
        (made, _) => Ok(made),
    }
}

/// The settings file already in the place, under either of its names
/// (`config.toml` first), with its bytes (capped). `Ok(None)` when there is
/// none; an error when something is there that is not a plain file.
/// 이것을 실패시키는 것: `config.json`을 보지 않는 것(그 곁에 `config.toml`을 만들어 다음 읽기가 E308로 멈춤).
fn existing(chain: &Chain) -> std::io::Result<Option<(&'static str, Vec<u8>)>> {
    let cap = bingsu_core::config::tree::FILE_BYTES_MAX as u64;
    for name in NAMES {
        match sys::open_data_at_nofollow(chain.last().as_fd(), OsStr::new(name)) {
            Ok(f) => {
                let mut bytes = Vec::new();
                f.take(cap + 1).read_to_end(&mut bytes)?;
                return Ok(Some((name, bytes)));
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

/// Says that the settings file `path` is there and nothing was written,
/// and how its `bytes` (when they could be read) differ from the choices.
fn report_existing(path: &Path, bytes: Option<&[u8]>, c: Choices) {
    use std::os::unix::ffi::OsStrExt;
    eprintln!(
        "bingsu: {} is already there, so nothing was written.",
        ctx::show(path)
    );
    let format = bingsu_core::config::tree::format_of(path.as_os_str().as_bytes());
    match bytes {
        Some(b) if b.len() <= bingsu_core::config::tree::FILE_BYTES_MAX => {
            match differences(format, b, c) {
                Some(d) if d.is_empty() => eprintln!("It already has the choices you made."),
                Some(d) => {
                    eprintln!("It differs from your choices here:");
                    for line in d {
                        eprintln!("  {line}");
                    }
                    eprintln!(
                        "Edit it yourself to change them; `bingsu config check` checks the result."
                    );
                }
                None => eprintln!("It does not parse; `bingsu config check` says where."),
            }
        }
        _ => eprintln!("It could not be read to compare."),
    }
}

/// `report_existing` for what `existing` found in `dir`; a read error is
/// named after the file `setup` would have written.
fn report_found(dir: &Path, found: std::io::Result<Option<(&'static str, Vec<u8>)>>, c: Choices) {
    match found {
        Ok(Some((name, b))) => report_existing(&dir.join(name), Some(&b), c),
        _ => report_existing(&dir.join(FILE), None, c),
    }
}

fn refuse(what: &str) -> ExitCode {
    eprintln!("bingsu setup: {what}");
    ctx::code(EXIT_FAILED)
}

/// The roots `init` pinned in the shell that ran `setup`, re-checked now;
/// `None` before `init` (then the folders come from the environment,
/// without the warning other commands give: that is the usual time to run
/// `setup`).
fn pinned(user: &User, runs_here: bool) -> Result<Option<roots::Roots>, (String, u8)> {
    if runs_here {
        ctx::pinned_roots(user)
    } else {
        Ok(None)
    }
}

/// One reading of every settings source, as the reader makes it now.
fn read_sources(user: &User, env: &TrustedEnv, runs_here: bool) -> Result<(Opening, Tape), String> {
    let mut opening =
        open_loader(user, env, pinned(user, runs_here).map_err(|(t, _)| t)?).map_err(|(t, _)| t)?;
    let roots = opening.loader.roots(BUILTIN_TOML.as_bytes());
    let (tape, _) = Tape::read(roots, &mut opening.loader, ctx::version());
    Ok((opening, tape))
}

/// What a failed second reading says: nothing was written, and the keys
/// the file would have had, so they can be chosen again.
fn changed_words(text: &str) -> String {
    let mut out = String::from(
        "bingsu: settings changed while you edited; nothing written.\nThese are the keys it would have written:\n",
    );
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        out.push_str("  ");
        out.push_str(&bingsu_core::sanitize::sanitize(line.as_bytes()));
        out.push('\n');
    }
    out
}

/// What `setup` says after publishing the settings with its new file.
fn applied_words(a: &Applied) -> String {
    match a {
        Applied::Published { left_out, .. } => {
            let mut text = String::from("bingsu: applied; the next prompt shows it\n");
            for p in left_out {
                text.push_str(&format!(
                    "bingsu: left out, nothing in it runs: {}\n",
                    ctx::show(p)
                ));
            }
            text
        }
        Applied::Invalid => NOT_APPLIED.to_owned(),
        Applied::Busy => String::from(
            "bingsu: saved; another refresh is running, so the next prompt picks it up\n",
        ),
        other => match reload::report(other, "applied") {
            Ok(text) => text,
            Err((text, _)) => format!("{text}\n"),
        },
    }
}

const UNREAD_CHOICE: &str =
    "the settings choice could not be read, so nothing was written. Run: bingsu config path";

/// What the second reading says of the first.
#[derive(Debug, PartialEq, Eq)]
enum Reread {
    Same,
    /// A source or the settings choice changed (another kind, another file).
    Changed,
    /// The settings choice could not be read: refused as at the start.
    Unreadable,
}

fn reread(start: &Selection, now: &Selection, same_sources: bool) -> Reread {
    if *now == Selection::Incomplete {
        Reread::Unreadable
    } else if same_sources && now == start {
        Reread::Same
    } else {
        Reread::Changed
    }
}

const NOT_APPLIED: &str = "bingsu: not applied; the prompt keeps the last valid settings\n";
const LOADS_LATER: &str = "bingsu: the new look shows once your shell loads bingsu\n";
const DOCTOR: &str = "Line ends look off? `bingsu doctor` checks the character widths.";

/// After the file is written: the same check as `config check` (its output
/// only when the settings are not valid), then, in a shell that already
/// runs bingsu, the same publication as `reload`, under the commands'
/// deadline. Says what came of it; the file stays either way.
fn apply_written(exe: &OsStr, user: &User, env: &TrustedEnv, runs_here: bool) {
    // A reading earlier in this process may have left the refused latch.
    let _ = super::io_meter::take_refused();
    let started = ctx::start();
    let deadline = match ctx::arm_deadline_ending(
        ctx::COMMAND_LIMIT,
        format!("{}\n", en(MsgId::DeadlineReached)),
        0,
    ) {
        Ok(d) => d,
        Err(_) => {
            eprintln!(
                "bingsu: the deadline watchdog could not start, so the file was not checked or applied; run: bingsu reload"
            );
            return;
        }
    };
    deadline.selection_saved();
    let valid = match pinned(user, runs_here)
        .and_then(|p| config_inspect::check_report_with(user, env, p))
    {
        Ok((_, 0)) => true,
        Ok((shown, _)) => {
            eprint!("{shown}");
            false
        }
        Err((text, _)) => {
            eprintln!("{text}");
            false
        }
    };
    if !runs_here {
        eprint!("{}", if valid { LOADS_LATER } else { NOT_APPLIED });
        return;
    }
    let (Some(started), Ok(Some(roots))) = (started, ctx::pinned_roots(user)) else {
        eprintln!("{}", en(MsgId::ReloadIncomplete));
        return;
    };
    let applied = ctx::apply(Path::new(exe), &roots, user, started, &mut SystemClock);
    eprint!("{}", applied_words(&applied));
}

pub fn run(exe: &OsStr, args: &[OsString]) -> ExitCode {
    let args = match parse(args) {
        Ok(a) => a,
        Err(text) => {
            eprintln!("{text}");
            return ctx::code(EXIT_USAGE);
        }
    };
    let tty = Tty::open();
    // No terminal: everything must be given, and nothing is asked.
    let given = if tty.is_none() {
        match complete(&args) {
            Ok(c) => Some(c),
            Err(text) => {
                eprintln!("{text}");
                return ctx::code(EXIT_USAGE);
            }
        }
    } else {
        None
    };
    let Some(user) = User::current() else {
        return refuse("the account or its home folder cannot be read");
    };
    let env = TrustedEnv::capture();
    // `init` pinned roots in this shell (or the one that started it).
    let runs_here = TrustedEnv::pinned_roots().is_some();
    let written = match pinned(&user, runs_here) {
        Ok(Some(roots::Roots {
            config: Some(pin), ..
        })) => pin.written,
        Ok(_) => roots::config_candidate(&env, &user.pw.home),
        Err((text, _)) => {
            eprintln!("{text}");
            return ctx::code(EXIT_FAILED);
        }
    };
    let Some(dir) = roots::canonical_lenient(&written) else {
        return refuse("the settings folder cannot be placed (a `..` in its path?)");
    };
    let mut groups = SystemGroups::new(&user.pw.name);
    let (chain, mine) = match runtime_root::open_chain(&dir) {
        Ok(chain) => {
            let mine = folder_is_mine(&chain, &user, &mut groups);
            (Some(chain), mine)
        }
        Err(RootError::Open { errno, .. }) if errno == libc::ENOENT => (None, true),
        Err(_) => return refuse(&format!("{} cannot be used", ctx::show(&dir))),
    };
    let not_mine = || {
        refuse(&format!(
            "{} is not a folder only you can change; fix that first",
            ctx::show(&dir)
        ))
    };
    // The settings as the reader reads them now, before anything is asked.
    let (opening, start) = match read_sources(&user, &env, runs_here) {
        Ok(r) => r,
        // The reader leaves out a settings folder others can change.
        Err(_) if !mine => return not_mine(),
        Err(text) => {
            eprintln!("{text}");
            return ctx::code(EXIT_FAILED);
        }
    };
    // With a `config use` record the reader reads the chosen file in the
    // place of the folder's own: that is the settings file.
    let chosen = match &opening.selection {
        Selection::Incomplete => return refuse(UNREAD_CHOICE),
        Selection::Chosen(r) if !name_present(&r.path) => {
            eprintln!(
                "bingsu: your chosen settings file {} is missing; run bingsu config use again",
                ctx::show(&r.path)
            );
            return ctx::code(EXIT_FAILED);
        }
        Selection::Chosen(r) => Some(r.path.clone()),
        Selection::None | Selection::Unusable(_) => None,
    };

    let way = match &tty {
        None => Way::Given,
        Some(t) => way(
            &args,
            TrustedEnv::term().as_deref(),
            t.size().map(|s| (s.cols, s.rows)),
        ),
    };
    // An existing settings file: the editor shows what to change in it,
    // and nothing is written. A place that holds both names is an error
    // the reader stops at (E308).
    if chosen.is_none()
        && pick_name([&dir.join(FILE), &dir.join(NAMES[1])], name_present) == TwoNames::Both
    {
        eprintln!(
            "bingsu: {} and {} are both here, so no file is opened. Keep one of them (bingsu help E308)",
            ctx::show(&dir.join(FILE)),
            ctx::show(&dir.join(NAMES[1]))
        );
        return ctx::code(EXIT_FAILED);
    }
    let place = chosen.clone().or_else(|| {
        match pick_name([&dir.join(FILE), &dir.join(NAMES[1])], name_present) {
            TwoNames::First => Some(dir.join(FILE)),
            TwoNames::Second => Some(dir.join(NAMES[1])),
            TwoNames::Neither | TwoNames::Both => None,
        }
    });
    if let (Some(place), Some(t), Way::Editor) = (&place, &tty, way)
        && let Some(code) = edit_existing(t, &start, place, &user, &args, mine, runs_here)
    {
        return code;
    }
    if let Some(file) = chosen {
        use std::os::unix::ffi::OsStrExt;
        let choices = match choose(tty.as_ref(), given, &args) {
            Ok(c) => c,
            Err(code) => return code,
        };
        let bytes = start.root_bytes(file.as_os_str().as_bytes());
        report_existing(&file, bytes, choices);
        return finish(runs_here);
    }
    let path = dir.join(FILE);

    if refuses_folder(mine, way) {
        return not_mine();
    }
    if let Some(chain) = &chain {
        match existing(chain) {
            Ok(None) => {}
            other => {
                let choices = match choose(tty.as_ref(), given, &args) {
                    Ok(c) => c,
                    Err(code) => return code,
                };
                report_found(&dir, other, choices);
                return finish(runs_here);
            }
        }
    }
    let file = NewFile {
        display: opening
            .root
            .join(FILE)
            .into_os_string()
            .into_encoded_bytes(),
        trust: new_file_trust(opening.shape_only),
    };
    let selection = opening.selection.clone();
    let root_at_start = opening.root.clone();
    drop(opening);
    let sources = Sources::new(start, file, ctx::version());

    // The choices: the editor, the line questions, or all given.
    let (text, choices) = match (&tty, way) {
        (Some(t), Way::Editor) => {
            let display = sources_path(&dir);
            let ended = edit_with(t, &sources, &display, Target::New, &user, &args, mine);
            match ended {
                // The editor saves nothing in a folder setup may not
                // write; should it ever say to, the write is refused here.
                Ended::Write { .. } if !may_write(mine) => return not_mine(),
                Ended::Write { text, choices } => (text, choices),
                Ended::Quit => {
                    eprintln!("bingsu: nothing written.");
                    return finish(runs_here);
                }
                Ended::Cancelled => return cancelled(),
                Ended::Lost(why) => {
                    return refuse(&format!("{why}; nothing was written"));
                }
                Ended::NotLoaded(why) => {
                    not_loaded(
                        "nothing was written.",
                        "setup cannot tell what a new file would change",
                        &why,
                    );
                    return finish(runs_here);
                }
                // A new file's save screen writes.
                Ended::Report { .. } => return ctx::code(EXIT_FAILED),
            }
        }
        _ => {
            let choices = match choose(tty.as_ref(), given, &args) {
                Ok(c) => c,
                Err(code) => return code,
            };
            // Ask before the first write, unless told to go ahead.
            if !args.yes
                && let Some(t) = &tty
            {
                t.say(&format!("Write {}? [Y/n] ", ctx::show(&path)));
                match yes(t.line(), true) {
                    Some(true) => {}
                    Some(false) => {
                        eprintln!("bingsu: nothing written.");
                        return finish(runs_here);
                    }
                    None => return cancelled(),
                }
            }
            (starter(choices), choices)
        }
    };
    // Anything but all three choices with `--yes` asked on a terminal (no
    // terminal needs all three).
    let asked = way != Way::Given;

    // The settings read again: what the choices were made against must
    // still be what the reader reads.
    // The choice of settings file is part of what was read: `config use`
    // can move the reader to a file already read, with the same sources.
    let root_now = match read_sources(&user, &env, runs_here) {
        // What was chosen on a whole reading is not saved on one that is not.
        // 이것을 실패시키는 것: 저장 직전 읽기가 다 읽지 못했는데 쓰는 것
        // (test_settings_not_read_whole_before_the_save_stop_it).
        Ok((_, now)) if sources.complete() && !now.complete() => {
            return refuse("the settings could not all be read again, so nothing was written");
        }
        Ok((again, now)) => match reread(&selection, &again.selection, sources.unchanged(&now)) {
            Reread::Same => again.root,
            Reread::Unreadable => return refuse(UNREAD_CHOICE),
            Reread::Changed => {
                eprint!("{}", changed_words(&text));
                return ctx::code(EXIT_FAILED);
            }
        },
        Err(why) => {
            eprintln!("{why}");
            return refuse("the settings could not be read again, so nothing was written");
        }
    };
    let folder_changed = || {
        refuse(&format!(
            "the settings folder {} changed while you edited, so nothing was written",
            ctx::show(&dir)
        ))
    };
    // The folder the reader reads now must be the one setup found, and the
    // path the settings folder was named by must lead there now: a link on
    // that path pointed elsewhere meanwhile moves the reader, not the folder
    // setup holds.
    if root_now != root_at_start || roots::canonical_lenient(&written).as_ref() != Some(&dir) {
        return folder_changed();
    }
    let chain = match chain {
        // The folder found at the start must still be the one at its path,
        // and still the user's alone: one put in its place meanwhile would
        // take the file that the reader then does not read.
        Some(c) => match runtime_root::open_chain(&dir) {
            Ok(now) if same_folder(&c, &now) && folder_is_mine(&now, &user, &mut groups) => c,
            _ => return folder_changed(),
        },
        None => match runtime_root::ensure_root(&dir, user.me, &mut groups, Last::Mine) {
            Ok(c) => c,
            Err(_) => return refuse(&format!("{} cannot be made", ctx::show(&dir))),
        },
    };
    // From the temporary file to its removal nothing ends the process: a
    // Ctrl-C or a TERM then comes after.
    let Ok(held) = sys::hold_signals() else {
        return refuse("the interrupt signals could not be held, so nothing was written");
    };
    let made = create(&chain, &dir, &text);
    let said = |made: &Created| match made {
        Created::Unflushed => format!(
            "bingsu: wrote {}, but the folder could not be flushed; it may not survive a crash",
            ctx::show(&path)
        ),
        _ => format!("bingsu: wrote {}", ctx::show(&path)),
    };
    // A signal that came while the file was made ends the process once the
    // mask goes back, with its usual status: the file and its startup line
    // go out first, so what was written is said.
    let early = match &made {
        Ok(m @ (Created::Wrote | Created::Unflushed)) if sys::held_pending() => {
            eprintln!("{}", said(m));
            Some(finish_after(runs_here, Some(&path)))
        }
        _ => None,
    };
    drop(held);
    match made {
        Ok(m @ (Created::Wrote | Created::Unflushed)) => {
            if early.is_none() {
                eprintln!("{}", said(&m));
            }
        }
        Ok(Created::Moved) => {
            return refuse(&format!(
                "the settings folder {} changed while the file was written, so it was taken back; nothing was written",
                ctx::show(&dir)
            ));
        }
        Ok(Created::Left(why)) => {
            return refuse(&format!(
                "the settings folder {} changed while the file was written, and the file could not be taken back ({}); it is left as {FILE} in the folder that was at {} when setup started",
                ctx::show(&dir),
                bingsu_core::sanitize::sanitize(why.as_bytes()),
                ctx::show(&dir)
            ));
        }
        Ok(Created::Exists) => {
            report_found(&dir, existing(&chain), choices);
            return finish(runs_here);
        }
        Err(_) => return refuse(&format!("{} could not be written", ctx::show(&path))),
    }
    // The startup line goes out first: the deadline below may end the
    // process.
    let code = early.unwrap_or_else(|| finish_after(runs_here, Some(&path)));
    apply_written(exe, &user, &env, runs_here);
    if asked {
        eprintln!("{DOCTOR}");
    }
    code
}

/// Whether nobody but the user (and root) can change the folder `chain`
/// ends in or a folder above it.
fn folder_is_mine(chain: &Chain, user: &User, groups: &mut SystemGroups) -> bool {
    let local = sys::fd_is_local(chain.last().as_raw_fd());
    bingsu_core::fs_trust::walk_verdict(&chain.facts, user.me, Last::Mine, local, groups).is_ok()
}

/// Whether two chains end in the same folder (device and inode).
fn same_folder(a: &Chain, b: &Chain) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (a.last().metadata(), b.last().metadata()) {
        (Ok(x), Ok(y)) => (x.dev(), x.ino()) == (y.dev(), y.ino()),
        _ => false,
    }
}

/// The trust the reader will give the new file: that of the pinned
/// settings folder, where nothing runs when it is kept for its shape only.
fn new_file_trust(shape_only: bool) -> Trust {
    if shape_only {
        Trust::ShapeOnly
    } else {
        Trust::Executable
    }
}

/// A settings folder setup may not write (`mine` false) is refused, except
/// by the editor: it shows a folder the reader reads (its owner or members
/// could not all be confirmed) read-only.
fn refuses_folder(mine: bool, way: Way) -> bool {
    !mine && way != Way::Editor
}

/// The name the loader gives the settings folder's new file.
fn sources_path(dir: &Path) -> Vec<u8> {
    dir.join(FILE).into_os_string().into_encoded_bytes()
}

/// The editor on the terminal `t` for the settings file `path` (as the
/// loader names it).
fn edit_with(
    t: &Tty,
    sources: &Sources,
    path: &[u8],
    target: Target,
    user: &User,
    args: &Args,
    mine: bool,
) -> Ended {
    let (_, colorterm, no_color) = TrustedEnv::terminal();
    let truecolor = colorterm
        .as_deref()
        .is_some_and(|v| matches!(v.as_encoded_bytes(), b"truecolor" | b"24bit"));
    let here = std::env::current_dir().unwrap_or_default();
    let folder = setup_screen::sample_folder(TrustedEnv::pwd().as_deref(), &here);
    let host = sys::host_name();
    let colorfgbg = TrustedEnv::terminal_hints().0;
    let start = setup_screen::Start {
        sources,
        path,
        folder: folder.as_os_str().as_encoded_bytes(),
        home: user.pw.home.as_os_str().as_encoded_bytes(),
        host: host.as_deref(),
        colorfgbg: colorfgbg.as_deref(),
        depth: if truecolor {
            ColorDepth::TrueColor
        } else {
            ColorDepth::Ansi256
        },
        mono: no_color,
        still: args.no_motion,
        read_only: !mine,
        given: Given {
            icons: args.icons,
            mode: args.mode,
        },
        target,
    };
    setup_screen::edit(t, &start)
}

/// The editor for the existing settings file the reader reads in the
/// settings place (the chosen one, else the folder's own): what to change
/// in it goes to stderr once the editor is left, the file stays as it was.
/// A file the reader could not read opens no editor: its reason, then the
/// startup line. `None`: the reading has no such file (it went meanwhile);
/// the caller goes on the way it did before.
fn edit_existing(
    t: &Tty,
    start: &Tape,
    place: &Path,
    user: &User,
    args: &Args,
    mine: bool,
    runs_here: bool,
) -> Option<ExitCode> {
    let (key, display, why) = start.settings_root(place)?;
    // Nothing to show against: no editor and no questions, the reader's
    // reason instead.
    if let Some(why) = why {
        eprintln!(
            "bingsu: {} is already there, so nothing was written.",
            ctx::show(Path::new(std::ffi::OsStr::from_bytes(display)))
        );
        eprintln!(
            "It could not be read to compare: {}.",
            bingsu_core::sanitize::sanitize(why.as_bytes())
        );
        return Some(finish(runs_here));
    }
    let format = bingsu_core::config::tree::format_of(display);
    let display = display.to_vec();
    let sources = Sources::existing(start.clone(), key, ctx::version())?;
    Some(
        match edit_with(
            t,
            &sources,
            &display,
            Target::Existing(format),
            user,
            args,
            mine,
        ) {
            Ended::Report { lines, changes } => {
                let mut lines = lines.into_iter();
                if let Some(title) = lines.next() {
                    eprintln!("bingsu: {title}");
                }
                // The title names the file the link leads to.
                if let Some(link) = link_note(place, &display) {
                    eprintln!("{link}");
                }
                for line in lines {
                    eprintln!("{line}");
                }
                if changes {
                    eprintln!("Edit it yourself: bingsu config edit");
                }
                finish(runs_here)
            }
            Ended::Quit => {
                eprintln!("bingsu: nothing written.");
                finish(runs_here)
            }
            Ended::Cancelled => cancelled(),
            Ended::Lost(why) => refuse(&format!("{why}; nothing was written")),
            Ended::NotLoaded(why) => {
                let lead = format!(
                    "{} is already there, so nothing was written.",
                    ctx::show(Path::new(std::ffi::OsStr::from_bytes(&display)))
                );
                not_loaded(&lead, "there is nothing to compare it with", &why);
                finish(runs_here)
            }
            // An existing file's save screen writes nothing.
            Ended::Write { .. } => ctx::code(EXIT_FAILED),
        },
    )
}

/// What setup says when the settings do not load (`Ended::NotLoaded`):
/// `lead` after `bingsu: `, why that stops it, the reader's first problem
/// `why` (rendered and cleaned), and where to see every problem.
fn not_loaded(lead: &str, stops: &str, why: &str) {
    eprintln!("bingsu: {lead}");
    eprintln!("The settings do not load now, so {stops}:");
    eprintln!("{why}");
    eprintln!("`bingsu config check` lists every problem.");
}

/// When the settings file `place` is a link (its folder resolved, the
/// name is not the file the reader read, `display`): which file that is.
fn link_note(place: &Path, display: &[u8]) -> Option<String> {
    let name = place.file_name()?;
    let through = roots::canonical_lenient(place.parent()?)?.join(name);
    (through.as_os_str().as_bytes() != display).then(|| {
        format!(
            "{} is a link to {}.",
            ctx::show(place),
            ctx::show(Path::new(std::ffi::OsStr::from_bytes(display)))
        )
    })
}

/// Whether setup may write into the settings folder: only one nobody but
/// the user (and root) can change.
fn may_write(mine: bool) -> bool {
    mine
}

/// The two choices: all given, or the line questions for what is not.
fn choose(tty: Option<&Tty>, given: Option<Choices>, args: &Args) -> Result<Choices, ExitCode> {
    match (tty, given) {
        (_, Some(c)) => Ok(c),
        (Some(t), None) => {
            let icons = match args.icons {
                Some(i) => i,
                None => ask_icons(t).ok_or_else(cancelled)?,
            };
            let mode = match args.mode {
                Some(m) => m,
                None => ask_mode(t).ok_or_else(cancelled)?,
            };
            Ok(Choices { icons, mode })
        }
        (None, None) => Err(ctx::code(EXIT_USAGE)),
    }
}

fn cancelled() -> ExitCode {
    eprintln!("bingsu: cancelled, nothing written.");
    ExitCode::from(CANCELLED)
}

/// What the startup line is for: a shell `init` already ran in (or its
/// parent) has the roots it pinned.
fn startup_note(runs_here: bool) -> &'static str {
    if runs_here {
        "bingsu already runs in this shell or the shell that started it; this line is only for a new setup:"
    } else {
        "Add this to your shell's startup file to start bingsu:"
    }
}

/// The startup line on stdout, and a word on stderr about what it is.
/// Standard output is the command's product: when it does not take the
/// line, setup ends with 1 even after writing the file (a script reading
/// the line must learn it got none), and says on stderr what was written
/// and what the line is.
fn finish(runs_here: bool) -> ExitCode {
    finish_after(runs_here, None)
}

/// `finish` once `wrote` was written.
fn finish_after(runs_here: bool, wrote: Option<&Path>) -> ExitCode {
    let shell = TrustedEnv::login_shell();
    eprintln!("{}", startup_note(runs_here));
    let lines = startup_lines(shell.as_deref());
    if ctx::print(&lines) {
        ExitCode::SUCCESS
    } else {
        eprint!("{}", unprinted_words(wrote, &lines));
        ExitCode::from(1)
    }
}

fn unprinted_words(wrote: Option<&Path>, lines: &str) -> String {
    let file = wrote.map_or_else(String::new, |p| {
        format!("{} was written, but ", ctx::show(p))
    });
    format!("bingsu: {file}standard output did not take the startup line; it is:\n{lines}")
}

#[cfg(test)]
mod tests;
