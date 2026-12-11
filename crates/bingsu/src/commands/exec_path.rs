//! Sanitized `PATH` and executable lookup for user commands and builtin
//! probes. The rules are `bingsu_core::command::path` and
//! `bingsu_core::fs_trust`; this file walks the file system one name at a
//! time through held descriptors and hands them the facts.
//!
//! The helper resolves; the relay, which cannot ask the group database,
//! runs only the canonical path it is given, refuses any symlink on it and
//! accepts group write only for the pin found here.
//! Ancestor folders get no pin: the walk below found that only root, the
//! user or a cleared group can change them, so between this check and the
//! relay's exec nobody else can swap a name on the way.
use crate::commands::group_policy::Recording;
use crate::commands::sys;
use bingsu_core::command::path::{
    self as rule, Candidate, ExecPin, Head, Name, SHEBANG_MAX, Shebang,
};
use bingsu_core::fs_trust::{GroupOracle, NextOwner, ancestor_verdict};
use bingsu_core::handoff::Interpreter;
use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::os::fd::AsFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};

/// The same bound Linux uses for one path lookup (MAXSYMLINKS).
const LINKS_MAX: usize = 40;
/// Folders held open at once by one walk.
const DEPTH_MAX: usize = 256;

/// The executable to run: its canonical path and, when it is group-writable,
/// the pin the relay compares against; for a `#!` script, its interpreter.
#[derive(Debug, PartialEq, Eq)]
pub struct Found {
    pub executable: PathBuf,
    pub pin: Option<ExecPin>,
    pub interpreter: Option<Interpreter>,
}

/// `S_ISUID | S_ISGID`, as `st_mode` bits (libc's are `u16` on macOS).
const SET_ID_BITS: u32 = 0o6000;

#[derive(Debug, PartialEq, Eq)]
pub enum Miss {
    /// No such name on the way, or the lookup found no executable.
    Absent,
    /// A link, folder or file on the way someone else can change, or one
    /// the rules could not decide, or a name that cannot be looked up.
    Refused,
    /// A setuid or setgid file, or one with file capabilities:
    /// refused like `Refused`, with its own reason for `config check`.
    SetId,
}

struct Folder {
    file: File,
    id: rule::Id,
    /// The duty this folder leaves for its next entry (sticky `/tmp`).
    next: NextOwner,
}

enum End {
    Folder {
        chain: Vec<rule::Id>,
    },
    File {
        chain: Vec<rule::Id>,
        file: File,
        next: NextOwner,
        stamp: sys::Stamp,
    },
}

/// `p`'s names in order: "/" restarts at the root, ".." steps back.
fn names(p: &Path) -> VecDeque<OsString> {
    p.components()
        .filter_map(|c| match c {
            Component::RootDir => Some(OsString::from("/")),
            Component::ParentDir => Some(OsString::from("..")),
            Component::Normal(n) => Some(n.to_os_string()),
            Component::CurDir | Component::Prefix(_) => None,
        })
        .collect()
}

/// A name that is not there, or a folder the user may not search (EACCES),
/// holds nothing to run: the lookup moves on to the next folder, as
/// `execvp` does.
fn miss(e: &std::io::Error) -> Miss {
    if matches!(
        e.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
    ) {
        Miss::Absent
    } else {
        Miss::Refused
    }
}

/// Walks absolute `path` from "/" one name at a time. Every folder entered
/// must pass the ancestor rule before any name inside it is trusted; a
/// symlink is followed only when root or `me` owns it (its folder passed
/// already); `..` steps back to the folder the walk came from. Returns the
/// canonical path and how it ended.
fn walk(
    path: &Path,
    me: u32,
    groups: &mut dyn GroupOracle,
    want_folder: bool,
) -> Result<(PathBuf, End), Miss> {
    if !path.is_absolute() || (!want_folder && rule::names_folder(path.as_os_str().as_bytes())) {
        return Err(Miss::Refused);
    }
    let root = sys::open_dir_at_search_nofollow(None, OsStr::new("/")).map_err(|e| miss(&e))?;
    let facts = sys::fd_facts(root.as_fd()).map_err(|_| Miss::Refused)?;
    let next =
        ancestor_verdict(&facts, me, 0, NextOwner::Any, groups).map_err(|_| Miss::Refused)?;
    let id = (facts.dev, facts.ino);
    let mut stack = vec![Folder {
        file: root,
        id,
        next,
    }];
    let mut canonical = PathBuf::from("/");
    let mut todo = names(path);
    let mut links = 0;
    while let Some(name) = todo.pop_front() {
        if name == "/" {
            stack.truncate(1);
            canonical = PathBuf::from("/");
            continue;
        }
        if name == ".." {
            if stack.len() > 1 {
                stack.pop();
                canonical.pop();
            }
            continue;
        }
        let top = stack.last().expect("root");
        let dir = top.file.as_fd();
        let stamp = sys::at_stamp(dir, &name).map_err(|e| miss(&e))?;
        let kind = stamp.mode & 0o170_000;
        if kind == 0o120_000 {
            links += 1;
            if links > LINKS_MAX || !rule::link_owner_ok(stamp.uid, me) {
                return Err(Miss::Refused);
            }
            let target = sys::read_link_at(dir, &name).map_err(|_| Miss::Refused)?;
            // A file's last link must not name a folder (`x -> /usr/bin/true/`).
            if !want_folder && todo.is_empty() && rule::names_folder(target.as_os_str().as_bytes())
            {
                return Err(Miss::Refused);
            }
            if sys::at_stamp(dir, &name).map_err(|_| Miss::Refused)? != stamp {
                return Err(Miss::Refused);
            }
            let mut expansion = names(&target);
            expansion.append(&mut todo);
            todo = expansion;
            continue;
        }
        let last = todo.is_empty();
        if last && !want_folder {
            if kind != 0o100_000 {
                // Not a regular file: the lookup moves on, like a shell.
                return Err(Miss::Absent);
            }
            let next = top.next;
            let file = open_target(dir, &name).map_err(|_| Miss::Refused)?;
            let now = sys::file_stamp(&file).map_err(|_| Miss::Refused)?;
            if (now.dev, now.ino) != (stamp.dev, stamp.ino) {
                return Err(Miss::Refused);
            }
            canonical.push(&name);
            let chain = stack.iter().map(|f| f.id).collect();
            return Ok((
                canonical,
                End::File {
                    chain,
                    file,
                    next,
                    stamp: now,
                },
            ));
        }
        if kind != 0o040_000 || stack.len() >= DEPTH_MAX {
            return Err(if kind == 0o040_000 {
                Miss::Refused
            } else {
                Miss::Absent
            });
        }
        let file = sys::open_dir_at_search_nofollow(Some(dir), &name).map_err(|e| miss(&e))?;
        let facts = sys::fd_facts(file.as_fd()).map_err(|_| Miss::Refused)?;
        if (facts.dev, facts.ino) != (stamp.dev, stamp.ino) {
            return Err(Miss::Refused);
        }
        let next = ancestor_verdict(&facts, me, stack.len(), top.next, groups)
            .map_err(|_| Miss::Refused)?;
        let id = (facts.dev, facts.ino);
        stack.push(Folder { file, id, next });
        canonical.push(&name);
    }
    if want_folder {
        let chain = stack.iter().map(|f| f.id).collect();
        Ok((canonical, End::Folder { chain }))
    } else {
        Err(Miss::Absent)
    }
}

/// The final file for reading (the relay reads its first bytes), or, on
/// Linux, path-only when the user may only execute it.
fn open_target(dir: std::os::fd::BorrowedFd<'_>, name: &OsStr) -> std::io::Result<File> {
    match sys::open_file_at_nofollow(dir, name) {
        #[cfg(target_os = "linux")]
        Err(e) if e.raw_os_error() == Some(libc::EACCES) => sys::open_path_at_nofollow(dir, name),
        other => other,
    }
}

/// The identity of the repository root the shell is in, for `sanitize`
/// and `lookup`. `root` is `None` only when the shell is known to be in no
/// repository; a root that cannot be read is `Refused`, never "no
/// repository", which would switch the repository rule off.
pub fn repo_id(root: Option<&Path>) -> Result<Option<rule::Id>, Miss> {
    use std::os::unix::fs::MetadataExt;
    let Some(root) = root else {
        return Ok(None);
    };
    let m = std::fs::metadata(root).map_err(|_| Miss::Refused)?;
    Ok(Some((m.dev(), m.ino())))
}

/// The folders that hold a `.git` entry (a folder, a worktree's `.git`
/// file, or anything else by that name), by identity: every one counts as a
/// repository root for `sanitize` and `lookup`, nested ones included
/// . Two sets of folders are checked:
/// - each prefix of `cwd` as the shell gave it (`/home/u/repo` for
///   `/home/u/repo/docs`), so a shell in a repository's link to a folder
///   elsewhere is still in that repository;
/// - "/" and every folder above the real folder `cwd` reaches, so an alias
///   into a repository is in it too.
///
/// The walk goes from "/" one name at a time on held descriptors; a link's
/// text is walked in its place and `..` steps back to the folder before, as
/// the kernel resolves them. It walks to the end whatever the depth (the
/// shell's folder is already bounded by the envelope's length cap). A name
/// that cannot be opened as a folder or too many links is `Refused`, never
/// "no repository". A `.git` that cannot be checked counts as present. Each
/// folder is checked once: a canonical `cwd` costs one `.git` check for "/"
/// and one per name.
pub fn repo_ancestors(cwd: &Path) -> Result<Vec<rule::Id>, Miss> {
    /// A name to walk, or the end of one of `cwd`'s own names.
    enum Step {
        Name(OsString),
        Prefix,
    }
    // Only a `.git` known to be absent leaves a folder out: one that cannot
    // be checked counts as there, so the rule fails closed.
    let holds_git = |folder: &File| {
        !matches!(sys::at_stamp(folder.as_fd(), OsStr::new(".git")),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT))
    };
    if !cwd.is_absolute() {
        return Err(Miss::Refused);
    }
    let root =
        sys::open_dir_at_search_nofollow(None, OsStr::new("/")).map_err(|_| Miss::Refused)?;
    let facts = sys::fd_facts(root.as_fd()).map_err(|_| Miss::Refused)?;
    let mut stack = vec![(root, (facts.dev, facts.ino))];
    let mut todo: VecDeque<Step> = names(cwd)
        .into_iter()
        .flat_map(|n| [Step::Name(n), Step::Prefix])
        .collect();
    let mut checked: Vec<rule::Id> = Vec::new();
    let mut out: Vec<rule::Id> = Vec::new();
    let mut links = 0;
    while let Some(step) = todo.pop_front() {
        let Step::Name(name) = step else {
            let (folder, id) = stack.last().expect("root");
            if !checked.contains(id) {
                checked.push(*id);
                if holds_git(folder) {
                    out.push(*id);
                }
            }
            continue;
        };
        if name == "/" {
            stack.truncate(1);
            continue;
        }
        if name == ".." {
            if stack.len() > 1 {
                stack.pop();
            }
            continue;
        }
        let dir = stack.last().expect("root").0.as_fd();
        let stamp = sys::at_stamp(dir, &name).map_err(|_| Miss::Refused)?;
        if stamp.mode & 0o170_000 == 0o120_000 {
            links += 1;
            if links > LINKS_MAX {
                return Err(Miss::Refused);
            }
            let target = sys::read_link_at(dir, &name).map_err(|_| Miss::Refused)?;
            let mut expansion: VecDeque<Step> =
                names(&target).into_iter().map(Step::Name).collect();
            expansion.append(&mut todo);
            todo = expansion;
            continue;
        }
        let file = sys::open_dir_at_search_nofollow(Some(dir), &name).map_err(|_| Miss::Refused)?;
        let facts = sys::fd_facts(file.as_fd()).map_err(|_| Miss::Refused)?;
        stack.push((file, (facts.dev, facts.ino)));
    }
    for (folder, id) in &stack {
        if !checked.contains(id) {
            checked.push(*id);
            if holds_git(folder) {
                out.push(*id);
            }
        }
    }
    Ok(out)
}

/// Whether the folder chain avoids every repository root in `repos`.
fn outside_repos(chain: &[rule::Id], repos: &[rule::Id]) -> bool {
    repos.iter().all(|r| rule::outside_repo(chain, Some(*r)))
}

/// The canonical folders of `path_env` that commands may search, in order,
/// first occurrence only: absolute entries whose whole way passes the
/// ancestor rule, that do not pass through `repo` (the repository root the
/// shell is in, by identity) and whose name has no ':'.
pub fn sanitize(
    path_env: &[u8],
    repo: &[rule::Id],
    me: u32,
    groups: &mut dyn GroupOracle,
) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for entry in rule::entries(path_env) {
        let walked = walk(Path::new(OsStr::from_bytes(entry)), me, groups, true);
        let Ok((canonical, End::Folder { chain })) = walked else {
            continue;
        };
        let keep = outside_repos(&chain, repo) && rule::path_safe(canonical.as_os_str().as_bytes());
        if keep && !out.contains(&canonical) {
            out.push(canonical);
        }
    }
    out
}

/// The `PATH` value for the target's environment.
pub fn path_value(folders: &[PathBuf]) -> Vec<u8> {
    rule::sanitized(folders.iter().map(|f| f.as_os_str().as_bytes()))
}

/// Looks the command's first word up: an absolute path as given, a bare
/// name in `folders` (from `sanitize`). The first folder with an
/// executable regular file of that name decides; if that file fails the
/// rules nothing runs. `repo` as in `sanitize`; the file's own folders
/// must not pass through it either.
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "the command round uses lookup_open")
)]
pub fn lookup(
    word: &[u8],
    folders: &[PathBuf],
    repo: &[rule::Id],
    me: u32,
    groups: &mut dyn GroupOracle,
) -> Result<Found, Miss> {
    lookup_open(word, folders, repo, me, groups).map(|(found, _)| found)
}

/// `lookup`, also handing back the descriptor the checks ran on (macOS
/// copies a script from it).
pub fn lookup_open(
    word: &[u8],
    folders: &[PathBuf],
    repo: &[rule::Id],
    me: u32,
    groups: &mut dyn GroupOracle,
) -> Result<(Found, Checked), Miss> {
    match rule::name(word) {
        Name::Refused => Err(Miss::Refused),
        Name::Absolute(p) => resolve_open(Path::new(OsStr::from_bytes(p)), repo, me, groups),
        Name::Search(n) => {
            for folder in folders {
                match resolve_open(&folder.join(OsStr::from_bytes(n)), repo, me, groups) {
                    Err(Miss::Absent) => continue,
                    other => return other,
                }
            }
            Err(Miss::Absent)
        }
    }
}

/// One folder's answer for a name: the checked file, or why it is refused.
pub type Lookup = Result<(Found, Checked), Miss>;

/// `lookup_open` for a bare name, also naming the folder whose file decided
/// (its index in `folders`), even when that file is refused: a builtin
/// probe classifies that folder (and the file's own folder) as a version
/// manager's shim folder or not before it judges the file (D3a review M3:
/// a real shim is a `#!/usr/bin/env bash` script the checks refuse). `None`
/// when no folder holds the name.
pub fn lookup_open_in(
    name: &[u8],
    folders: &[PathBuf],
    repo: &[rule::Id],
    me: u32,
    groups: &mut dyn GroupOracle,
) -> Option<(usize, Lookup)> {
    let Name::Search(n) = rule::name(name) else {
        return None;
    };
    for (at, folder) in folders.iter().enumerate() {
        match resolve_open(&folder.join(OsStr::from_bytes(n)), repo, me, groups) {
            Err(Miss::Absent) => continue,
            other => return Some((at, other)),
        }
    }
    None
}

/// One executable path: walked, then judged with the group answers kept,
/// so a group-writable target carries the pin its group was cleared for.
/// The canonical file must be outside `repo`, wherever the walk started.
pub fn resolve(
    path: &Path,
    repo: &[rule::Id],
    me: u32,
    groups: &mut dyn GroupOracle,
) -> Result<Found, Miss> {
    resolve_open(path, repo, me, groups).map(|(found, _)| found)
}

/// The descriptor `resolve_open` ran its checks on, with its canonical path
/// and the stat the walk took before the checks (device, inode, owner,
/// group, mode, status change time: what a pin binds). Only this module
/// makes one, so what reads it (a script's shebang, `ScriptCopies::copy`)
/// reads the checked file, never one opened again by name.
pub struct Checked {
    file: File,
    #[cfg_attr(
        not(target_os = "macos"),
        allow(dead_code, reason = "macOS script copies")
    )]
    path: PathBuf,
    #[cfg_attr(
        not(target_os = "macos"),
        allow(dead_code, reason = "macOS script copies")
    )]
    stamp: sys::Stamp,
}

impl Checked {
    pub fn file(&self) -> &File {
        &self.file
    }
}

/// `resolve`, also handing back the descriptor the checks ran on, so the
/// bytes read next (a script's shebang and body) are the checked file's.
/// A `#!` script's interpreter is read from that descriptor and resolved by
/// the same rules.
pub fn resolve_open(
    path: &Path,
    repo: &[rule::Id],
    me: u32,
    groups: &mut dyn GroupOracle,
) -> Result<(Found, Checked), Miss> {
    let (found, checked) = resolve_checked(path, repo, me, groups)?;
    let interpreter = match first_bytes(&checked)? {
        Some(first) => match rule::head(&first) {
            Head::Native => None,
            Head::Refused => return Err(Miss::Refused),
            Head::Script(line) => Some(interpreter(line, repo, me, groups)?),
        },
        None => None,
    };
    Ok((
        Found {
            interpreter,
            ..found
        },
        checked,
    ))
}

/// Why a script found on the way does not run, for `config check`'s W411
/// (one code, the reason as its argument). The decision
/// is `rule::head`'s and `interpreter`'s; this only names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptRefusal {
    /// `#!/usr/bin/env`, or an interpreter that is `/usr/bin/env` under
    /// another name (merged-/usr `/bin/env`).
    Env,
    /// The interpreter is not an absolute path.
    Relative,
    /// No line end within `SHEBANG_MAX` bytes.
    LongLine,
    /// A NUL in the line.
    Nul,
    /// The interpreter is setuid, setgid or carries file capabilities
    /// .
    SetIdInterpreter,
}

impl ScriptRefusal {
    pub fn text(self) -> &'static str {
        match self {
            Self::Env => {
                "it starts with `#!/usr/bin/env`, which would take the interpreter from PATH"
            }
            Self::Relative => "its interpreter is not an absolute path",
            Self::LongLine => "its first line is longer than 256 bytes",
            Self::Nul => "its first line holds a NUL byte",
            Self::SetIdInterpreter => {
                "its interpreter is setuid, setgid or has file capabilities (bingsu runs no such program)"
            }
        }
    }
}

/// What `config check --explain` shows for a unit's first word: the file
/// that would run (or why none would), found by the executor's own lookup
/// and checks, without running anything.
#[derive(Debug, PartialEq, Eq)]
pub enum Explained {
    Runs(Found),
    /// Nothing of that name on the way.
    Absent,
    /// A file was found and refused; `Some` when its first line says why.
    Refused {
        file: Option<PathBuf>,
        script: Option<ScriptRefusal>,
        /// Refused for setuid, setgid or file capabilities.
        set_id: bool,
    },
}

/// The reason `rule::head` refused `first` (it returned `Head::Refused`):
/// checked in its own order, so each refused head gets exactly one reason.
fn head_refusal(first: &[u8]) -> ScriptRefusal {
    let rest = first.strip_prefix(b"#!").unwrap_or(first);
    let Some(end) = rest.iter().position(|&b| b == b'\n') else {
        if first.len() >= SHEBANG_MAX {
            return ScriptRefusal::LongLine;
        }
        return refusal_of_line(rest);
    };
    refusal_of_line(&rest[..end])
}

fn refusal_of_line(line: &[u8]) -> ScriptRefusal {
    if line.contains(&0) {
        return ScriptRefusal::Nul;
    }
    let word = line
        .iter()
        .position(|b| *b != b' ' && *b != b'\t')
        .map_or(&line[line.len()..], |i| &line[i..]);
    // Fails without it: explain_names_why_a_script_is_refused (relative).
    if word.first() != Some(&b'/') {
        return ScriptRefusal::Relative;
    }
    ScriptRefusal::Env
}

/// Why a refused file's first line refused it, if it did: a head
/// `rule::head` refuses, or an interpreter that is `/usr/bin/env` under
/// another name.
fn script_refusal(first: &[u8]) -> Option<ScriptRefusal> {
    match rule::head(first) {
        Head::Native => None,
        // Fails without it: explain_names_why_a_script_is_refused (the
        // reason of each refused head).
        Head::Refused => Some(head_refusal(first)),
        Head::Script(line) => {
            let word = Path::new(OsStr::from_bytes(line.interpreter));
            // Fails without it: test_env_shebang_warned (`/bin/env` on
            // merged /usr).
            let env = std::fs::canonicalize(word)
                .is_ok_and(|p| p.as_os_str().as_bytes() == b"/usr/bin/env");
            env.then_some(ScriptRefusal::Env)
        }
    }
}

/// `lookup_open` for `config check --explain` and W411: the same search
/// and checks, reporting why a found file is refused.
pub fn explain(
    word: &[u8],
    folders: &[PathBuf],
    repo: &[rule::Id],
    me: u32,
    groups: &mut dyn GroupOracle,
) -> Explained {
    let candidates: Vec<PathBuf> = match rule::name(word) {
        Name::Refused => {
            return Explained::Refused {
                file: None,
                script: None,
                set_id: false,
            };
        }
        Name::Absolute(p) => vec![PathBuf::from(OsStr::from_bytes(p))],
        Name::Search(n) => folders
            .iter()
            .map(|f| f.join(OsStr::from_bytes(n)))
            .collect(),
    };
    for path in candidates {
        // The decision is the executor's own (`resolve_open`); a refused
        // file is read again only to name why.
        match resolve_open(&path, repo, me, groups) {
            Err(Miss::Absent) => continue,
            Ok((found, _)) => return Explained::Runs(found),
            Err(Miss::SetId) => {
                // A script that itself checks out is refused for its
                // interpreter; otherwise the file itself is set-id. Either
                // is named by its canonical path, as a refused file is.
                // 이것을 실패시키는 것: 인터프리터 경우를 파일 자체로 보는 것, 정규 경로 대신 찾은 이름을 쓰는 것.
                if let Ok((found, _)) = resolve_checked(&path, repo, me, groups) {
                    return Explained::Refused {
                        file: Some(found.executable),
                        script: Some(ScriptRefusal::SetIdInterpreter),
                        set_id: false,
                    };
                }
                return Explained::Refused {
                    file: Some(std::fs::canonicalize(&path).unwrap_or(path)),
                    script: None,
                    set_id: true,
                };
            }
            Err(Miss::Refused) => {
                let checked = resolve_checked(&path, repo, me, groups).ok();
                let script = checked
                    .as_ref()
                    .and_then(|(_, c)| first_bytes(c).ok().flatten())
                    .and_then(|first| script_refusal(&first));
                return Explained::Refused {
                    file: Some(checked.map_or(path, |(found, _)| found.executable)),
                    script,
                    set_id: false,
                };
            }
        }
    }
    Explained::Absent
}

/// A script's interpreter: an absolute path
/// resolved by the same rules, a native executable (no nested `#!`, read
/// from its checked descriptor), and not `/usr/bin/env` under another name
/// (merged-/usr `/bin/env`). A missing interpreter refuses the script; the
/// lookup does not move on.
fn interpreter(
    line: Shebang<'_>,
    repo: &[rule::Id],
    me: u32,
    groups: &mut dyn GroupOracle,
) -> Result<Interpreter, Miss> {
    let word = Path::new(OsStr::from_bytes(line.interpreter));
    // A missing interpreter refuses the script; a set-id one keeps its
    // reason.
    // 이것을 실패시키는 것: 인터프리터의 SetId를 Refused로 바꾸는 것(W411·explain 이유가 빠짐).
    let (found, checked) = resolve_checked(word, repo, me, groups).map_err(|m| match m {
        Miss::SetId => Miss::SetId,
        Miss::Absent | Miss::Refused => Miss::Refused,
    })?;
    let native = first_bytes(&checked)?.is_none_or(|first| rule::head(&first) == Head::Native);
    let path = found.executable.into_os_string().into_vec();
    if !native || path == b"/usr/bin/env" {
        return Err(Miss::Refused);
    }
    Ok(Interpreter {
        line: line.line.to_vec(),
        path,
        pin: found.pin,
    })
}

/// The checked file's first `SHEBANG_MAX` bytes, read at offset 0 without
/// moving its offset; `None` for a Linux path-only descriptor (an
/// execute-only file), which the relay runs as native only.
fn first_bytes(checked: &Checked) -> Result<Option<Vec<u8>>, Miss> {
    use std::os::unix::fs::FileExt;
    let mut first = vec![0u8; SHEBANG_MAX];
    match checked.file().read_at(&mut first, 0) {
        Ok(n) => {
            first.truncate(n);
            Ok(Some(first))
        }
        Err(e) if cfg!(target_os = "linux") && e.raw_os_error() == Some(libc::EBADF) => Ok(None),
        Err(_) => Err(Miss::Refused),
    }
}

/// `resolve_open` without the script step.
fn resolve_checked(
    path: &Path,
    repo: &[rule::Id],
    me: u32,
    groups: &mut dyn GroupOracle,
) -> Result<(Found, Checked), Miss> {
    let (executable, end) = walk(path, me, groups, false)?;
    let End::File {
        chain,
        file,
        next,
        stamp,
    } = end
    else {
        return Err(Miss::Absent);
    };
    if !outside_repos(&chain, repo) {
        return Err(Miss::Refused);
    }
    let ctime = (
        stamp.ctime.0,
        u32::try_from(stamp.ctime.1).map_err(|_| Miss::Refused)?,
    );
    let facts = sys::fd_facts(file.as_fd()).map_err(|_| Miss::Refused)?;
    let mut recording = Recording::new(groups);
    match rule::candidate(&facts, me, next, &mut recording) {
        Candidate::Run => {
            // a program that would run with other rights than the
            // user's is not run, on any system: setuid or setgid bits, or
            // (Linux) file capabilities, also when they cannot be read.
            // 이것을 실패시키는 것: 이 조건을 지우는 것, 두 비트 가운데 하나만 보는 것
            // (set_id_programs_are_refused_and_end_the_lookup), capability 검사를 지우는 것
            // (root: file_capabilities_are_refused).
            if facts.mode & SET_ID_BITS != 0 {
                return Err(Miss::SetId);
            }
            #[cfg(target_os = "linux")]
            if !sys::capability_free(file.as_fd()) {
                return Err(Miss::SetId);
            }
            // macOS runs the target by path, not by descriptor: an executable
            // on a network file system (no MNT_LOCAL) is refused. Only the file itself, and only one that would run: a
            // file the lookup skips
            // stays a skip. The test that fails this needs a network mount
            // (`test_macos_network_fs_refused`).
            #[cfg(target_os = "macos")]
            if sys::fd_is_local(std::os::fd::AsRawFd::as_raw_fd(&file)) != Some(true) {
                return Err(Miss::Refused);
            }
            // Every target that would run is pinned: the relay opens
            // it again by name and compares its device, inode, group, mode
            // and status change time with these, so a setcap, chmod or
            // replacement after this check (each moves the ctime or the
            // inode) is refused there. A group-writable target's pin is
            // also the group its write was cleared for.
            // 이것을 실패시키는 것: 그룹 쓰기를 비운 대상에만 pin을 주는 것
            // (relay test_relay_refuses_a_target_changed_after_its_lookup).
            let pin = rule::target_pin(&facts, &recording.cleared, ctime).unwrap_or(ExecPin {
                group: bingsu_core::fs_trust::GroupPin::of(&facts),
                ctime_sec: ctime.0,
                ctime_nsec: ctime.1,
            });
            Ok((
                Found {
                    executable: executable.clone(),
                    pin: Some(pin),
                    interpreter: None,
                },
                Checked {
                    file,
                    path: executable,
                    stamp,
                },
            ))
        }
        Candidate::Skip => Err(Miss::Absent),
        Candidate::Refuse => Err(Miss::Refused),
    }
}

/// The largest script body copied for an interpreter, as on Linux (spec
/// section 4 script row: 64 KB).
#[cfg(target_os = "macos")]
pub const SCRIPT_MAX: u64 = 65_536;

/// macOS script copies: macOS cannot run a
/// checked descriptor, so a script's body is copied into the private folder
/// `scripts` of the runtime root and the interpreter is given the copy's
/// path. Only the user can change anything in that folder.
#[cfg(target_os = "macos")]
pub struct ScriptCopies {
    dir: File,
    /// The folder's canonical path (`F_GETPATH`): the relay refuses any
    /// symlink on the path it is given, and `$TMPDIR`-style roots sit under
    /// the `/var -> private/var` link.
    path: PathBuf,
}

/// Copies removed by one sweep, at most.
#[cfg(target_os = "macos")]
pub const SWEEP_MAX: usize = 64;

#[cfg(target_os = "macos")]
impl ScriptCopies {
    /// Opens (creating if needed) `scripts` in the runtime root `root` (as
    /// `open_runtime_root` checked it). The folder must be the user's,
    /// exactly 0700, with no ACL that allows writing, local.
    pub fn open(root: std::os::fd::BorrowedFd<'_>, me: u32) -> Result<Self, Miss> {
        use bingsu_core::fs_trust::{Last, RefuseGroupWrite, final_verdict};
        let name = OsStr::new("scripts");
        let made = sys::mkdir_at(root, name, 0o700).map_err(|_| Miss::Refused)?;
        let dir = sys::open_dir_at_nofollow(root, name).map_err(|_| Miss::Refused)?;
        // A umask can take bits from the folder this call made; only that
        // one is set to 0700. A folder that was already there is judged as
        // found and never repaired.
        if made {
            use std::os::unix::fs::PermissionsExt;
            dir.set_permissions(std::fs::Permissions::from_mode(0o700))
                .map_err(|_| Miss::Refused)?;
        }
        let facts = sys::fd_facts(dir.as_fd()).map_err(|_| Miss::Refused)?;
        let local = sys::fd_is_local(std::os::fd::AsRawFd::as_raw_fd(&dir));
        final_verdict(
            &facts,
            me,
            0,
            NextOwner::Any,
            Last::PrivateFolder,
            local,
            &mut RefuseGroupWrite,
        )
        .map_err(|_| Miss::Refused)?;
        let path = sys::fd_path(std::os::fd::AsRawFd::as_raw_fd(&dir)).ok_or(Miss::Refused)?;
        Ok(Self { dir, path })
    }

    /// Copies `script` (read from its start, through the checked
    /// descriptor) into a new file named `<tag>-<random>`, mode 0600, and
    /// returns its canonical path. A body over `SCRIPT_MAX` is refused. The
    /// caller removes the copy after the run (`remove`), or a later `sweep`
    /// of the same tag does.
    pub fn copy(&self, script: &Checked, tag: &str) -> Result<PathBuf, Miss> {
        use std::io::Seek;
        if !may_execute(script) {
            return Err(Miss::Refused);
        }
        let mut from = script.file();
        from.seek(std::io::SeekFrom::Start(0))
            .map_err(|_| Miss::Refused)?;
        let body = read_capped(from)?;
        #[cfg(test)]
        tests::after_read();
        // The bytes copied are those of the file the checks and the pin
        // describe: a write, chmod, chown or ACL change since moves the
        // status change time (C2 review High; fails without it:
        // test_macos_copy_refuses_a_script_changed_after_its_check).
        if !same_file(
            &sys::file_stamp(script.file()).map_err(|_| Miss::Refused)?,
            &script.stamp,
        ) {
            return Err(Miss::Refused);
        }
        let random = sys::random_bytes16().ok_or(Miss::Refused)?;
        let random: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let name = format!("{tag}-{random}");
        let out = sys::create_file_at(self.dir.as_fd(), OsStr::new(&name), 0o600)
            .map_err(|_| Miss::Refused)?;
        let raw = std::os::fd::AsRawFd::as_raw_fd(&out);
        if !matches!(sys::write_fd(raw, &body), sys::WriteOutcome::Done) {
            // A short copy must not stay behind for an interpreter to read.
            let _ = sys::unlink_at(self.dir.as_fd(), OsStr::new(&name));
            return Err(Miss::Refused);
        }
        Ok(self.path.join(name))
    }

    /// Removes a copy `copy` made (by its name in this folder).
    pub fn remove(&self, copy: &Path) {
        if let Some(name) = copy.file_name() {
            let _ = sys::unlink_at(self.dir.as_fd(), name);
        }
    }

    /// Removes up to `SWEEP_MAX` copies named `<tag>-...`: what a round of
    /// the same session left when its helper did not see its supervisor
    /// end. Only the helper that holds the session lock calls it, so no
    /// live supervisor of that session uses them; other tags stay.
    pub fn sweep(&self, tag: &str) -> usize {
        let Ok(names) = sys::directory_names(self.dir.as_fd()) else {
            return 0;
        };
        let prefix = format!("{tag}-");
        let mut removed = 0;
        // Fails without the prefix test: sweep_removes_only_its_tag.
        for name in names
            .iter()
            .filter(|n| n.as_bytes().starts_with(prefix.as_bytes()))
        {
            if removed == SWEEP_MAX {
                break;
            }
            if sys::unlink_at(self.dir.as_fd(), name).is_ok() {
                removed += 1;
            }
        }
        removed
    }
}

/// Whether `now` is the checked file unchanged: device, inode, owner,
/// group, mode and status change time.
#[cfg(target_os = "macos")]
fn same_file(now: &sys::Stamp, then: &sys::Stamp) -> bool {
    let key = |s: &sys::Stamp| (s.dev, s.ino, s.uid, s.gid, s.mode, s.ctime);
    key(now) == key(then)
}

/// Whether the kernel would let this user execute the checked script, as
/// `execve` would judge it (bits, ACL, a `noexec` mount):
/// `faccessat(X_OK, AT_EACCESS)` on its canonical path, which must still
/// name the checked file afterwards (macOS has no descriptor form; C2
/// review Medium). The copy is 0600 and runs as an
/// interpreter's argument, so this is the only place the script's own
/// execute permission is decided.
#[cfg(target_os = "macos")]
fn may_execute(script: &Checked) -> bool {
    use std::os::unix::fs::MetadataExt;
    // The kernel's answer covers a `noexec` mount too: a separate fstatfs
    // check of MNT_NOEXEC was tried and no test failed without it, since
    // faccessat refuses there already. Fails without it:
    // test_macos_script_needs_its_own_execute_bit (0611) and
    // test_macos_noexec_script_refused.
    if !sys::may_execute_path(&script.path) {
        return false;
    }
    #[cfg(test)]
    tests::after_access();
    // The path faccessat judged is still the checked file (fails without
    // it: test_macos_access_check_names_the_checked_file).
    std::fs::symlink_metadata(&script.path)
        .is_ok_and(|m| (m.dev(), m.ino()) == (script.stamp.dev, script.stamp.ino))
}

/// A script body of at most `SCRIPT_MAX` bytes, reading no more than one
/// byte past it.
#[cfg(target_os = "macos")]
fn read_capped(from: impl std::io::Read) -> Result<Vec<u8>, Miss> {
    use std::io::Read;
    let mut body = Vec::new();
    from.take(SCRIPT_MAX + 1)
        .read_to_end(&mut body)
        .map_err(|_| Miss::Refused)?;
    if body.len() as u64 > SCRIPT_MAX {
        return Err(Miss::Refused);
    }
    Ok(body)
}

/// `resolve` for the current user with the system's group answers, asked
/// afresh (one `SystemGroups` per call, like every other walk).
pub fn resolve_for_user(path: &Path, repo: Option<rule::Id>) -> Result<Found, Miss> {
    let me = sys::current_uid();
    let user = sys::passwd_entry(me).ok_or(Miss::Refused)?;
    let mut groups = crate::commands::group_policy::SystemGroups::new(&user.name);
    resolve(path, repo.as_slice(), me, &mut groups)
}

/// A test that needs a user other than root: true (skip) when running as
/// root, unless `BINGSU_REQUIRE_NONROOT_TESTS=1` (a CI cell that runs as
/// another user), which makes a root run fail instead of passing silently.
#[cfg(test)]
pub(crate) fn test_skip_as_root() -> bool {
    if sys::current_uid() != 0 {
        return false;
    }
    #[allow(
        clippy::disallowed_methods,
        reason = "test-only switch from CI; sys and the relay forbid environment reads"
    )]
    let required = std::env::var_os("BINGSU_REQUIRE_NONROOT_TESTS");
    assert!(
        required.as_deref() != Some(std::ffi::OsStr::new("1")),
        "this cell must not run as root"
    );
    eprintln!("skipped as root: the case needs another user");
    true
}

#[cfg(test)]
mod tests;
