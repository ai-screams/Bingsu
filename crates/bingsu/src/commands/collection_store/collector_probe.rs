use super::*;
use std::{
    ffi::{CStr, CString, OsString},
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
};

const FINAL: &str = "open-flags";
// Includes live staging and quarantined entries, even after SIGKILL.
pub(super) const MAX_RETIRED: usize = 4;
const LINKS: [(&str, &CStr, &CStr); 5] = [
    ("dir", c"inner", c"../value"),
    ("dir", c"up", c"../../outside"),
    ("root", c"linkdir", c"dir"),
    ("root", c"absolute", c"/"),
    ("root", c"escape", c"../outside"),
];

fn directory(parent: &File, name: &str) -> Result<File, StoreError> {
    let child = sys::open_dir_at_nofollow(parent.as_fd(), OsStr::new(name))?;
    snapshot_store::check_directory(&child, sys::current_uid())?;
    snapshot_store::same_name(&child, parent.as_fd(), name)?;
    Ok(child)
}

fn unique(prefix: &str) -> Result<String, StoreError> {
    let bytes = sys::random_bytes16().ok_or(StoreError::Unsafe)?;
    Ok(format!(".{prefix}-{:032x}", u128::from_ne_bytes(bytes)))
}

fn rename_exclusive(parent: &File, from: &str, to: &str) -> io::Result<()> {
    let from = CString::new(from)?;
    let to = CString::new(to)?;
    // SAFETY: held parent, terminated single-component names. RENAME_EXCL
    // is essential: a losing publisher must never replace the winner.
    if unsafe {
        libc::renameatx_np(
            parent.as_raw_fd(),
            from.as_ptr(),
            parent.as_raw_fd(),
            to.as_ptr(),
            libc::RENAME_EXCL,
        )
    } == 0
    {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn names(parent: &File, cap: usize) -> Result<Vec<OsString>, StoreError> {
    let mut cursor = sys::DirectoryCursor::open(parent.as_fd())?;
    let mut names = Vec::new();
    // Includes the two dot entries; do not enumerate an unbounded tree.
    for _ in 0..cap + 3 {
        match cursor.next()? {
            None => return Ok(names),
            Some(name) if name != "." && name != ".." => names.push(name),
            Some(_) => {}
        }
        if names.len() > cap {
            return Err(StoreError::Unsafe);
        }
    }
    Err(StoreError::Unsafe)
}

// Reclamation never follows symlinks or crosses devices. Refuse hostile
// trees beyond 3 levels / 64 entries; they still occupy a bounded slot.
fn remove(parent: &File, name: &OsStr, depth: usize, budget: &mut usize) -> Result<(), StoreError> {
    if *budget == 0 {
        return Err(StoreError::Unsafe);
    }
    *budget -= 1;
    let stamp = match sys::at_stamp(parent.as_fd(), name) {
        Ok(stamp) => stamp,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if stamp.mode & u32::from(libc::S_IFMT) != u32::from(libc::S_IFDIR) {
        return Ok(sys::unlink_at(parent.as_fd(), name)?);
    }
    if depth == 0 {
        return Err(StoreError::Unsafe);
    }
    let child = sys::open_dir_at_nofollow(parent.as_fd(), name)?;
    let md = child.metadata()?;
    if md.uid() != sys::current_uid()
        || md.dev() != parent.metadata()?.dev()
        || md.ino() != stamp.ino
        || md.dev() != stamp.dev
    {
        return Err(StoreError::Unsafe);
    }
    for entry in names(&child, 16)? {
        remove(&child, &entry, depth - 1, budget)?;
    }
    if sys::at_stamp(parent.as_fd(), name)?.ino != md.ino() {
        return Err(StoreError::Unsafe);
    }
    Ok(sys::remove_dir_at(parent.as_fd(), name)?)
}

fn reclaim(namespace: &File) -> Result<usize, StoreError> {
    let mut retained = 0;
    for name in names(namespace, MAX_RETIRED + 1)? {
        if name == FINAL {
            continue;
        }
        if !name.as_bytes().starts_with(b".stage-") && !name.as_bytes().starts_with(b".aside-") {
            return Err(StoreError::Unsafe);
        }
        // A live builder keeps its directory flock until publication or
        // cleanup. The namespace lock closes the mkdir-to-flock window.
        let result = match sys::open_dir_at_nofollow(namespace.as_fd(), &name) {
            Ok(dir) => match sys::try_lock(dir) {
                Ok(_guard) => remove(namespace, &name, 3, &mut 64),
                // Any lock error means exclusivity was not established.
                Err(_) => Err(StoreError::Busy),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            // Unlink a quarantined non-directory without following it.
            // If open failed on a directory, unlink refuses it as well.
            Err(_) => sys::unlink_at(namespace.as_fd(), &name).map_err(StoreError::Io),
        };
        if result.is_err() {
            retained += 1;
        }
    }
    Ok(retained)
}

struct Stage<'a> {
    namespace: &'a File,
    name: String,
    dir: sys::FileLock,
}
impl Drop for Stage<'_> {
    fn drop(&mut self) {
        // Includes write/verification failures and losing RENAME_EXCL.
        // A killed helper's unlocked stage is reclaimed on the next call.
        let _ = remove(self.namespace, OsStr::new(&self.name), 3, &mut 64);
    }
}

pub(super) fn prepare(
    runtime: &File,
    write: &mut dyn FnMut(i32, &[u8]) -> sys::WriteOutcome,
    hook: &mut dyn FnMut(&str),
) -> Result<File, StoreError> {
    snapshot_store::check_directory(runtime, sys::current_uid())?;
    let namespace = match directory(runtime, "collector-probes-v1") {
        Err(StoreError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
            sys::mkdir_at(runtime.as_fd(), OsStr::new("collector-probes-v1"), 0o700)?;
            directory(runtime, "collector-probes-v1")?
        }
        result => result?,
    };
    // A separate OFD is required for each flock, including concurrent calls.
    let lock = || {
        sys::try_lock(sys::open_dir_at_nofollow(
            namespace.as_fd(),
            OsStr::new("."),
        )?)
        .map_err(snapshot_store::lock_error)
    };
    let guard = lock()?;
    let retained = reclaim(&namespace)?;
    if let Ok(root) = verify(&namespace, FINAL) {
        return Ok(root);
    }
    // Leave room for both the aside and the new stage before moving anything.
    let present = match sys::at_stamp(namespace.as_fd(), OsStr::new(FINAL)) {
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.into()),
    };
    if retained + usize::from(present) + 1 > MAX_RETIRED {
        return Err(StoreError::Busy);
    }
    snapshot_store::check_directory(&namespace, sys::current_uid())?;
    snapshot_store::same_name(&namespace, runtime.as_fd(), "collector-probes-v1")?;
    if present {
        let aside = unique("aside")?;
        rename_exclusive(&namespace, FINAL, &aside)?;
        hook("quarantined");
    }
    let name = unique("stage")?;
    if !sys::mkdir_at(namespace.as_fd(), OsStr::new(&name), 0o700)? {
        return Err(StoreError::Busy);
    }
    let dir = sys::try_lock(directory(&namespace, &name)?).map_err(snapshot_store::lock_error)?;
    let stage = Stage {
        namespace: &namespace,
        name,
        dir,
    };
    drop(guard);
    build(&stage.dir, write)?;
    verify(&namespace, &stage.name)?;
    hook("before_publish");
    let _guard = lock()?;
    snapshot_store::check_directory(&namespace, sys::current_uid())?;
    snapshot_store::same_name(&namespace, runtime.as_fd(), "collector-probes-v1")?;
    match rename_exclusive(&namespace, &stage.name, FINAL) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    verify(&namespace, FINAL)
}

fn build(
    parent: &File,
    write: &mut dyn FnMut(i32, &[u8]) -> sys::WriteOutcome,
) -> Result<(), StoreError> {
    for name in ["root", "outside"] {
        sys::mkdir_at(parent.as_fd(), OsStr::new(name), 0o700)?;
    }
    let root = directory(parent, "root")?;
    sys::mkdir_at(root.as_fd(), OsStr::new("dir"), 0o700)?;
    let dir = directory(&root, "dir")?;
    for (base, name, bytes) in [
        (&root, "value", b"inside"),
        (&dir, "file", b"inside"),
        (&root, "hard", b"linked"),
    ] {
        let file = sys::create_file_at(base.as_fd(), OsStr::new(name), 0o600)?;
        if write(file.as_raw_fd(), bytes) != sys::WriteOutcome::Done {
            return Err(io::Error::other("probe sentinel write").into());
        }
    }
    // SAFETY: held private directory, fixed single-component names.
    if unsafe {
        libc::linkat(
            root.as_raw_fd(),
            c"hard".as_ptr(),
            root.as_raw_fd(),
            c"hard2".as_ptr(),
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    for (base, name, target) in LINKS {
        let base = if base == "dir" { &dir } else { &root };
        // SAFETY: held private directory, fixed terminated names and targets.
        if unsafe { libc::symlinkat(target.as_ptr(), base.as_raw_fd(), name.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
    }
    Ok(())
}

fn verify(namespace: &File, name: &str) -> Result<File, StoreError> {
    let me = sys::current_uid();
    let parent = directory(namespace, name)?;
    let root = directory(&parent, "root")?;
    let _outside = directory(&parent, "outside")?;
    let dir = directory(&root, "dir")?;
    for (base, name, target) in LINKS {
        let base = if base == "dir" { &dir } else { &root };
        if sys::read_link_at(base.as_fd(), OsStr::from_bytes(name.to_bytes()))?
            .as_os_str()
            .as_bytes()
            != target.to_bytes()
        {
            return Err(StoreError::Unsafe);
        }
    }
    // Fixed SHA-256 sentinels; total file contents + link targets are < 4 KiB.
    // Hash on the same no-follow fd after metadata validation, including nlink.
    for (base, name, expected, links) in [
        (&root, "value", b"inside".as_slice(), 1),
        (&dir, "file", b"inside".as_slice(), 1),
        (&root, "hard", b"linked".as_slice(), 2),
        (&root, "hard2", b"linked".as_slice(), 2),
    ] {
        let mut file = sys::open_data_at_nofollow(base.as_fd(), OsStr::new(name))?;
        let md = file.metadata()?;
        let facts = sys::fd_facts(file.as_fd())?;
        if !md.is_file()
            || md.uid() != me
            || md.mode() & 0o7777 != 0o600
            || md.nlink() != links
            || md.len() != expected.len() as u64
            || facts.acl != bingsu_core::fs_trust::AclFacts::None
            || sys::fd_is_local(file.as_raw_fd()) != Some(true)
        {
            return Err(StoreError::Unsafe);
        }
        let mut bytes = [0; 7];
        let n = file.read(&mut bytes)?;
        if bingsu_core::collection::cwd_hash::sha256(&bytes[..n])
            != bingsu_core::collection::cwd_hash::sha256(expected)
        {
            return Err(StoreError::Unsafe);
        }
        snapshot_store::same_name(&file, base.as_fd(), name)?;
    }

    for (child, base, name) in [
        (&parent, namespace, name),
        (&root, &parent, "root"),
        (&dir, &root, "dir"),
    ] {
        snapshot_store::check_directory(child, me)?;
        snapshot_store::same_name(child, base.as_fd(), name)?;
    }
    Ok(root)
}
