//! The CLI side of reading config (the order of merging, the `extends`
//! path and safety rows). Core walks the `extends` graph and
//! returns the S3a source graph; this module finds the roots,
//! resolves and opens each `extends` entry, checks every file and decides
//! its trust:
//!
//! - `Executable`: the file is under the config root `init` pinned, or it
//!   is at the canonical path recorded by `config use`, and it
//!   passes the safety check (owned by the user, nobody else can write it
//!   or a folder above it; group write follows `group_policy`). A changed
//!   identity at that same path is renewed only after the full check.
//! - `Unsafe`: such a file that fails the check. Its execution keys are kept
//!   so the segment can be named, and nothing it configures runs (core W405).
//! - `ShapeOnly`: every other file, checked or not (spec: other `extends`
//!   are shape-only whatever the check says), and every file under a root
//!   init marked shape-only (`ConfigRootPin::shape_only`).
//!
//! Root discovery probes metadata without retaining its descriptors. The
//! read plan deduplicates FileKey; core then admits roots under its trusted
//! and shape-only budgets. Each admitted source is opened again, compared
//! to the plan, and read from the same descriptor that supplied its facts.
//! Core reports adoption before the next open. Only adopted execution sources
//! retain descriptors; shape-only or excluded candidates close immediately.
//! Loader retains execution source, root, parent, link, listing and approval evidence until
//! N2 calls verified immediately before publication.
//!
//! Every walk, listing, read and revalidation here is charged to the
//! session's `IoMeter` (`io_meter`, units and caps there). A refused charge
//! makes the session incomplete and, through the meter's latch, stops all
//! further source I/O of the session; the trust record's own state-root
//! evidence is not a config source and is not charged.
use super::evidence::{Encoder, EvidenceExport};
use crate::commands::group_policy::SystemGroups;
use crate::commands::io_meter::{AxisExceeded, AxisUse, HelperAxis, IoMeter};
use crate::commands::runtime_root::{Chain, open_chain_metered};
use crate::commands::source_path::Resolved;
use crate::commands::sys;
use crate::commands::trust_record::{Record, RecordEvidence};
use bingsu_core::config::source::{
    ExtendsRef, FileKey, Found, OpenError, Opened, Resolver, Root, RootMeta, Status, Trust,
};
use bingsu_core::config::tree::{FILE_BYTES_MAX, SyntaxError, Table};
use bingsu_core::fs_trust::{GroupOracle, Refusal};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{Read, Seek};
use std::os::fd::AsFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

/// The built-in source's key: no file has inode 0.
pub const BUILTIN_KEY: FileKey = FileKey { dev: 0, ino: 0 };

/// The two names of the settings folder's own file, TOML first. Both stand
/// in one place: `config edit` opens the one the reader reads.
pub(crate) fn root_names(root: &Path) -> [PathBuf; 2] {
    [root.join("config.toml"), root.join("config.json")]
}

/// Which of a place's two names is its file, by the reader's rule: one name
/// present is the file, both present are an error (E308) and neither is
/// read, none present leaves the place empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TwoNames {
    Neither,
    First,
    Second,
    Both,
}

/// Picks the file of a place from its two names. Both names are looked at,
/// first then second, whatever the first shows: the helper observes each
/// one, and its call count is part of its budget.
pub(crate) fn pick_name(names: [&Path; 2], present: impl Fn(&Path) -> bool) -> TwoNames {
    let (first, second) = (present(names[0]), present(names[1]));
    match (first, second) {
        (false, false) => TwoNames::Neither,
        (true, false) => TwoNames::First,
        (false, true) => TwoNames::Second,
        (true, true) => TwoNames::Both,
    }
}

/// A name counts as present when anything is there, a dangling link too.
pub(crate) fn name_present(p: &Path) -> bool {
    !std::fs::symlink_metadata(p).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

/// What `init` pinned and who the user is.
pub struct Places {
    /// Canonical and written roots with checked parent/link/target evidence.
    pub config_root: crate::commands::init::roots::ConfigRootPin,
    /// The home folder from `getpwuid` (`--home`), for `~/` in `extends`.
    pub home: PathBuf,
    pub me: u32,
    pub user: Vec<u8>,
}

/// Why a file that could give execution keys did not (for `config check`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Untrusted {
    /// The safety check refused it (`Unsafe`).
    Unsafe(Refusal),
}

/// What the refresh helper may publish after this read: the files left out were
/// checked to the end, so the rest is verified and its execution units get
/// a marker; the files left out are warned about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verified {
    /// Publish the snapshot and a marker for its execution set. `left_out`:
    /// files dropped (rule 5) or not trusted to run (`Unsafe`), to warn.
    Publish { left_out: Vec<PathBuf> },
    /// A trusted file failed: confirmed, so an invalid marker.
    Invalid,
    /// An observation failed or changed before it could be confirmed:
    /// no new marker; the old one ages out after T.
    Incomplete,
}

/// One file opened and judged.
struct Checked {
    evidence: Resolved,
    key: FileKey,
    size: usize,
    trust: Trust,
    canonical: PathBuf,
    written: PathBuf,
}

/// Independent resource guard, not the 32-file semantic budget. Hitting
/// this marks the session incomplete; it never invents a FileKey.
pub const SESSION_FDS_MAX: usize = 4096;

struct Planned {
    written: PathBuf,
    canonical: PathBuf,
    trust: Trust,
}

struct Listing {
    chain: Chain,
    canonical: PathBuf,
    path_evidence: Vec<u8>,
    file: std::fs::File,
    names: Vec<OsString>,
}

fn config_names(
    file: &std::fs::File,
    canonical: &Path,
    meter: &mut IoMeter,
) -> std::io::Result<Vec<OsString>> {
    meter.charge_folder(canonical)?;
    let mut names: Vec<_> = sys::directory_names_metered(file.as_fd(), meter)?
        .into_iter()
        .filter(|n| {
            let n = n.as_bytes();
            // 이것을 실패시키는 것: conf.d에서 `.yaml`이나 `.yml`을 빼는 것.
            [&b".toml"[..], b".json", b".yaml", b".yml"]
                .iter()
                .any(|ext| n.ends_with(ext))
                && !n.starts_with(b".")
        })
        .collect();
    names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Ok(names)
}

/// Opens and judges files for one config read.
pub struct Loader {
    places: Places,
    #[cfg(test)]
    groups: Option<std::cell::RefCell<Box<dyn GroupOracle>>>,
    record: Option<Record>,
    /// Metadata-only read plan, keyed by identity. Core owns file budgets.
    plan: BTreeMap<FileKey, Planned>,
    /// The latest read awaits core's adoption decision (at most one).
    pending: Option<Checked>,
    /// Executable sources adopted by core, retained through publication.
    held: BTreeMap<FileKey, Checked>,
    pub(super) record_evidence: Option<RecordEvidence>,
    fds: usize,
    fd_cap: usize,
    listing: Option<Listing>,
    /// Roots passed unread, by their stand-in key: why they were not opened.
    unread: BTreeMap<FileKey, OpenError>,
    /// Why each file that could have been trusted was not.
    pub untrusted: Vec<(FileKey, PathBuf, Untrusted)>,
    pub remedies: Vec<(FileKey, String)>,
    /// The `config use` file's new identity, when another file now stands
    /// at the recorded path and it passed the whole safety check. The caller writes it back with
    /// `trust_record::write`.
    pub renew: Option<Record>,
    /// False when the source set could not be listed to the end.
    complete: bool,
    observed: BTreeMap<PathBuf, Vec<u8>>,
    absent: BTreeMap<PathBuf, (PathBuf, Vec<u8>)>,
    edges: Vec<(FileKey, ExtendsRef, PathBuf)>,
    /// The session's source I/O; `revalidate` charges it through `&self`.
    meter: std::cell::RefCell<IoMeter>,
}

fn open_error(reason: impl Into<String>, trust: Trust) -> OpenError {
    OpenError {
        reason: reason.into(),
        trust,
    }
}

/// Reads at most `limit` bytes; on an error `bytes` keeps what was read.
fn read_source(
    file: &mut std::fs::File,
    limit: u64,
    bytes: &mut Vec<u8>,
) -> std::io::Result<usize> {
    #[cfg(test)]
    if let Some(r) = tests::faulty_read(file, limit, bytes) {
        return r;
    }
    file.by_ref().take(limit).read_to_end(bytes)
}

fn errno_text(e: &std::io::Error) -> String {
    e.raw_os_error()
        .map_or_else(|| e.to_string(), |n| format!("errno {n}"))
}

impl Loader {
    pub fn new(places: Places) -> Self {
        Self::new_metered(places, IoMeter::session())
    }

    /// A Loader that continues a meter which already charged the round's
    /// config root walk (`ConfigRootPin::reopen_metered`).
    pub(crate) fn new_metered(places: Places, meter: IoMeter) -> Self {
        let mut loader = Self {
            #[cfg(test)]
            groups: None,
            record: None,
            held: BTreeMap::new(),
            plan: BTreeMap::new(),
            record_evidence: None,
            fds: places.config_root.evidence.fd_count(),
            places,
            pending: None,
            fd_cap: SESSION_FDS_MAX,
            listing: None,
            unread: BTreeMap::new(),
            untrusted: Vec::new(),
            remedies: Vec::new(),
            renew: None,
            complete: true,
            observed: BTreeMap::new(),
            absent: BTreeMap::new(),
            edges: Vec::new(),
            meter: std::cell::RefCell::new(meter),
        };
        if loader.places.config_root.evidence.canonical != loader.places.config_root.path {
            let missing = loader.places.config_root.path.clone();
            loader.observe_absence(&missing);
        }
        loader
    }

    // Production creates a fresh system oracle for each walk. Tests can keep
    // the same undecidable oracle through discovery, reads and publication.
    fn with_groups<T>(&self, f: impl FnOnce(&mut dyn GroupOracle) -> T) -> T {
        #[cfg(test)]
        if let Some(groups) = &self.groups {
            return f(groups.borrow_mut().as_mut());
        }
        f(&mut SystemGroups::new(&self.places.user))
    }

    /// The only production interface for an approved external config.
    pub fn with_record(places: Places, evidence: RecordEvidence) -> Self {
        Self::with_record_metered(places, evidence, IoMeter::session())
    }

    pub(crate) fn with_record_metered(
        places: Places,
        evidence: RecordEvidence,
        meter: IoMeter,
    ) -> Self {
        let mut loader = Self::new_metered(places, meter);
        loader.record = Some(evidence.record.clone());
        loader.fds += evidence.fd_count();
        loader.record_evidence = Some(evidence);
        loader
    }

    /// N2 calls this immediately before publishing, while Loader still owns
    /// every original fd. Changed evidence means no new marker. A fresh
    /// oracle checks memberships again; cached per-walk answers do not leak.
    pub fn revalidate(&self) -> Result<(), String> {
        self.with_groups(|groups| self.revalidate_with(groups))
    }

    /// What this session has charged so far, per axis.
    pub(crate) fn io_used(&self) -> AxisUse {
        self.meter.borrow().all_used()
    }

    /// Whether `more` still fits on every axis (nothing is charged).
    pub(crate) fn io_fits(&self, more: &AxisUse) -> Result<(), AxisExceeded> {
        self.meter.borrow_mut().fits(more)
    }

    fn revalidate_with(&self, groups: &mut dyn GroupOracle) -> Result<(), String> {
        if !self.complete {
            return Err("incomplete session".into());
        }
        let meter = &mut *self.meter.borrow_mut();
        for (path, before) in &self.observed {
            let now = Resolved::open_metered(path, self.places.me, groups, meter)
                .map_err(|e| e.to_string())?;
            if now.evidence_export().map_err(|e| e.to_string())? != *before {
                return Err("source observation changed".into());
            }
        }
        for (path, (prefix, before)) in &self.absent {
            if !std::fs::symlink_metadata(path)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            {
                return Err("absence changed".into());
            }
            let now = Resolved::open_dir_metered(prefix, self.places.me, groups, meter)
                .map_err(|e| e.to_string())?;
            if now.evidence_export().map_err(|e| e.to_string())? != *before {
                return Err("absence parent changed".into());
            }
        }
        if let Some(listing) = &self.listing {
            let now = Resolved::open_dir_metered(
                &self.places.config_root.path.join("conf.d"),
                self.places.me,
                groups,
                meter,
            )
            .map_err(|e| e.to_string())?;
            if now.evidence_export().map_err(|e| e.to_string())? != listing.path_evidence {
                return Err("conf.d path changed".into());
            }
            listing
                .chain
                .revalidate_metered(meter)
                .map_err(|e| e.to_string())?;
            if config_names(&listing.file, &listing.canonical, meter).map_err(|e| e.to_string())?
                != listing.names
            {
                return Err("conf.d names changed".into());
            }
        }
        let root = &self.places.config_root;
        // A shape-only root grants nothing to run; it must still show no
        // refusal other than `Undecided`, and its evidence must not change.
        if root.shape_only {
            root.evidence
                .revalidate_assuming_decided_metered(self.places.me, groups, meter)
        } else {
            root.evidence
                .revalidate_metered(self.places.me, groups, meter)
        }
        .map_err(|e| format!("config root: {e}"))?;
        if let Some(record) = &self.record_evidence {
            record
                .revalidate(self.places.me, groups)
                .map_err(|e| format!("record: {e:?}"))?;
        } else if self.record.is_some() {
            return Err("approval has no descriptor evidence".into());
        }
        for c in self.held.values().filter(|c| c.trust == Trust::Executable) {
            c.evidence
                .revalidate_metered(self.places.me, groups, meter)
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn observe_absence(&mut self, path: &Path) {
        let mut prefix = path.parent();
        while let Some(parent) = prefix {
            match self.with_groups(|groups| {
                Resolved::open_dir_metered(
                    parent,
                    self.places.me,
                    groups,
                    &mut self.meter.borrow_mut(),
                )
            }) {
                Ok(e) => {
                    match e.evidence_export() {
                        Ok(bytes) => {
                            self.absent
                                .insert(path.to_path_buf(), (parent.to_path_buf(), bytes));
                        }
                        Err(_) => self.complete = false,
                    }
                    return;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => prefix = parent.parent(),
                Err(_) => break,
            }
        }
        self.complete = false;
    }

    /// Comparison data comes from this session, never from a second stat-only
    /// summary. Shape-only observations are exported before their fds close.
    pub fn evidence_export(
        &self,
        files: &[Found],
        state: &Path,
        version: [u32; 3],
        build: &[u8],
        selection: &[u8],
    ) -> std::io::Result<EvidenceExport> {
        let mut e = Encoder::new();
        e.path(&self.places.config_root.path);
        e.path(state);
        e.path(&self.places.config_root.written);
        e.path(&self.places.home);
        e.byte(u8::from(self.places.config_root.shape_only));
        for n in version {
            e.num(n.into());
        }
        e.blob(build);
        e.blob(selection);
        let context_end = e.len();
        e.catalog(files);
        let catalog_end = e.len();
        e.count(self.edges.len());
        for (from, reference, path) in &self.edges {
            e.num(from.dev);
            e.num(from.ino);
            e.blob(reference.text.as_bytes());
            e.num(reference.span.start.into());
            e.num(reference.span.end.into());
            e.path(path);
        }
        let edges_end = e.len();
        e.count(self.observed.len());
        for (p, b) in &self.observed {
            e.path(p);
            e.blob(b);
        }
        let observations_end = e.len();
        e.count(self.absent.len());
        for (p, (prefix, b)) in &self.absent {
            e.path(p);
            e.path(prefix);
            e.blob(b);
        }
        let absent_end = e.len();
        e.blob(&self.places.config_root.evidence.evidence_export()?);
        e.count(self.held.len());
        for (key, c) in &self.held {
            e.num(key.dev);
            e.num(key.ino);
            e.blob(&c.evidence.evidence_export()?);
        }
        let held_end = e.len();
        e.byte(u8::from(self.listing.is_some()));
        if let Some(l) = &self.listing {
            e.chain(&l.chain);
            e.blob(&l.path_evidence);
            e.count(l.names.len());
            for n in &l.names {
                e.blob(n.as_bytes());
            }
        }
        e.byte(u8::from(self.complete));
        let listing_end = e.len();
        e.byte(u8::from(self.record_evidence.is_some()));
        if let Some(r) = &self.record_evidence {
            r.export(&mut e);
        }
        Ok(EvidenceExport {
            comparison: e.finish()?,
            context_end,
            catalog_end,
            edges_end,
            observations_end,
            absent_end,
            held_end,
            listing_end,
        })
    }

    /// Where a canonical path may give execution keys: under the config
    /// root, or the `config use` file (its identity is compared after the
    /// file is open).
    /// Under a shape-only root nothing is a trusted place, the `config use`
    /// file included when it lies under that root.
    fn trusted_place(&self, canonical: &Path) -> bool {
        let root = &self.places.config_root;
        let under_root = canonical.starts_with(&root.path);
        (under_root && !root.shape_only)
            || (self.record.as_ref().is_some_and(|r| r.path == canonical)
                && !(under_root && root.shape_only))
    }

    /// Candidate place only; this never grants execution trust on its own.
    /// Resolved checks every parent chain, link owner and folder target.
    fn linked_from_root(&self, written: &Path) -> bool {
        !self.places.config_root.shape_only
            && written.starts_with(&self.places.config_root.path)
            && !written
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
    }

    fn check(&mut self, written: &Path) -> Result<Checked, OpenError> {
        let evidence = self
            .with_groups(|groups| {
                Resolved::open_metered(
                    written,
                    self.places.me,
                    groups,
                    &mut self.meter.borrow_mut(),
                )
            })
            .map_err(|e| {
                // A failed walk proves neither a trusted place nor a stable
                // absence. ENOENT can be a concurrent save or a broken link.
                // Optional roots have their own checked absence path in roots().
                self.complete = false;
                open_error(errno_text(&e), Trust::ShapeOnly)
            })?;
        match evidence.evidence_export() {
            Ok(bytes) => {
                if self.observed.get(written).is_some_and(|old| old != &bytes) {
                    self.complete = false;
                }
                self.observed.entry(written.to_path_buf()).or_insert(bytes);
            }
            Err(_) => self.complete = false,
        }
        let canonical = evidence.canonical.clone();
        let key = FileKey {
            dev: evidence.stamp.dev,
            ino: evidence.stamp.ino,
        };
        let place = self.trusted_place(&canonical) || self.linked_from_root(written);
        let trust = if !place {
            Trust::ShapeOnly
        } else if let Some(r) = evidence.refusal {
            if !self
                .plan
                .get(&key)
                .is_some_and(|p| p.trust == Trust::Executable)
                && !self
                    .held
                    .get(&key)
                    .is_some_and(|c| c.trust == Trust::Executable)
            {
                if matches!(r, Refusal::Undecided { .. }) {
                    self.remedies.push((
                        key,
                        crate::commands::group_policy::undecided_remedy(
                            evidence.blocked_path.as_deref().unwrap_or(&canonical),
                        ),
                    ));
                }
                self.untrusted
                    .push((key, canonical.clone(), Untrusted::Unsafe(r)));
            }
            Trust::Unsafe
        } else {
            // A safe alias promotes this identity, including its diagnostics.
            self.untrusted.retain(|(k, _, _)| *k != key);
            self.remedies.retain(|(k, _)| *k != key);
            Trust::Executable
        };
        Ok(Checked {
            key,
            size: usize::try_from(evidence.stamp.size).unwrap_or(usize::MAX),
            trust,
            canonical,
            written: written.to_path_buf(),
            evidence,
        })
    }

    fn read_candidate(&mut self, mut c: Checked) -> Result<Opened, OpenError> {
        let mut bytes = Vec::new();
        // Never ask for more than one byte past what B has left.
        let meter = self.meter.get_mut();
        let room = meter.room(HelperAxis::B);
        let read = c.evidence.file.rewind().and_then(|()| {
            let limit = (FILE_BYTES_MAX as u64 + 1).min(room.saturating_add(1));
            read_source(&mut c.evidence.file, limit, &mut bytes)
        });
        // `read_to_end` keeps the bytes it read before an error: they count
        // too, so failing reads cannot go on past B.
        let charged = meter.charge(HelperAxis::B, bytes.len() as u64);
        read.and(charged.map_err(std::io::Error::from))
            .map_err(|e| {
                self.complete = false;
                open_error(errno_text(&e), c.trust)
            })?;
        if c.trust == Trust::Executable {
            self.with_groups(|groups| {
                c.evidence
                    .revalidate_metered(self.places.me, groups, &mut self.meter.borrow_mut())
            })
            .map_err(|e| {
                self.complete = false;
                open_error(e.to_string(), c.trust)
            })?;
            if let Some(r) = self.record.as_ref().filter(|r| r.path == c.canonical)
                && (r.dev, r.ino) != (c.key.dev, c.key.ino)
            {
                self.renew = Some(Record {
                    dev: c.key.dev,
                    ino: c.key.ino,
                    path: c.canonical.clone(),
                });
            }
        }
        let opened = Opened {
            key: c.key,
            bytes,
            trust: c.trust,
            display: c.canonical.as_os_str().as_bytes().to_vec(),
        };
        self.pending = Some(c);
        Ok(opened)
    }

    /// Built-in, config.toml or config.json (or the recorded path, which
    /// stands in for both), sorted conf.d names (`.toml` and `.json`),
    /// config.local.toml or config.local.json. A place holding both of its
    /// names reads neither (E308). All candidates are probed one at a time and
    /// deduplicated by FileKey; core owns the semantic file/byte budgets.
    /// The caller supplies the compiled-in default TOML; this module does not define it.
    /// Probe fds close before the next candidate. After reading, adopt
    /// retains only execution evidence, bounded by SESSION_FDS_MAX.
    pub fn roots(&mut self, builtin: &[u8]) -> Vec<Root> {
        let mut out = vec![Root::Read(Opened {
            key: BUILTIN_KEY,
            bytes: builtin.to_vec(),
            trust: Trust::Executable,
            display: b"(built-in)".to_vec(),
        })];
        let root = self.places.config_root.path.clone();
        // Each place is one path, or the two names of an optional root.
        let mut paths: Vec<Vec<PathBuf>> = Vec::new();
        match &self.record {
            Some(r) => paths.push(vec![r.path.clone()]),
            None => paths.push(root_names(&root).to_vec()),
        }
        let listed = (|| -> std::io::Result<Listing> {
            let meter = &mut *self.meter.borrow_mut();
            let evidence = self.with_groups(|groups| {
                Resolved::open_dir_metered(&root.join("conf.d"), self.places.me, groups, meter)
            })?;
            let path_evidence = evidence.evidence_export()?;
            let canonical = evidence.canonical;
            let chain = open_chain_metered(&canonical, meter)
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            let file = sys::open_dir_at_nofollow(chain.last().as_fd(), std::ffi::OsStr::new("."))?;
            let names = config_names(&file, &canonical, meter)?;
            Ok(Listing {
                chain,
                canonical,
                path_evidence,
                file,
                names,
            })
        })();
        match listed {
            Ok(listing) => {
                paths.extend(
                    listing
                        .names
                        .iter()
                        .map(|n| vec![root.join("conf.d").join(n)]),
                );
                self.fds += listing.chain.fds.len() + 1;
                self.listing = Some(listing);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.observe_absence(&root.join("conf.d"));
            }
            Err(_) => {
                self.complete = false;
            }
        }
        paths.push(vec![
            root.join("config.local.toml"),
            root.join("config.local.json"),
        ]);
        for place in paths {
            // Every candidate counts, the absent optional ones included.
            if (0..place.len()).any(|_| self.meter.get_mut().charge(HelperAxis::R, 1).is_err()) {
                self.complete = false;
                break;
            }
            // The two names of an optional root: absent ones are observed,
            // one present is read, two present fail the place (E308).
            // 이것을 실패시키는 것: 없는 이름의 부재를 관찰하지 않는 것(새로 생긴 파일을 helper가 놓침), 둘 다 있을
            // 때 하나를 고르는 것.
            let p = if let [first, second] = place.as_slice() {
                match pick_name([first, second], name_present) {
                    TwoNames::Neither => {
                        self.observe_absence(first);
                        self.observe_absence(second);
                        continue;
                    }
                    TwoNames::First => {
                        self.observe_absence(second);
                        first.clone()
                    }
                    TwoNames::Second => {
                        self.observe_absence(first);
                        second.clone()
                    }
                    TwoNames::Both => {
                        self.two_formats(&mut out, first, second);
                        continue;
                    }
                }
            } else {
                place[0].clone()
            };
            match self.check(&p) {
                Ok(c) => {
                    let plan = Planned {
                        written: c.written.clone(),
                        canonical: c.canonical.clone(),
                        trust: c.trust,
                    };
                    // Deduplicate identities before core sees the read plan.
                    // If an unsafe alias came first, a later safe alias can
                    // supply execution trust without changing apply order.
                    if let Some(old) = self.plan.get_mut(&c.key) {
                        if old.trust != Trust::Executable && c.trust == Trust::Executable {
                            *old = plan;
                            for root in &mut out {
                                if let Root::File(m) = root
                                    && m.key == c.key
                                {
                                    m.trust = c.trust;
                                    m.display = c.canonical.as_os_str().as_bytes().to_vec();
                                }
                            }
                        }
                        continue;
                    }
                    out.push(Root::File(RootMeta {
                        key: c.key,
                        size: c.size,
                        trust: c.trust,
                        display: c.canonical.as_os_str().as_bytes().to_vec(),
                    }));
                    self.plan.insert(c.key, plan);
                    // All probe descriptors close here. Part S's adoption
                    // decision later selects execution evidence to retain.
                }
                Err(e) => self.pass_unread(&mut out, &p, e),
            }
        }
        out
    }

    /// Both names of one place are present: neither is read, and core fails
    /// the read whatever their trust. Each is still checked, so its evidence
    /// is observed (removing either one changes the session) and an unsafe
    /// one is reported.
    fn two_formats(&mut self, out: &mut Vec<Root>, first: &Path, second: &Path) {
        for p in [first, second] {
            let _ = self.check(p);
        }
        let trust = Trust::Executable;
        let key = FileKey {
            dev: u64::MAX,
            ino: out.len() as u64,
        };
        out.push(Root::TwoFormats {
            meta: RootMeta {
                key,
                size: 0,
                trust,
                display: second.as_os_str().as_bytes().to_vec(),
            },
            other: first.as_os_str().as_bytes().to_vec(),
        });
    }

    /// Passes a root core will not get bytes for, under a stand-in key no
    /// file has (`dev` all ones), keeping why.
    fn pass_unread(&mut self, out: &mut Vec<Root>, p: &Path, e: OpenError) {
        let key = FileKey {
            dev: u64::MAX,
            ino: out.len() as u64,
        };
        out.push(Root::File(RootMeta {
            key,
            size: 0,
            trust: e.trust,
            display: p.as_os_str().as_bytes().to_vec(),
        }));
        self.unread.insert(key, e);
    }

    /// The spelling the read plan used for a file (`config path` shows it
    /// next to the canonical path when the two differ).
    pub fn written_path(&self, key: FileKey) -> Option<&Path> {
        self.plan.get(&key).map(|p| p.written.as_path())
    }

    /// Whether this reading read everything it met: `false` when a folder
    /// could not be listed, a path walked, a file read whole, or a limit
    /// was reached. `verified` also checks the evidence again.
    pub(crate) fn read_whole(&self) -> bool {
        self.complete
    }

    /// N2 passes the final catalog and whether S3b produced a snapshot.
    /// This boundary deliberately uses only S3a types. Call immediately
    /// before publication, retaining this loader throughout compilation.
    pub fn verified(&self, files: &[Found], compiled: bool) -> Verified {
        if !self.complete {
            return Verified::Incomplete;
        }
        if self.revalidate().is_err() {
            return Verified::Incomplete;
        }
        if !compiled {
            return Verified::Invalid;
        }
        let left_out = files
            .iter()
            .filter(|f| f.status == Status::Dropped || f.trust == Trust::Unsafe)
            .map(|f| PathBuf::from(OsString::from_vec(f.opened.display.clone())))
            .collect();
        Verified::Publish { left_out }
    }

    /// The path an `extends` entry of `from` names, before
    /// canonicalization (`setup` records where each one led).
    pub(crate) fn resolve_ref(&self, from: &Opened, text: &str) -> Option<PathBuf> {
        self.resolve(from, text).ok()
    }

    /// The path an `extends` entry names, before canonicalization.
    fn resolve(&self, from: &Opened, text: &str) -> Result<PathBuf, &'static str> {
        if text.contains("://") {
            return Err("only local files");
        }
        if text.starts_with('$') {
            return Err("environment variables are not expanded");
        }
        if let Some(rest) = text.strip_prefix("~/") {
            return Ok(self.places.home.join(rest));
        }
        if text.starts_with('~') {
            return Err("only ~/ (the user's own home) is supported");
        }
        let p = Path::new(text);
        if p.is_absolute() {
            return Ok(p.to_path_buf());
        }
        let from = PathBuf::from(OsString::from_vec(from.display.clone()));
        match from.parent() {
            Some(dir) if from.is_absolute() => Ok(dir.join(p)),
            _ => Err("a relative path in a file without a folder"),
        }
    }
}

impl Resolver for Loader {
    fn adopt(&mut self, key: FileKey, trust: Option<Trust>) {
        let Some(c) = self.pending.take() else { return };
        assert_eq!(
            c.key, key,
            "adoption must immediately follow the matching read"
        );
        // Shape-only bytes (including tainted safe paths) carry no execution
        // authority. Excluded sources close here, before the next edge opens.
        if trust != Some(Trust::Executable) {
            return;
        }
        let count = c.evidence.fd_count();
        let previous = self
            .held
            .get(&c.key)
            .map_or(0, |old| old.evidence.fd_count());
        if self.fds - previous + count > self.fd_cap {
            self.complete = false;
            return;
        }
        // Preserve stronger evidence when an alias is visited through a less
        // trusted path. Its bytes still came from the same identity.
        if !self
            .held
            .get(&c.key)
            .is_some_and(|old| old.trust == Trust::Executable && c.trust != Trust::Executable)
        {
            self.fds = self.fds - previous + count;
            self.held.insert(c.key, c);
        }
    }

    fn open(&mut self, from: &Opened, r: &ExtendsRef) -> Result<Opened, OpenError> {
        // Charged before resolving: refused, duplicate and cyclic entries count.
        if let Err(e) = self.meter.get_mut().charge(HelperAxis::R, 1) {
            self.complete = false;
            return Err(open_error(
                errno_text(&std::io::Error::from(e)),
                Trust::ShapeOnly,
            ));
        }
        let lexical = self.resolve(from, &r.text);
        let path = lexical.map_err(|why| open_error(why, Trust::ShapeOnly))?;
        self.edges.push((from.key, r.clone(), path.clone()));
        let c = self.check(&path)?;
        self.read_candidate(c)
    }

    fn parse_yaml(&mut self, text: &str) -> Result<Table, Vec<SyntaxError>> {
        super::config_yaml::parse(text)
    }

    fn open_root(&mut self, m: &RootMeta) -> Result<Opened, OpenError> {
        if let Some(e) = self.unread.remove(&m.key) {
            return Err(e);
        }
        let p = self
            .plan
            .get(&m.key)
            .ok_or_else(|| open_error("not in read plan", m.trust))?;
        let (written, canonical, trust) = (p.written.clone(), p.canonical.clone(), p.trust);
        let c = self.check(&written).inspect_err(|_| {
            self.complete = false;
        })?;
        if c.key != m.key || c.canonical != canonical || c.trust != trust {
            self.complete = false;
            return Err(open_error("source changed since read plan", m.trust));
        }
        self.read_candidate(c)
    }
}

#[cfg(test)]
mod tests;
