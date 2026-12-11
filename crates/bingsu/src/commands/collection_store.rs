//! Helper-owned immutable responses. The worker receives only a read-only,
//! close-only duplicate of the acquired open file description.
use super::{
    collection_gc,
    snapshot_store::{self, CheckedContextFd, StoreError},
    sys,
};
use bingsu_core::{
    collection::{
        response::Completed,
        wire::{Binding, STREAM_MAX},
    },
    command::response::{self as command, Entry, Response},
    field::SegmentDecl,
    snapshot::Clock,
};
use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Read},
    os::fd::AsFd,
};

pub(crate) const RESPONSE: &str = "response";
pub(crate) const PREVIOUS: &str = "previous";
pub(crate) const STAGE: &str = ".response.stage";
pub(crate) const LOCK: &str = "collection.lock";
pub(crate) const LEGACY_REQUEST: &str = ".stage-request";
/// The command response of this cwd, and its stage.
pub(crate) const COMMAND: &str = "command";
pub(crate) const COMMAND_STAGE: &str = ".command.stage";
pub(crate) const FILES: [&str; 7] = [
    RESPONSE,
    PREVIOUS,
    STAGE,
    LEGACY_REQUEST,
    COMMAND,
    COMMAND_STAGE,
    LOCK,
];

/// The largest command response file (C4).
pub(crate) const COMMAND_MAX: usize = command::RESPONSE_MAX;

/// The largest content a store file may hold.
pub(crate) fn file_cap(name: &str) -> usize {
    match name {
        LOCK => 0,
        COMMAND | COMMAND_STAGE => COMMAND_MAX,
        _ => STREAM_MAX,
    }
}

/// What a store belongs to: the exact config and state roots, the raw cwd
/// and the clock of the admitting round. A collection response and a
/// command response of one cwd share the store.
pub(crate) struct Key {
    pub config: Vec<u8>,
    pub state: Vec<u8>,
    pub cwd: Vec<u8>,
    pub boot: [u8; 16],
    pub kind: u8,
    pub domain: [u8; 16],
    pub resume: u64,
    /// The address name under `collections-v1`.
    pub address: String,
}
impl Key {
    pub(crate) fn of_collection(b: &Binding) -> Self {
        Self {
            config: b.config.clone(),
            state: b.state.clone(),
            cwd: b.cwd.clone(),
            boot: b.snapshot.boot,
            kind: b.clock_kind,
            domain: b.domain,
            resume: b.resume,
            address: b.components()[1].clone(),
        }
    }
    pub(crate) fn of_command(b: &command::Binding) -> Self {
        Self {
            config: b.config.clone(),
            state: b.state.clone(),
            cwd: b.cwd.clone(),
            boot: b.boot,
            kind: b.clock_kind,
            domain: b.domain,
            resume: b.resume,
            address: bingsu_core::collection::cwd_hash::address(&b.cwd),
        }
    }
}

#[allow(
    clippy::large_enum_variant,
    reason = "admission transfers the owned store without a second allocation"
)]
pub(crate) enum Admission {
    Admitted(CollectionStore),
    Deferred(collection_gc::GcStop),
}
#[cfg(test)]
impl Admission {
    fn into_store(self) -> Result<CollectionStore, StoreError> {
        match self {
            Self::Admitted(store) => Ok(store),
            Self::Deferred(_) => Err(StoreError::Busy),
        }
    }
}

pub(crate) struct CollectionStore {
    chain: Vec<File>,
    names: [String; 3],
    lock: File,
    key: Key,
    /// The collection binding, for a store admitted to publish a collection.
    binding: Option<Binding>,
    catalog: &'static [SegmentDecl],
    me: u32,
    pub(crate) lock_acquired: Option<u64>,
    pub(crate) response_renamed: std::sync::Arc<std::sync::atomic::AtomicU64>,
}
impl CollectionStore {
    pub(crate) fn admit(
        context: &CheckedContextFd,
        binding: &Binding,
        now: Clock,
    ) -> Result<Admission, StoreError> {
        Self::admit_inner(
            context,
            binding,
            now,
            bingsu_core::field::BUILTIN,
            None,
            || collection_gc::GcBudget::default().start(),
            &mut |_| {},
        )
    }
    #[cfg(test)]
    #[allow(dead_code, reason = "native collection_store integration target")]
    pub(crate) fn fixture(
        context: &CheckedContextFd,
        binding: &Binding,
        now: Clock,
        catalog: &'static [SegmentDecl],
        address: Option<String>,
    ) -> Result<Self, StoreError> {
        Self::admit_inner(
            context,
            binding,
            now,
            catalog,
            address,
            Self::fixture_inventory_meter,
            &mut |_| {},
        )?
        .into_store()
    }
    #[cfg(test)]
    #[allow(dead_code, reason = "native admission race fixture")]
    pub(crate) fn fixture_admission_hook(
        context: &CheckedContextFd,
        binding: &Binding,
        now: Clock,
        catalog: &'static [SegmentDecl],
        hook: &mut dyn FnMut(&str),
    ) -> Result<Self, StoreError> {
        Self::admit_inner(
            context,
            binding,
            now,
            catalog,
            None,
            Self::fixture_inventory_meter,
            hook,
        )?
        .into_store()
    }
    #[cfg(test)]
    fn fixture_inventory_meter() -> sys::CollectionMeter {
        // Functional admission checks share the production operation budget,
        // without depending on how long the test thread is descheduled.
        sys::CollectionMeter::fixture_operations(collection_gc::GcBudget::default().max_ops)
    }
    #[cfg(test)]
    #[allow(dead_code, reason = "native collection_store integration target")]
    pub(crate) fn fixture_admit(
        context: &CheckedContextFd,
        binding: &Binding,
        now: Clock,
        catalog: &'static [SegmentDecl],
        budget: collection_gc::GcBudget,
        clock: Option<fn() -> u64>,
    ) -> Result<Admission, StoreError> {
        Self::admit_inner(
            context,
            binding,
            now,
            catalog,
            None,
            || match clock {
                Some(clock) => {
                    sys::CollectionMeter::fixture_clock(budget.max_ops, budget.max_ns, clock)
                }
                None => sys::CollectionMeter::fixture_operations(budget.max_ops),
            },
            &mut |_| {},
        )
    }
    fn admit_inner(
        context: &CheckedContextFd,
        binding: &Binding,
        now: Clock,
        catalog: &'static [SegmentDecl],
        address: Option<String>,
        start_inventory_meter: impl FnOnce() -> sys::CollectionMeter,
        hook: &mut dyn FnMut(&str),
    ) -> Result<Admission, StoreError> {
        // Encoding validates all raw paths and the context CRC before any mkdir.
        let probe = Completed {
            language_queries: Vec::new(),
            languages: Vec::new(),
            progress: Default::default(),
            request_id: bingsu_core::collection::wire::M3B_REQUEST_ID,
            binding: binding.clone(),
            completed_at_ns: now.now,
            reason: bingsu_core::collection::wire::EndReason::WorkerExit,
            updates: vec![],
        };
        probe
            .encode_with_catalog(catalog)
            .map_err(|_| StoreError::Unsafe)?;
        let mut key = Key::of_collection(binding);
        if let Some(address) = address {
            key.address = address;
        }
        let result = Self::admit_work(
            context,
            key,
            Some(binding.clone()),
            now,
            catalog,
            start_inventory_meter,
            hook,
        );
        match result {
            Err(StoreError::Busy) => Ok(Admission::Deferred(collection_gc::GcStop::Busy)),
            other => other,
        }
    }
    /// A store for the command response of `binding`'s cwd: the same
    /// folder, lock and space accounting as a collection response.
    pub(crate) fn admit_commands(
        context: &CheckedContextFd,
        binding: &command::Binding,
        now: Clock,
    ) -> Result<Admission, StoreError> {
        Self::admit_commands_with(context, binding, now, || {
            collection_gc::GcBudget::default().start()
        })
    }
    /// `admit_commands` whose first-time inventory counts operations only:
    /// the native tests run in parallel, where a 20 ms clock is a race.
    #[cfg(test)]
    #[allow(dead_code, reason = "native collection_store integration target")]
    pub(crate) fn fixture_commands(
        context: &CheckedContextFd,
        binding: &command::Binding,
        now: Clock,
    ) -> Result<Admission, StoreError> {
        Self::admit_commands_with(context, binding, now, Self::fixture_inventory_meter)
    }
    fn admit_commands_with(
        context: &CheckedContextFd,
        binding: &command::Binding,
        now: Clock,
        start_inventory_meter: impl FnOnce() -> sys::CollectionMeter,
    ) -> Result<Admission, StoreError> {
        // Encoding validates all raw paths and the context CRC before any mkdir.
        Response {
            binding: binding.clone(),
            entries: Vec::new(),
        }
        .encode()
        .map_err(|_| StoreError::Unsafe)?;
        let result = Self::admit_work(
            context,
            Key::of_command(binding),
            None,
            now,
            bingsu_core::field::BUILTIN,
            start_inventory_meter,
            &mut |_| {},
        );
        match result {
            Err(StoreError::Busy) => Ok(Admission::Deferred(collection_gc::GcStop::Busy)),
            other => other,
        }
    }
    fn admit_work(
        context: &CheckedContextFd,
        key: Key,
        binding: Option<Binding>,
        now: Clock,
        catalog: &'static [SegmentDecl],
        start_inventory_meter: impl FnOnce() -> sys::CollectionMeter,
        hook: &mut dyn FnMut(&str),
    ) -> Result<Admission, StoreError> {
        if context.config != key.config
            || context.state != key.state
            || now.boot != key.boot
            || now.kind != key.kind
            || now.domain != key.domain
            || now.resume != key.resume
        {
            return Err(StoreError::Unsafe);
        }
        let me = sys::current_uid();
        let names = [
            String::from("collections-v1"),
            key.address.clone(),
            String::from("store"),
        ];
        // This lock order also covers the gap before the collection flock.
        let mut registration = match collection_gc::Registration::open(
            &context.runtime,
            me,
            now,
            catalog,
            start_inventory_meter,
        )? {
            Ok(registration) => registration,
            Err(stop) => return Ok(Admission::Deferred(stop)),
        };
        registration.reserve(context, &key.cwd, &names[1], now)?;
        hook("reserved_before_mkdir");
        let mut chain = vec![context.dir.try_clone()?];
        let mut created = 0;
        for name in &names {
            let parent = chain.last().unwrap();
            created += u64::from(sys::mkdir_at(parent.as_fd(), OsStr::new(name), 0o700)?);
            let child = sys::open_dir_at_nofollow(parent.as_fd(), OsStr::new(name))?;
            snapshot_store::check_directory(&child, me)?;
            snapshot_store::same_name(&child, parent.as_fd(), name)?;
            chain.push(child);
        }
        let dir = chain.last().unwrap();
        let lock = close_only_lock(dir, LOCK, me, true)?;
        let lock_acquired = super::collector_process::now_ns().ok();
        registration.attach(dir, created)?;
        let store = Self {
            chain,
            names,
            lock,
            key,
            binding,
            catalog,
            me,
            lock_acquired,
            response_renamed: std::sync::Arc::default(),
        };
        store.verify()?;
        // Check raw cwd even when a catalog entry points to the right hash.
        for name in [RESPONSE, PREVIOUS] {
            store.read_response(name)?;
        }
        store.recover_stage()?;
        Ok(Admission::Admitted(store))
    }
    pub(crate) fn worker_lock(&self) -> io::Result<File> {
        self.lock.try_clone()
    }
    fn dir(&self) -> &File {
        self.chain.last().unwrap()
    }
    fn verify(&self) -> Result<(), StoreError> {
        for (i, name) in self.names.iter().enumerate() {
            snapshot_store::check_directory(&self.chain[i], self.me)?;
            snapshot_store::check_directory(&self.chain[i + 1], self.me)?;
            snapshot_store::same_name(&self.chain[i + 1], self.chain[i].as_fd(), name)?;
        }
        snapshot_store::check_data(&self.lock, 0, self.me)?;
        snapshot_store::same_name(&self.lock, self.dir().as_fd(), LOCK)
    }
    fn read_response(
        &self,
        name: &str,
    ) -> Result<Option<(File, Completed, sys::Stamp)>, StoreError> {
        let Some((file, bytes)) = read_checked(self.dir(), name, STREAM_MAX, self.me)? else {
            return Ok(None);
        };
        let Ok(completed) = Completed::decode_with_catalog(&bytes, self.catalog) else {
            // Only content damage is absence. read_checked already enforced
            // safe metadata and immutable fd/name identity; we retain the lock.
            snapshot_store::same_name(&file, self.dir().as_fd(), name)?;
            sys::unlink_at(self.dir().as_fd(), OsStr::new(name))?;
            return Ok(None);
        };
        if completed.binding.config != self.key.config
            || completed.binding.state != self.key.state
            || completed.binding.cwd != self.key.cwd
        {
            return Err(StoreError::Busy);
        }
        let stamp = sys::file_stamp(&file)?;
        Ok(Some((file, completed, stamp)))
    }
    fn recover_stage(&self) -> Result<(), StoreError> {
        self.verify()?;
        remove_checked(self.dir(), STAGE, STREAM_MAX, self.me)?;
        remove_checked(self.dir(), LEGACY_REQUEST, STREAM_MAX, self.me)?;
        Ok(())
    }
    /// The command response in this store, if any, with the file it was
    /// read from. A damaged one is removed (only content damage is
    /// absence); one of another config, state or cwd refuses the store.
    fn read_command(&self) -> Result<Option<(File, Response, sys::Stamp)>, StoreError> {
        let Some((file, bytes)) = read_checked(self.dir(), COMMAND, COMMAND_MAX, self.me)? else {
            return Ok(None);
        };
        let Ok(response) = Response::decode(&bytes) else {
            snapshot_store::same_name(&file, self.dir().as_fd(), COMMAND)?;
            sys::unlink_at(self.dir().as_fd(), OsStr::new(COMMAND))?;
            return Ok(None);
        };
        if response.binding.config != self.key.config
            || response.binding.state != self.key.state
            || response.binding.cwd != self.key.cwd
        {
            return Err(StoreError::Busy);
        }
        let stamp = sys::file_stamp(&file)?;
        Ok(Some((file, response, stamp)))
    }
    /// Publishes this round's command results: under the store lock the
    /// current response is read again, `mine` merged in (only the units this
    /// round ran, only newer results), and the result installed atomically.
    /// The response published.
    pub(crate) fn publish_commands(
        &mut self,
        binding: &command::Binding,
        mine: &[Entry],
    ) -> Result<Response, StoreError> {
        self.publish_commands_inner(binding, mine, &mut |_| {})
    }
    #[cfg(test)]
    #[allow(dead_code, reason = "native collection_store integration target")]
    pub(crate) fn publish_commands_with_hook(
        &mut self,
        binding: &command::Binding,
        mine: &[Entry],
        hook: &mut dyn FnMut(&str),
    ) -> Result<Response, StoreError> {
        self.publish_commands_inner(binding, mine, hook)
    }
    fn publish_commands_inner(
        &mut self,
        binding: &command::Binding,
        mine: &[Entry],
        hook: &mut dyn FnMut(&str),
    ) -> Result<Response, StoreError> {
        if Key::of_command(binding).cwd != self.key.cwd
            || binding.config != self.key.config
            || binding.state != self.key.state
        {
            return Err(StoreError::Unsafe);
        }
        self.verify()?;
        let current = self.read_command()?;
        // Only a command publication touches the command stage: collection
        // admissions keep their call count.
        remove_checked(self.dir(), COMMAND_STAGE, COMMAND_MAX, self.me)?;
        hook("read_again");
        let merged = command::merge(current.as_ref().map(|c| &c.1), binding, mine);
        let bytes = merged.encode().map_err(|_| StoreError::Unsafe)?;
        let staged = snapshot_store::stage_verified(
            self.dir(),
            self.me,
            COMMAND_STAGE,
            &bytes,
            COMMAND_MAX,
            &mut |actual| match Response::decode(actual) {
                Ok(decoded) if decoded == merged => Ok(()),
                _ => Err(StoreError::Unsafe),
            },
            hook,
        )?;
        self.verify()?;
        match &current {
            Some((file, _, stamp)) => {
                if sys::file_stamp(file)? != *stamp {
                    return Err(StoreError::Unsafe);
                }
                snapshot_store::same_name(file, self.dir().as_fd(), COMMAND)?;
            }
            None if sys::at_stamp(self.dir().as_fd(), OsStr::new(COMMAND))
                .is_err_and(|e| e.kind() == io::ErrorKind::NotFound) => {}
            None => return Err(StoreError::Unsafe),
        }
        staged.install(self.dir(), self.me, COMMAND_STAGE, COMMAND, COMMAND_MAX)?;
        Ok(merged)
    }
    /// A result without an update makes no record: the newest record is the one the prompt reads, and
    /// one without updates would leave every segment of the previous record
    /// pending. Its language results reach the round through the helper.
    pub(crate) fn publish(&mut self, result: &Completed) -> Result<(), StoreError> {
        // Fails without it: a_result_without_updates_makes_no_record.
        if result.updates.is_empty() {
            return Ok(());
        }
        self.publish_inner(result, &mut |_| {})
    }
    #[cfg(test)]
    #[allow(dead_code, reason = "native collection_store integration target")]
    pub(crate) fn publish_with_hook(
        &mut self,
        result: &Completed,
        hook: &mut dyn FnMut(&str),
    ) -> Result<(), StoreError> {
        self.publish_inner(result, hook)
    }
    fn publish_inner(
        &mut self,
        result: &Completed,
        hook: &mut dyn FnMut(&str),
    ) -> Result<(), StoreError> {
        if !self
            .binding
            .as_ref()
            .is_some_and(|b| result.binding.matches(b))
        {
            return Err(StoreError::Unsafe);
        }
        self.verify()?;
        let current = self.read_response(RESPONSE)?;
        let previous = self.read_response(PREVIOUS)?;
        self.recover_stage()?;
        let bytes = result
            .encode_with_catalog(self.catalog)
            .map_err(|_| StoreError::Unsafe)?;
        let staged = snapshot_store::stage_verified(
            self.dir(),
            self.me,
            STAGE,
            &bytes,
            STREAM_MAX,
            &mut |actual| {
                let decoded = Completed::decode_with_catalog(actual, self.catalog)
                    .map_err(|_| StoreError::Unsafe)?;
                if decoded != *result {
                    return Err(StoreError::Unsafe);
                }
                Ok(())
            },
            hook,
        )?;
        self.verify()?;
        staged.verify(self.dir(), self.me, STAGE, STREAM_MAX)?;
        hook("before_rotate");
        staged.verify(self.dir(), self.me, STAGE, STREAM_MAX)?;
        for (name, record) in [(RESPONSE, &current), (PREVIOUS, &previous)] {
            match record {
                Some((file, _, stamp)) => {
                    if sys::file_stamp(file)? != *stamp {
                        return Err(StoreError::Unsafe);
                    }
                    snapshot_store::check_data(file, STREAM_MAX, self.me)?;
                    snapshot_store::same_name(file, self.dir().as_fd(), name)?;
                }
                None if sys::at_stamp(self.dir().as_fd(), OsStr::new(name))
                    .is_err_and(|e| e.kind() == io::ErrorKind::NotFound) => {}
                None => return Err(StoreError::Unsafe),
            }
        }
        if current.is_some() {
            sys::rename_at(
                self.dir().as_fd(),
                OsStr::new(RESPONSE),
                OsStr::new(PREVIOUS),
            )?;
        }
        hook("after_rotate");
        self.verify()?;
        hook("before_install");
        staged.install(self.dir(), self.me, STAGE, RESPONSE, STREAM_MAX)?;
        if let Ok(now) = super::collector_process::now_ns() {
            self.response_renamed
                .store(now, std::sync::atomic::Ordering::Release);
        }
        hook("after_install");
        Ok(())
    }
}
/// The command response of `binding`'s cwd, read without taking the
/// store lock (it is replaced only by an atomic rename) and without making
/// anything: the cache lookup of a round. `None` when there is none yet, or
/// it is damaged, or bound to anything else.
pub(crate) fn read_commands(
    context: &CheckedContextFd,
    binding: &command::Binding,
) -> Result<Option<Response>, StoreError> {
    let me = sys::current_uid();
    let key = Key::of_command(binding);
    let mut dir = context.dir.try_clone()?;
    for name in ["collections-v1", key.address.as_str(), "store"] {
        let child = match sys::open_dir_at_nofollow(dir.as_fd(), OsStr::new(name)) {
            Ok(child) => child,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        snapshot_store::check_directory(&child, me)?;
        dir = child;
    }
    let Some((_, bytes)) = read_checked(&dir, COMMAND, COMMAND_MAX, me)? else {
        return Ok(None);
    };
    Ok(Response::decode(&bytes)
        .ok()
        .filter(|r| r.binding == *binding))
}
/// The collection response saved for `cwd`, read without the store lock
/// and without making anything (`config check --explain`). `None` when
/// there is none or it is damaged; the caller compares its binding.
pub(crate) fn read_saved_response(
    context: &CheckedContextFd,
    cwd: &[u8],
) -> Result<Option<Completed>, StoreError> {
    let me = sys::current_uid();
    let address = bingsu_core::collection::cwd_hash::address(cwd);
    let mut dir = context.dir.try_clone()?;
    for name in ["collections-v1", address.as_str(), "store"] {
        let child = match sys::open_dir_at_nofollow(dir.as_fd(), OsStr::new(name)) {
            Ok(child) => child,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        snapshot_store::check_directory(&child, me)?;
        dir = child;
    }
    let Some((_, bytes)) = read_checked(&dir, RESPONSE, STREAM_MAX, me)? else {
        return Ok(None);
    };
    Ok(Completed::decode_with_catalog(&bytes, bingsu_core::field::BUILTIN).ok())
}
// Deliberately no Drop unlock. The supervisor retains its duplicate until both
// publication and reap, or its existing absolute helper deadline.
pub(crate) fn close_only_lock(
    dir: &File,
    name: &str,
    me: u32,
    create: bool,
) -> Result<File, StoreError> {
    if create {
        drop(sys::open_lock_at(dir.as_fd(), OsStr::new(name))?);
    }
    let file = sys::open_data_at_nofollow(dir.as_fd(), OsStr::new(name))?;
    snapshot_store::check_data(&file, 0, me)?;
    snapshot_store::same_name(&file, dir.as_fd(), name)?;
    let lock = sys::try_lock(file)
        .map_err(snapshot_store::lock_error)?
        .into_inherited_file();
    snapshot_store::same_name(&lock, dir.as_fd(), name)?;
    Ok(lock)
}
pub(crate) fn read_checked(
    dir: &File,
    name: &str,
    cap: usize,
    me: u32,
) -> Result<Option<(File, Vec<u8>)>, StoreError> {
    let mut file = match sys::open_data_at_nofollow(dir.as_fd(), OsStr::new(name)) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let before = sys::file_stamp(&file)?;
    let len = snapshot_store::check_data(&file, cap, me)?;
    let mut bytes = Vec::new();
    // The trusted metadata length caps allocation and reads. Header/declared
    // length errors belong to decoding, after all metadata/identity checks.
    bytes
        .try_reserve_exact(len)
        .map_err(|_| StoreError::Unsafe)?;
    bytes.resize(len, 0);
    bounded_read(&mut file, &mut bytes)?;
    snapshot_store::check_data(&file, cap, me)?;
    if before != sys::file_stamp(&file)? {
        return Err(StoreError::Unsafe);
    }
    snapshot_store::same_name(&file, dir.as_fd(), name)?;
    Ok(Some((file, bytes)))
}
pub(crate) fn remove_checked(
    dir: &File,
    name: &str,
    cap: usize,
    me: u32,
) -> Result<bool, StoreError> {
    let file = match sys::open_data_at_nofollow(dir.as_fd(), OsStr::new(name)) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    snapshot_store::check_data(&file, cap, me)?;
    snapshot_store::same_name(&file, dir.as_fd(), name)?;
    sys::unlink_at(dir.as_fd(), OsStr::new(name))?;
    Ok(true)
}

// Immutable names are read only to their checked length, without an EOF probe.
fn bounded_read(file: &mut File, mut bytes: &mut [u8]) -> Result<(), StoreError> {
    while !bytes.is_empty() {
        sys::collection_ops(1)?;
        let count = bytes.len().min(16_384);
        let n = file.read(&mut bytes[..count])?;
        if n == 0 {
            return Err(StoreError::Unsafe);
        }
        bytes = &mut bytes[n..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bingsu_core::fs_trust::{AclFacts, Facts};
    // 이것을 실패시키는 것: helper의 데이터 판정에서 owner·device·nlink·ACL·locality·ownership 중 하나를 허용하는 것.
    #[test]
    fn publication_metadata_verdict() {
        let facts = Facts {
            dev: 1,
            ino: 2,
            uid: 3,
            gid: 4,
            mode: 0o100600,
            acl: AclFacts::None,
            ownership: Some(true),
        };
        let verdict = |facts, regular, links, local| {
            snapshot_store::data_verdict(facts, regular, links, 1, STREAM_MAX, local, 3)
        };
        assert!(verdict(facts, true, 1, Some(true)).is_ok());
        assert!(
            snapshot_store::data_verdict(facts, true, 1, 262_145, STREAM_MAX, Some(true), 3)
                .is_err()
        );
        assert!(verdict(Facts { uid: 4, ..facts }, true, 1, Some(true)).is_err());
        assert!(verdict(facts, false, 1, Some(true)).is_err());
        assert!(verdict(facts, true, 2, Some(true)).is_err());
        assert!(
            verdict(
                Facts {
                    acl: AclFacts::Unknown,
                    ..facts
                },
                true,
                1,
                Some(true)
            )
            .is_err()
        );
        assert!(verdict(facts, true, 1, Some(false)).is_err());
        assert!(
            verdict(
                Facts {
                    ownership: None,
                    ..facts
                },
                true,
                1,
                Some(true)
            )
            .is_err()
        );
    }
}

/// macOS-only fixture; Linux never calls this or needs a renameat2 fallback.
/// Every use verifies the files again; there is no cached capability result.
#[cfg(target_os = "macos")]
pub(super) fn prepare_collector_probe(runtime: &File) -> Result<File, StoreError> {
    collector_probe::prepare(runtime, &mut sys::write_fd, &mut |_| {})
}

#[cfg(target_os = "macos")]
#[allow(
    unsafe_code,
    reason = "helper-only fd-relative fixture creation and exclusive publication"
)]
mod collector_probe;

#[cfg(all(test, target_os = "macos"))]
mod probe_tests;
