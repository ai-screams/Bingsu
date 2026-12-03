//! Fixed product entry and one bounded request. Every startup error precedes
//! Ready and the first request read. Both Linux filters precede collection.
// The binary-local sink is shared with git collection and startup fixtures.
#[cfg(unix)]
pub(crate) use crate::update_sink::UpdateSink;
#[cfg(unix)]
use crate::update_sink::WireSink;
#[cfg(unix)]
use crate::{limits, sys};
#[cfg(unix)]
use bingsu_core::collection::{
    self,
    selection::PRODUCT,
    wire::{self, Frame, Kind, M3B_REQUEST_ID, RequestDecoder},
};

pub fn run() -> i32 {
    std::panic::set_hook(Box::new(|_| {}));
    let mut arguments = std::env::args_os().skip(1);
    if arguments.next().as_deref() != Some(std::ffi::OsStr::new("__collect-v1"))
        || arguments.next().is_some()
    {
        return 2;
    }
    #[cfg(unix)]
    {
        exit_code(execute())
    }
    #[cfg(not(unix))]
    {
        1
    }
}

#[cfg(unix)]
fn exit_code(result: std::io::Result<()>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(error) if error.kind() == std::io::ErrorKind::TimedOut => wire::DEADLINE_EXIT_CODE,
        Err(_) => 1,
    }
}

#[cfg(unix)]
fn collection_error(error: crate::git::CollectError) -> std::io::Error {
    use crate::{git::CollectError, safe_read::ReadError};
    match error {
        CollectError::Deadline | CollectError::Read(ReadError::Deadline) => {
            std::io::ErrorKind::TimedOut.into()
        }
        CollectError::Sink(error) => error,
        _ => std::io::Error::other("git collection"),
    }
}

#[cfg(unix)]
fn execute() -> std::io::Result<()> {
    sys::orphan_guard()?;
    // Warm the allocator and the only frame buffer before baseline measurement.
    let mut buffer = Box::new([0; wire::FRAME_MAX]);
    std::hint::black_box(&mut buffer);
    let mut fds = sys::validate_worker_fds()?;
    sys::hygiene()?;
    let (installed, landlock) = protected()?;
    #[cfg(target_os = "macos")]
    let access = probe_before_ready(&mut fds)?;
    #[cfg(target_os = "linux")]
    let access = probe_before_ready()?;
    // On Linux initial_filter reports ABI 0 only for LandlockState::Absent:
    // install_mask_with refuses a zero ABI, and every other Landlock failure
    // already ended startup before Ready. Such a kernel has no read layer, so
    // the round keeps stage A instead of failing on it (fails without it:
    // startup's landlock_answer_decides_stage_a_or_no_start).
    #[cfg(target_os = "linux")]
    let access = if landlock == 0 {
        access.kernel_without_landlock()
    } else {
        access
    };
    exchange(
        &mut fds,
        &mut buffer,
        installed.baseline_bytes,
        landlock,
        &PRODUCT,
        crate::build_id(),
        |request, sink: &mut dyn UpdateSink, deadline| {
            let meter = crate::meter::Meter::new(deadline);
            // Preserve startup's probed capability, including unsupported macOS
            // fallback, rather than probing again after repository confinement.
            crate::git::collect_with_access(request, sink, meter, access).map_err(collection_error)
        },
    )
}

#[cfg(target_os = "linux")]
fn probe_before_ready() -> std::io::Result<crate::safe_read::Access> {
    use std::time::{Duration, Instant};
    let mut meter = crate::meter::Meter::new(Instant::now() + Duration::from_millis(100));
    crate::safe_read::Access::probe(&mut meter)
        .map_err(|_| std::io::Error::other("collector capability probe"))
}

#[cfg(target_os = "macos")]
fn probe_before_ready(fds: &mut sys::WorkerFds) -> std::io::Result<crate::safe_read::Access> {
    use std::time::{Duration, Instant};
    let probe = fds.take_probe();
    let mut meter = crate::meter::Meter::new(Instant::now() + Duration::from_millis(100));
    let result = crate::safe_read::macos::probe(probe.as_ref().map(|p| p.fixture()), &mut meter);
    // Close fd 6 and every probe-owned temporary before Ready/request IO.
    drop(probe);
    result.map_err(|_| std::io::Error::other("collector capability probe"))
}

// The shipped and fixture entries share this exact installation sequence.
#[cfg(unix)]
fn protected() -> std::io::Result<(limits::InstalledLimits, u32)> {
    protect(
        limits::install_base,
        limits::drop_capabilities,
        sys::no_new_privs,
        sys::initial_filter,
        limits::lower_as_under_filter,
        sys::final_filter,
    )
}

#[cfg(unix)]
fn protect(
    base: impl FnOnce() -> std::io::Result<()>,
    caps: impl FnOnce() -> std::io::Result<()>,
    nnp: impl FnOnce() -> std::io::Result<()>,
    initial: impl FnOnce() -> std::io::Result<u32>,
    baseline: impl FnOnce() -> std::io::Result<limits::InstalledLimits>,
    final_filter: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<(limits::InstalledLimits, u32)> {
    base()?;
    caps()?;
    nnp()?;
    let landlock = initial()?;
    let installed = baseline()?;
    final_filter()?;
    Ok((installed, landlock))
}

#[cfg(unix)]
fn exchange(
    fds: &mut sys::WorkerFds,
    buffer: &mut [u8; wire::FRAME_MAX],
    baseline: u64,
    landlock: u32,
    catalog: &collection::selection::Catalog<'_>,
    build_id: wire::BuildId,
    collect: impl FnOnce(&wire::Request, &mut dyn UpdateSink, std::time::Instant) -> std::io::Result<()>,
) -> std::io::Result<()> {
    exchange_with_sink(
        fds,
        buffer,
        baseline,
        landlock,
        catalog,
        build_id,
        #[cfg(test)]
        None,
        |request, sink, deadline| collect(request, sink, deadline),
    )
}

#[cfg(unix)]
// The test-only deadline allowance is the eighth argument.
#[cfg_attr(test, allow(clippy::too_many_arguments))]
fn exchange_with_sink(
    fds: &mut sys::WorkerFds,
    buffer: &mut [u8; wire::FRAME_MAX],
    baseline: u64,
    landlock: u32,
    catalog: &collection::selection::Catalog<'_>,
    build_id: wire::BuildId,
    #[cfg(test)] deadline_allowance: Option<std::time::Duration>,
    collect: impl FnOnce(&wire::Request, &mut WireSink<'_>, std::time::Instant) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let bad = |_| std::io::Error::other("worker protocol");
    let mut payload = [0; 24];
    payload[..8].copy_from_slice(&wire::FEATURES.to_le_bytes());
    payload[8..12].copy_from_slice(&catalog.workers.to_le_bytes());
    payload[12..16].copy_from_slice(&landlock.to_le_bytes());
    payload[16..].copy_from_slice(&baseline.to_le_bytes());
    let ready = Frame {
        kind: Kind::Ready,
        build_id,
        request_id: M3B_REQUEST_ID,
        payload: &payload,
    };
    let n = wire::encode_frame(ready, buffer).map_err(bad)?;
    fds.write_all(&buffer[..n])?;
    let mut decoder = RequestDecoder::new();
    decoder.accept(ready).map_err(bad)?;
    loop {
        fds.read_exact(&mut buffer[..wire::HEADER])?;
        let len = wire::frame_len(&buffer[..wire::HEADER]).map_err(bad)?;
        fds.read_exact(&mut buffer[wire::HEADER..len])?;
        let frame = wire::decode_frame(&buffer[..len]).map_err(bad)?;
        if let Some(request) = decoder.accept(frame).map_err(bad)? {
            // One local deadline includes policy validation, every stage and
            // Complete. The helper's earlier send-start deadline is authoritative.
            let deadline = std::time::Instant::now()
                + std::time::Duration::from_millis(u64::from(request.budget_ms.min(50)));
            // Semantic fixtures can extend the exchange's write/Complete bound
            // alongside their stage allowances without changing the wire budget.
            #[cfg(test)]
            let deadline = deadline_allowance
                .map(|allowance| std::time::Instant::now() + allowance)
                .unwrap_or(deadline);
            // Second product policy boundary, even after wire validation. A
            // catalog is explicit; no argv, feature or environment selects it.
            // The rebuilt request only admits: it carries no global excludes, so
            // collection keeps the decoded request and its helper-supplied input.
            // The helper's own rule (request_with_languages): a request that
            // asks only about languages is collected too (D3a review M2).
            // Fails without it: a_language_only_request_is_collected.
            let selected = collection::request_with_languages(
                catalog,
                request.binding.clone(),
                request.request_id,
                request.budget_ms,
                request.languages.clone(),
            )
            .map_err(bad)?
            .is_some();
            let stage_deadline = std::cell::Cell::new(deadline);
            let mut write = |bytes: &[u8]| fds.write_all_until(bytes, deadline, &stage_deadline);
            let mut sink = WireSink::new(&request, catalog.segments, &payload, buffer, &mut write)?;
            sink.attach_write_deadline(&stage_deadline);
            let collect =
                |request: &wire::Request, sink: &mut WireSink<'_>| collect(request, sink, deadline);
            if selected {
                collect(&request, &mut sink)?;
            }
            sink.stage_deadline(deadline);
            return sink.complete();
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{cell::RefCell, io};

    // 이것을 실패시키는 것: 단계 마감을 일반 실패로 합치거나 비마감 오류에 마감 코드를 주는 것.
    #[test]
    fn stage_deadline_exit_is_distinct_from_protocol_and_resource_failure() {
        use crate::{git::CollectError, safe_read::ReadError};
        for error in [
            CollectError::Deadline,
            CollectError::Read(ReadError::Deadline),
            CollectError::Sink(io::ErrorKind::TimedOut.into()),
        ] {
            assert_eq!(
                exit_code(Err(collection_error(error))),
                wire::DEADLINE_EXIT_CODE
            );
        }
        for error in [
            CollectError::Read(ReadError::Denied),
            CollectError::Panic,
            CollectError::Sink(io::ErrorKind::InvalidData.into()),
        ] {
            assert_eq!(exit_code(Err(collection_error(error))), 1);
        }
        assert_eq!(exit_code(Ok(())), 0);
    }

    // 이것을 실패시키는 것: 최종 필터 전에 Ready·요청·스레드를 허용하거나 seal 생략.
    #[test]
    fn filter_installed_before_threads_and_ready() {
        for failure in 0..=7 {
            let trace = RefCell::new(Vec::new());
            let stage = |n| {
                trace.borrow_mut().push(n);
                if n == failure {
                    Err(io::Error::other("injected"))
                } else {
                    Ok(())
                }
            };
            let result = protect(
                || stage(1),
                || stage(2),
                || stage(3),
                || {
                    stage(4)?;
                    stage(5)?;
                    Ok(3)
                },
                || {
                    stage(6)?;
                    Ok(limits::InstalledLimits {
                        baseline_bytes: 1,
                        memory_limit_bytes: 2,
                    })
                },
                || stage(7),
            );
            if result.is_ok() {
                for event in [8, 9, 10] {
                    stage(event).unwrap();
                } // Ready, request, thread
            }
            assert_eq!(result.is_ok(), failure == 0);
            assert_eq!(
                *trace.borrow(),
                (1..=if failure == 0 { 10 } else { failure }).collect::<Vec<_>>()
            );
        }
    }

    // 이것을 실패시키는 것: 보호 단계의 순서를 바꾸거나 실패 뒤 단계를 실행하는 것.
    #[test]
    fn startup_baseline_is_read_under_filter_before_ready() {
        for failure in 0..=6 {
            let trace = RefCell::new(Vec::new());
            let stage = |n| {
                trace.borrow_mut().push(n);
                if failure == n {
                    Err(io::Error::other("injected"))
                } else {
                    Ok(())
                }
            };
            let result = protect(
                || stage(1),
                || stage(2),
                || stage(3),
                || stage(4).map(|()| 0),
                || {
                    stage(5).map(|()| limits::InstalledLimits {
                        baseline_bytes: 1,
                        memory_limit_bytes: 2,
                    })
                },
                || stage(6),
            );
            assert_eq!(result.is_ok(), failure == 0);
            assert_eq!(
                *trace.borrow(),
                (1..=if failure == 0 { 6 } else { failure }).collect::<Vec<_>>()
            );
        }
    }
}

/// The shipped exchange with caller-owned pipes and catalog. Startup
/// validation and protection are covered by the startup target.
#[cfg(all(test, unix))]
#[allow(
    dead_code,
    reason = "called by the exchange integration target, never shipped"
)]
pub(crate) fn exchange_for_test(
    fds: &mut sys::WorkerFds,
    catalog: &collection::selection::Catalog<'_>,
    build_id: wire::BuildId,
    deadline_allowance: std::time::Duration,
    collect: impl FnOnce(&wire::Request, &mut dyn UpdateSink, std::time::Instant) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let mut buffer = Box::new([0; wire::FRAME_MAX]);
    exchange_with_sink(
        fds,
        &mut buffer,
        0,
        0,
        catalog,
        build_id,
        Some(deadline_allowance),
        |request, sink, deadline| collect(request, sink, deadline),
    )
}

/// Test target only, with a distinct build identity and a fixed deterministic
/// catalog. No product feature, argv or environment switch reaches this entry.
#[cfg(all(test, unix))]
#[allow(
    dead_code,
    reason = "called by the startup integration target, never shipped"
)]
pub(crate) fn fixture_entry() -> std::io::Result<()> {
    use bingsu_core::field::SegmentDecl;
    sys::orphan_guard()?;
    let mut buffer = Box::new([0; wire::FRAME_MAX]);
    let mut fds = sys::validate_worker_fds()?;
    sys::hygiene()?;
    let (installed, landlock) = protected()?;
    #[cfg(target_os = "macos")]
    let _access = probe_before_ready(&mut fds)?;
    #[cfg(target_os = "linux")]
    let _access = probe_before_ready()?;
    let catalog = collection::selection::Catalog {
        segments: &[const {
            SegmentDecl {
                id: "fixture",
                role: "fg",
                fields: &[],
            }
        }; 32],
        workers: 1 << 31,
    };
    let test_id = wire::BuildId(bingsu_core::collection::cwd_hash::sha256(
        &[crate::build_id().0.as_slice(), b"test-worker"].concat(),
    ));
    exchange_with_sink(
        &mut fds,
        &mut buffer,
        installed.baseline_bytes,
        landlock,
        &catalog,
        test_id,
        None,
        |_, sink, _| {
            let mut payload = vec![31, 0, 1];
            payload.extend(7u32.to_le_bytes());
            payload.extend(b"fixture");
            payload.extend(0u16.to_le_bytes());
            payload.push(0);
            sink.fixture_update(&payload)
        },
    )
}
