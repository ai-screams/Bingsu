//! `bingsu explain [SEGMENT] [--width N] [--config FILE]`: what the layout
//! decides at one width, in words. It makes the decisions with the prompt's
//! own render (`front::render_selected_recorded`, the one function body the
//! prompt uses) and a `DecisionLog`, so the report is what the prompt would
//! do with the same settings and values.
//!
//! It runs nothing: no collector, no helper, no configured command, no
//! snapshot is published, and nothing is written. Values a collector or a
//! command would bring are not there, so those segments show as `no-value`.
//! `--config FILE` reads that one file in place of the selected settings
//! (a file that uses `extends` is refused: it would read other files).
use super::{
    config_inspect::{fail_json, inspect_config, lookups, place_of, render_explain},
    ctx::{self, EXIT_FAILED, EXIT_USAGE, User},
    group_policy::SystemGroups,
    init::trusted_env::TrustedEnv,
    messages::{MsgId, en},
    out_width::{WidthSource, stdout_width},
    snapshot_store::{CheckedContextFd, DataFile},
};
use bingsu_core::{
    color::palette::Mode,
    config::{
        compile::{BUILTIN_TOML, CompiledConfig},
        report::{self, ConfigReport},
        source::{Catalog, ExtendsRef, FileKey, OpenError, Opened, Resolver, Root, Trust, load},
    },
    decision_text::{self, Names},
    diag::{Severity, render_human},
    envelope::Envelope,
    field::BUILTIN,
    recorder::DecisionLog,
    shell_word::Shell,
    shorten::Method,
    snapshot::{self, Snapshot},
};
use std::ffi::{OsStr, OsString};
use std::io::Read as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::process::ExitCode;

/// The widest file `--config` reads (the cap of one config file).
const FILE_MAX: u64 = 256 * 1024;
/// What the text report adds after `width: N cells`.
fn width_note(source: WidthSource) -> &'static str {
    match source {
        WidthSource::Flag => "",
        WidthSource::Columns => " (from COLUMNS)",
        WidthSource::Terminal => " (from the terminal)",
        WidthSource::Default => " (assumed; give --width N)",
    }
}

/// What the arguments asked for.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Args {
    pub segment: Option<String>,
    pub width: Option<u16>,
    pub config: Option<OsString>,
    pub json: bool,
}

pub(super) fn parse(args: &[OsString]) -> Option<Args> {
    let mut out = Args {
        segment: None,
        width: None,
        config: None,
        json: false,
    };
    let mut format_seen = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.to_str()? {
            "--width" => {
                let n: u16 = it.next()?.to_str()?.parse().ok()?;
                if n == 0 || out.width.replace(n).is_some() {
                    return None;
                }
            }
            "--config" => {
                if out.config.replace(it.next()?.clone()).is_some() {
                    return None;
                }
            }
            "--format" => {
                out.json = match it.next()?.to_str()? {
                    "json" => true,
                    "text" => false,
                    _ => return None,
                };
                if std::mem::replace(&mut format_seen, true) {
                    return None;
                }
            }
            w if !w.starts_with('-') => {
                if out.segment.replace(w.to_owned()).is_some() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

/// A resolver for a single file: `extends` is not followed.
struct NoExtends;

impl Resolver for NoExtends {
    fn open(&mut self, _: &Opened, _: &ExtendsRef) -> Result<Opened, OpenError> {
        Err(OpenError {
            reason: "explain --config does not follow `extends`".into(),
            trust: Trust::Executable,
        })
    }

    fn parse_yaml(
        &mut self,
        text: &str,
    ) -> Result<bingsu_core::config::tree::Table, Vec<bingsu_core::config::tree::SyntaxError>> {
        super::config_yaml::parse(text)
    }
}

fn read_file(path: &OsStr) -> Result<Opened, String> {
    let shown = ctx::show(std::path::Path::new(path));
    let f = std::fs::File::open(path).map_err(|e| format!("cannot open {shown}: {e}"))?;
    let m = f
        .metadata()
        .map_err(|e| format!("cannot read {shown}: {e}"))?;
    if !m.is_file() {
        return Err(format!("{shown} is not a regular file"));
    }
    let mut bytes = Vec::new();
    f.take(FILE_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {shown}: {e}"))?;
    Ok(Opened {
        key: FileKey {
            dev: m.dev(),
            ino: m.ino(),
        },
        bytes,
        // Nothing is run, so the file is read as the settings you would
        // have chosen; its ownership is not checked.
        trust: Trust::Executable,
        display: path.as_bytes().to_vec(),
    })
}

fn report_of_file(path: &OsStr) -> Result<ConfigReport, String> {
    let file = read_file(path)?;
    let builtin = Opened {
        key: FileKey { dev: 0, ino: 0 },
        bytes: BUILTIN_TOML.as_bytes().to_vec(),
        trust: Trust::Executable,
        display: b"(built-in)".to_vec(),
    };
    let roots = vec![Root::Read(builtin), Root::Read(file)];
    let mut report = report::from_loaded(load(roots, &mut NoExtends, ctx::version()), Mode::Dark);
    super::command_match::check(&mut report);
    Ok(report)
}

/// The settings the prompt draws with now: the snapshot the helper last
/// published for this boot and these roots, read through the store's own
/// checked reads. `None` when there is none (nothing published yet, another
/// boot, or a folder that fails the store's checks).
fn published(user: &User, env: &TrustedEnv) -> Option<CompiledConfig> {
    let place = place_of(user, env)?;
    let mut groups = SystemGroups::new(&user.pw.name);
    let store = CheckedContextFd::open(
        &place.runtime,
        &place.config,
        &place.state,
        user.me,
        &mut groups,
        false,
    )
    .ok()?;
    let context = snapshot::context_crc(&place.config, &place.state).ok()?;
    let boot = crate::prompt_io::observe_clock().ok()?.boot;
    let found = Snapshot::decode(&store.read(DataFile::Snapshot).ok()?).ok()?;
    snapshot::same_boot(found.id, Some(boot), context).then_some(found.config)
}

/// The decisions of `compiled` at `width`, with the prompt's own render.
pub(super) fn decide(
    compiled: &CompiledConfig,
    width: u16,
    pwd: Option<Vec<u8>>,
    home: Option<Vec<u8>>,
) -> (DecisionLog, Vec<u8>) {
    let env = Envelope {
        width,
        pwd,
        home,
        shell: Some(Shell::Zsh),
        ..Envelope::default()
    };
    decision_text::decide(compiled, &env, Mode::Dark)
}

/// The catalog order the prompt lays out with: built-ins, then user
/// segments in `custom` order.
pub(super) fn segment_ids(compiled: &CompiledConfig) -> Vec<&str> {
    BUILTIN
        .iter()
        .map(|d| d.id)
        .chain(compiled.custom.iter().map(|c| c.id.as_str()))
        .collect()
}

pub(super) fn text(
    compiled: &CompiledConfig,
    log: &DecisionLog,
    width: u16,
    only: Option<usize>,
) -> String {
    let ids = segment_ids(compiled);
    let methods: Vec<&[Method]> = compiled
        .setup
        .iter()
        .map(|s| s.methods.as_slice())
        .collect();
    decision_text::render(
        log,
        &Names {
            segments: &ids,
            bands: &compiled.band_names,
            methods: &methods,
        },
        width,
        only,
    )
}

/// What the decisions are made from (`basis` of the JSON output).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Basis {
    Published,
    PublishedFilesChanged,
    PublishedFilesInvalid,
    FilesOnly,
    File,
}

impl Basis {
    const fn word(self) -> &'static str {
        match self {
            Self::Published => "published",
            Self::PublishedFilesChanged => "published-files-changed",
            Self::PublishedFilesInvalid => "published-files-invalid",
            Self::FilesOnly => "files-only",
            Self::File => "file",
        }
    }
    /// The line of the text output; none for a file given with `--config`.
    const fn line(self) -> Option<&'static str> {
        match self {
            Self::Published => {
                Some("basis: the published settings, which are the ones in your files\n")
            }
            Self::PublishedFilesChanged => Some(
                "basis: the published settings, which the prompt draws now; your files have changed since, and the next prompt draws the changed settings (bingsu config check shows them)\n",
            ),
            Self::PublishedFilesInvalid => Some(
                "basis: the published settings, which the prompt draws now; your files have errors, so the prompt keeps drawing these until they are fixed (bingsu config check shows the errors)\n",
            ),
            Self::FilesOnly => Some(
                "basis: nothing is published yet, so this is what your files give; the next prompt publishes them\n",
            ),
            Self::File => None,
        }
    }
}

const EXEC_NOT_SHOWN: &str =
    "not shown for --config; the file is not trusted, so no executable is looked up";
const FOOTER: &str = "explain runs no command and collects no git or folder facts; a segment that needs them shows as no-value.";

/// A failure in the mode the caller asked for: the JSON failure document, or
/// `human` on stderr; the exit code is `code`, or `EXIT_FAILED` when the JSON
/// document cannot be written (`fail_json`).
fn fail(json: bool, json_text: &str, human: &str, code: u8) -> ExitCode {
    if json {
        return fail_json("explain", json_text, code);
    }
    eprintln!("{human}");
    ctx::code(code)
}

/// The settings report of the files (or of the `--config` file, with the
/// path to show for it).
fn load_report(
    a: &Args,
    user: &User,
    env: &TrustedEnv,
) -> Result<(ConfigReport, Option<String>), ExitCode> {
    match &a.config {
        Some(p) => match report_of_file(p) {
            Ok(r) => Ok((r, Some(ctx::show(std::path::Path::new(p))))),
            Err(e) => Err(fail(
                a.json,
                &e,
                &format!("bingsu explain: {e}"),
                EXIT_FAILED,
            )),
        },
        None => match inspect_config(user, env) {
            Ok(i) => Ok((i.report, None)),
            Err((text, code)) => Err(fail(a.json, &text, &text, code)),
        },
    }
}

/// The failure when no settings can be shown: the errors of the files.
fn report_errors(
    json: bool,
    report: &ConfigReport,
    errors: &[bingsu_core::diag::Diagnostic],
) -> ExitCode {
    let catalog = Catalog(&report.files);
    if json {
        let doc = bingsu_core::diag_json::failure("explain", errors, &catalog, None);
        // The exit code is the text mode's, whether or not the write worked.
        let _ = ctx::print(&doc);
        return ctx::code(EXIT_FAILED);
    }
    for d in errors {
        eprintln!("{}", render_human(d, &catalog));
    }
    eprintln!("bingsu explain: the settings have errors; fix them first (bingsu config check)");
    ctx::code(EXIT_FAILED)
}

/// The position of the named segment in the catalog, `None` when none is
/// named; a name the settings do not have is a usage error.
fn segment_position(ids: &[&str], named: Option<&str>) -> Result<Option<usize>, ExitCode> {
    let Some(s) = named else {
        return Ok(None);
    };
    if let Some(i) = ids.iter().position(|i| *i == s) {
        return Ok(Some(i));
    }
    eprintln!(
        "bingsu explain: there is no segment `{}` in these settings",
        bingsu_core::sanitize::sanitize(s.as_bytes())
    );
    Err(ctx::code(EXIT_USAGE))
}

pub fn run(args: &[OsString]) -> ExitCode {
    let Some(a) = parse(args) else {
        eprintln!("{}", super::usage::line(&["explain"]));
        return ctx::code(EXIT_USAGE);
    };
    let Some(user) = User::current() else {
        return fail(a.json, en(MsgId::NoHome), en(MsgId::NoHome), EXIT_FAILED);
    };
    let env = TrustedEnv::capture();
    let (report, source) = match load_report(&a, &user, &env) {
        Ok(loaded) => loaded,
        Err(code) => return code,
    };
    // The prompt draws with the published snapshot, not with the files: use
    // it when there is one, and say so when the files have moved on.
    let published = if a.config.is_none() {
        published(&user, &env)
    } else {
        None
    };
    let errors: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|d| d.severity() == Severity::Error)
        .cloned()
        .collect();
    let Some((compiled, basis)) = choose_basis(
        a.config.is_some(),
        report.snapshot.as_ref(),
        published.as_ref(),
        !errors.is_empty(),
    ) else {
        return report_errors(a.json, &report, &errors);
    };
    let only = match segment_position(&segment_ids(compiled), a.segment.as_deref()) {
        Ok(only) => only,
        Err(code) => return code,
    };
    let (width, width_source) = stdout_width(a.width, TrustedEnv::terminal().0.as_deref());
    let pwd = std::env::current_dir()
        .ok()
        .map(|p| p.as_os_str().as_bytes().to_vec());
    let (log, _) = decide(
        compiled,
        width,
        pwd,
        Some(user.pw.home.as_os_str().as_bytes().to_vec()),
    );
    // The execution section: only for a command or language segment named on
    // the command line, from the files (a `--config` file is not trusted, so
    // nothing is looked up for it), and only when the files compile.
    let wants_units = a
        .segment
        .as_ref()
        .is_some_and(|seg| compiled.exec_units.iter().any(|u| &u.id == seg));
    let from_config = a.config.is_some();
    let found = if wants_units && !from_config && report.snapshot.is_some() {
        lookups(
            &report,
            env.path.as_deref(),
            user.me,
            &mut SystemGroups::new(&user.pw.name),
        )
    } else {
        Vec::new()
    };
    let doc = Doc {
        compiled,
        report: &report,
        errors: &errors,
        log: &log,
        width,
        width_source,
        basis,
        source: source.as_deref(),
        only,
        segment: a.segment.as_deref(),
        wants_units,
        from_config,
        found: &found,
    };
    let text_out = if a.json {
        explain_json(&doc)
    } else {
        explain_text(&doc)
    };
    if ctx::print(&text_out) {
        ExitCode::SUCCESS
    } else {
        ctx::code(EXIT_FAILED)
    }
}

/// Which settings the prompt draws with, and why. `None` when there is
/// nothing to show (the caller reports the errors). With errors in the files
/// the prompt keeps drawing the last good settings, whether or not the
/// report kept a snapshot of its own.
fn choose_basis<'a>(
    from_config: bool,
    snapshot: Option<&'a CompiledConfig>,
    published: Option<&'a CompiledConfig>,
    has_errors: bool,
) -> Option<(&'a CompiledConfig, Basis)> {
    match (snapshot, published) {
        _ if from_config => snapshot.map(|c| (c, Basis::File)),
        (_, Some(p)) if has_errors => Some((p, Basis::PublishedFilesInvalid)),
        (Some(fresh), Some(p)) if p == fresh => Some((p, Basis::Published)),
        (Some(_), Some(p)) => Some((p, Basis::PublishedFilesChanged)),
        (Some(fresh), None) => Some((fresh, Basis::FilesOnly)),
        (None, _) => None,
    }
}

/// The text document: settings line, basis, decisions, errors, execution
/// section, footer.
fn explain_text(d: &Doc<'_>) -> String {
    let mut out = match d.source {
        Some(f) => format!("settings: {f} (only that file)\n"),
        None => "settings: the ones `bingsu config path` lists\n".to_owned(),
    };
    if let Some(b) = d.basis.line() {
        out.push_str(b);
    }
    let note = width_note(d.width_source);
    let body = text(d.compiled, d.log, d.width, d.only);
    // `width: N cells` carries where N came from.
    out.push_str(&body.replacen(" cells\n", &format!(" cells{note}\n"), 1));
    let catalog = Catalog(&d.report.files);
    for e in d.errors {
        out.push_str(&render_human(e, &catalog));
        out.push_str("\n\n");
    }
    if d.wants_units {
        if d.from_config {
            out.push_str("execution: ");
            out.push_str(EXEC_NOT_SHOWN);
            out.push('\n');
        } else if let Some(seg) = d.segment
            && d.report.snapshot.is_some()
        {
            out.push_str(&render_explain(d.report, d.found, Some(seg)));
        }
    }
    out.push_str(FOOTER);
    out.push('\n');
    out
}

/// Everything the JSON document is made of.
struct Doc<'a> {
    compiled: &'a CompiledConfig,
    report: &'a ConfigReport,
    errors: &'a [bingsu_core::diag::Diagnostic],
    log: &'a DecisionLog,
    width: u16,
    width_source: WidthSource,
    basis: Basis,
    source: Option<&'a str>,
    only: Option<usize>,
    segment: Option<&'a str>,
    wants_units: bool,
    from_config: bool,
    found: &'a [(String, super::exec_path::Explained)],
}

fn explain_json(d: &Doc<'_>) -> String {
    use bingsu_core::diag_json::{self as j, Writer};
    let mut w = Writer::new();
    w.begin_object();
    w.key("schema").number(u64::from(j::SCHEMA));
    w.key("command").string("explain");
    w.key("result").string("valid");
    w.key("settings").begin_object();
    w.key("source")
        .string(if d.source.is_some() { "file" } else { "files" });
    w.key("file").opt_string(d.source);
    w.end_object();
    w.key("basis").string(d.basis.word());
    w.key("width").number(u64::from(d.width));
    w.key("width_source").string(d.width_source.word());
    let ids = segment_ids(d.compiled);
    let methods: Vec<&[Method]> = d
        .compiled
        .setup
        .iter()
        .map(|s| s.methods.as_slice())
        .collect();
    j::decisions(
        &mut w,
        d.log,
        &Names {
            segments: &ids,
            bands: &d.compiled.band_names,
            methods: &methods,
        },
        d.only,
    );
    w.key("diagnostics");
    j::diagnostics(&mut w, d.errors, &Catalog(&d.report.files));
    w.key("execution");
    if d.wants_units && !d.from_config && d.report.snapshot.is_some() {
        super::config_inspect::units_json(&mut w, d.report, d.found, d.segment);
    } else {
        w.null();
    }
    w.key("execution_note")
        .opt_string((d.wants_units && d.from_config).then_some(EXEC_NOT_SHOWN));
    w.key("notes").begin_array();
    w.string(FOOTER);
    w.end_array();
    w.end_object();
    w.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(w: &[&str]) -> Vec<OsString> {
        w.iter().map(OsString::from).collect()
    }

    // 이것을 실패시키는 것: 폭 0·중복 옵션·모르는 옵션·값 없는 옵션·세그먼트 둘을 받는 것.
    #[test]
    fn arguments_are_strict() {
        let ok = parse(&a(&["git", "--width", "40", "--config", "f.toml"])).unwrap();
        assert_eq!(ok.segment.as_deref(), Some("git"));
        assert_eq!(ok.width, Some(40));
        assert_eq!(ok.config.as_deref(), Some(OsStr::new("f.toml")));
        assert!(!ok.json);
        assert!(parse(&a(&["--format", "json"])).unwrap().json);
        assert_eq!(
            parse(&[]).unwrap(),
            Args {
                segment: None,
                width: None,
                config: None,
                json: false
            }
        );
        for bad in [
            &["--width", "0"][..],
            &["--width"],
            &["--width", "x"],
            &["--width", "70000"],
            &["--width", "5", "--width", "6"],
            &["--config"],
            &["--bogus"],
            &["git", "dir"],
            &["--format", "xml"],
            &["--format"],
            &["--format", "json", "--format", "json"],
        ] {
            assert!(parse(&a(bad)).is_none(), "{bad:?}");
        }
    }
}
