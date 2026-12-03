//! Previews drawn through the prompt's renderer. `preview_line` is one line
//! per built-in preset for `bingsu list presets --preview`: the default
//! theme's upper line with the preset. `lines` lays out every line of a
//! compiled config as runs, for the setup editor's cell grid. Nothing is
//! collected: the folder (and for `lines` the host) is the caller's, every
//! other value is a fixed sample.
use crate::color::palette::Mode;
use crate::color::sgr::ColorDepth;
use crate::default_theme::{DefaultTheme, DefaultThemeError};
use crate::emit::emit;
use crate::field::{BUILTIN, Field, FieldValue, Value, segment};
use crate::icons::IconSet;
use crate::layout::{Inputs, Options, layout};
use crate::recorder::NoopRecorder;
use crate::shell_values::path_facts;
use crate::shell_word::Shell;
use crate::width::WidthProfile;
use alloc::vec;
use alloc::vec::Vec;

/// Every line of a compiled config as runs (the setup editor's preview).
mod lines;
pub use lines::{
    PreviewCell, PreviewCells, PreviewLine, PreviewRun, PreviewSide, Request, SAMPLE_BRANCH,
    SAMPLE_DURATION_MS, SAMPLE_JOBS, Sample, lines,
};

/// Narrower than the default theme's `narrow` band (59), every preset
/// would draw the same lean line.
pub const MIN_WIDTH: u16 = 60;

#[derive(Clone, Copy, Debug)]
pub struct PreviewInput<'a> {
    pub pwd: &'a [u8],
    pub home: Option<&'a [u8]>,
    pub width: u16,
    pub icons: IconSet,
    /// `None`: plain text, no escapes.
    pub depth: Option<ColorDepth>,
}

fn sample(id: &str, text: &[u8], set: &[(&str, FieldValue)]) -> Option<Value> {
    let d = segment(id)?;
    let mut f = vec![Field::ABSENT; d.fields.len()];
    for (name, v) in set {
        if let Some(k) = d.field_index(name) {
            f[k] = Field::known(v.clone());
        }
    }
    Some(Value::new(text, f))
}

/// The upper line of the default two-line layout with `preset`, without a
/// newline; empty when the width leaves no upper line.
pub fn preview_line(preset: &str, i: &PreviewInput<'_>) -> Result<Vec<u8>, DefaultThemeError> {
    let theme = DefaultTheme::with_preset(Mode::Dark, preset)?;
    let at = |id: &str| BUILTIN.iter().position(|d| d.id == id);
    let mut values = vec![None; BUILTIN.len()];
    let mut facts = vec![None; BUILTIN.len()];
    let mut put = |id: &str, v: Option<Value>| {
        if let Some(k) = at(id) {
            values[k] = v;
        }
    };
    put("char", sample("char", b"", &[]));
    // The folder shows through its facts, which sanitize the names.
    put("dir", sample("dir", b"", &[]));
    if let Some(k) = at("dir") {
        facts[k] = Some(path_facts(i.pwd, i.home));
    }
    put("git", sample("git", b"main", &[]));
    put(
        "duration",
        sample(
            "duration",
            b"2.3s",
            &[("ms", FieldValue::Duration { ms: 2300 })],
        ),
    );
    let inputs = Inputs {
        catalog: BUILTIN,
        values: &values,
        facts: &facts,
        setup: theme.setup(),
    };
    let t = theme.theme();
    let o = Options {
        width: i.width.max(MIN_WIDTH),
        profile: WidthProfile::DEFAULT,
        icons: i.icons,
        use_last_column: false,
    };
    let lines = layout(
        t.variants,
        t.bands,
        t.band_order,
        &inputs,
        &o,
        &mut NoopRecorder,
    );
    // Two lines: the upper one is first. One line is the input line alone.
    let upper = match lines.as_slice() {
        [u, _] => &u.left,
        _ => return Ok(Vec::new()),
    };
    let mut out = Vec::new();
    match i.depth {
        // `Shell::Fish` writes bare escapes, with no prompt-width markers.
        Some(d) => emit(Shell::Fish, upper, t.palette, d, &mut out),
        None => {
            for r in upper {
                out.extend_from_slice(r.text.as_bytes());
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::style::PRESETS;

    // `time` has no value in the prompt, so the preview must not draw a clock for it.
    // 이것을 실패시키는 것: 기본 배치에 `time`을 다시 올리면서 표본 `12:34`도 되살리는 것(둘이 함께일 때만 값이 나타남).
    // 표본만 되살리면 그 값을 쓰는 배치가 없어 그려지지 않으므로 이 시험은 통과한다(무해). 설정에 `time`을 적은 경우는
    // `preview_lines::a_configured_time_draws_nothing_in_the_preview_and_the_prompt`가 고정한다.
    #[test]
    fn no_preset_preview_draws_a_time() {
        let i = PreviewInput {
            pwd: b"/h/api",
            home: Some(b"/h"),
            width: 80,
            icons: IconSet::Unicode,
            depth: None,
        };
        for p in PRESETS {
            let line = preview_line(p.name, &i).unwrap();
            let text = core::str::from_utf8(&line).unwrap();
            assert!(text.contains("2.3s"), "{}: {text}", p.name);
            assert!(!text.contains("12:34"), "{}: {text}", p.name);
        }
    }
}
