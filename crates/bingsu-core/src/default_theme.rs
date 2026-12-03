//! The built-in default theme (two lines, blocks, transient `char`), used while there is no compiled config snapshot.
//! It draws the
//! `triangle` preset, and the `narrow` band below is final (M7 preset
//! definition: all eight presets fall back to the lean one-line shape under
//! 60 columns). Built from the same parts a config would give (preset, layout lines, band,
//! palette), so the snapshot path later renders through the same code.
use crate::bands::{Band, BandError, order_bands};
use crate::color::palette::{
    Knobs, Mode, PaletteError, PaletteInput, ResolvedPalette, resolve_palette,
};
use crate::field::BUILTIN;
use crate::icons::IconSet;
use crate::layout::{SegmentSetup, When};
use crate::render::Theme;
use crate::shorten::Method;
use crate::style::{LineLayout, StyleError, StyleOptions, generate, preset};
use crate::template::compile::{CompileError, CompiledLine, compile_builtin};
use alloc::vec;
use alloc::vec::Vec;

/// Line 1: blocks left and right; line 2: the input line. A segment with
/// no value is hidden, so ids the front end cannot fill yet cost nothing.
/// The icon set the built-in default draws with until settings can choose
/// one: `unicode` needs no Nerd Font or
/// Powerline font, so a fresh install shows no boxes. Settings (Part S) and
/// the setup wizard bring back the spec's choice (`nerd`, powerline separators) with a "can you see these?" check.
pub const ICONS: IconSet = IconSet::Unicode;

pub const LINES: [LineLayout<'static>; 2] = [
    LineLayout {
        left: &["host", "dir", "git"],
        right: &["status", "duration", "jobs", "venv"],
    },
    LineLayout {
        left: &["char"],
        right: &[],
    },
];

/// The `narrow` band (width under 60): the right side is dropped and `duration` moves
/// beside `char`, drawn lean (`NARROW_TEMPLATE`).
pub const NARROW: Band = Band {
    min_cols: None,
    max_cols: Some(59),
    order: None,
};
/// Written as a template with each literal gap grouped with the optional
/// segment beside it, so both disappear together. `dir` and `char` are
/// required and anchor the two lines. Generated `lean` layouts instead use
/// flat separators, cleaned up between visible plain segments.
pub const NARROW_TEMPLATE: &str =
    "{@group}{host} {@end}{dir}{@group} {git}{@end}{@nl}{@group}{duration} {@end}{char} ";

pub(crate) const DIR_METHODS: &[Method] = &[Method::Repo, Method::Abbrev(1), Method::Depth(1)];

/// (segment id, priority, required). Higher priority stays longer.
pub(crate) const SETUP: [(&str, u16, bool); 9] = [
    ("char", 1000, true),
    ("dir", 900, true),
    ("git", 800, false),
    ("status", 700, false),
    ("duration", 600, false),
    ("jobs", 500, false),
    ("host", 400, false),
    ("venv", 300, false),
    // `time` stays a name a config may use, but nothing fills it yet, so no default layout lists it.
    ("time", 100, false),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultThemeError {
    UnknownPreset,
    Style(StyleError),
    Compile(CompileError),
    Bands(BandError),
    Palette(PaletteError),
}

/// Owns everything `render::Theme` borrows.
#[derive(Clone, Debug)]
pub struct DefaultTheme {
    variants: Vec<Vec<CompiledLine>>,
    bands: [Band; 1],
    band_order: Vec<usize>,
    transient: CompiledLine,
    vi: CompiledLine,
    palette: ResolvedPalette,
    setup: Vec<SegmentSetup<'static>>,
}

fn lines(preset_name: &str, l: &[LineLayout<'_>]) -> Result<Vec<CompiledLine>, DefaultThemeError> {
    let p = preset(preset_name).ok_or(DefaultThemeError::UnknownPreset)?;
    let t = match generate(p, &StyleOptions::default(), l) {
        Ok(t) => t,
        Err(error) => return Err(DefaultThemeError::Style(error)),
    };
    compile_all(&t)
}

fn compile_all(src: &str) -> Result<Vec<CompiledLine>, DefaultThemeError> {
    match compile_builtin(src, &[]) {
        Ok(lines) => Ok(lines),
        Err(error) => Err(DefaultThemeError::Compile(error)),
    }
}

fn one_line(src: &str) -> Result<CompiledLine, DefaultThemeError> {
    let mut v = compile_all(src)?;
    Ok(v.remove(0))
}

impl DefaultTheme {
    pub fn new(mode: Mode) -> Result<Self, DefaultThemeError> {
        Self::with_preset(mode, "triangle")
    }

    /// The default theme drawn with another built-in preset (the `narrow`
    /// band and the palette are the same).
    pub fn with_preset(mode: Mode, preset_name: &str) -> Result<Self, DefaultThemeError> {
        let bands = [NARROW];
        let band_order = match order_bands(&bands) {
            Ok(order) => order,
            Err(error) => return Err(DefaultThemeError::Bands(error)),
        };
        let palette = match resolve_palette(&PaletteInput {
            mode,
            knobs: Knobs::default(),
            overrides: &[],
            roles: &[],
        }) {
            Ok(palette) => palette,
            Err(error) => return Err(DefaultThemeError::Palette(error)),
        };
        let mut setup = vec![
            SegmentSetup {
                priority: 0,
                required: false,
                methods: &[],
                when: When::Needed,
            };
            BUILTIN.len()
        ];
        for (id, priority, required) in SETUP {
            if let Some(i) = BUILTIN.iter().position(|d| d.id == id) {
                setup[i].priority = priority;
                setup[i].required = required;
                if id == "dir" {
                    setup[i].methods = DIR_METHODS;
                }
            }
        }
        Ok(Self {
            variants: vec![lines(preset_name, &LINES)?, compile_all(NARROW_TEMPLATE)?],
            bands,
            band_order,
            transient: one_line("{char} ")?,
            vi: one_line("{char} ")?,
            palette,
            setup,
        })
    }

    pub fn theme(&self) -> Theme<'_> {
        Theme {
            variants: &self.variants,
            bands: &self.bands,
            band_order: &self.band_order,
            transient: &self.transient,
            vi: &self.vi,
            palette: &self.palette,
        }
    }

    /// Per `field::BUILTIN` entry, same index.
    pub fn setup(&self) -> &[SegmentSetup<'static>] {
        &self.setup
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::color::sgr::ColorDepth;
    use crate::field::{Field, FieldValue, Value, segment};
    use crate::layout::{Inputs, Options};
    use crate::recorder::NoopRecorder;
    use crate::render::{Target, render_prompt};
    use crate::shell_word::Shell;
    use crate::shorten::{Anchor, PathFacts};
    use crate::width::WidthProfile;
    use alloc::string::String;

    fn draw(shell: Shell, width: u16) -> crate::render::RenderedPrompt {
        draw_with(shell, width, true)
    }

    fn draw_with(shell: Shell, width: u16, duration: bool) -> crate::render::RenderedPrompt {
        let d = DefaultTheme::new(Mode::Dark).unwrap();
        let i = |id| BUILTIN.iter().position(|s| s.id == id).unwrap();
        let mut values = vec![None; BUILTIN.len()];
        let mut facts = vec![None; BUILTIN.len()];
        let ch = segment("char").unwrap();
        values[i("char")] = Some(Value::new(b"", vec![Field::ABSENT; ch.fields.len()]));
        let dir = segment("dir").unwrap();
        values[i("dir")] = Some(Value::new(b"", vec![Field::ABSENT; dir.fields.len()]));
        let steps: [&[u8]; 2] = [b"Works", b"bingsu"];
        facts[i("dir")] = Some(PathFacts::new(Anchor::Home, &steps, None, &[]));
        let du = segment("duration").unwrap();
        if duration {
            values[i("duration")] = Some(Value::new(
                b"3.0s",
                vec![Field::known(FieldValue::Duration { ms: 3000 }); du.fields.len()],
            ));
        }
        let inputs = Inputs {
            catalog: BUILTIN,
            values: &values,
            facts: &facts,
            setup: d.setup(),
        };
        let t = Target {
            shell,
            depth: ColorDepth::Ansi256,
            options: Options {
                width,
                profile: WidthProfile::DEFAULT,
                icons: ICONS,
                use_last_column: false,
            },
        };
        render_prompt(&d.theme(), &inputs, &t, &mut NoopRecorder)
    }

    // 이것을 실패시키는 것: 기본 테마의 프리셋 이름·레이아웃 id·구간이 컴파일되지 않는 것(오타 하나도), 두 모드 중 하나만 되는 것,
    // SETUP의 id 오타(조용히 무시돼 우선순위가 0이 됨).
    #[test]
    fn default_theme_builds() {
        for mode in [Mode::Dark, Mode::Light] {
            let d = DefaultTheme::new(mode).unwrap();
            assert_eq!(d.theme().variants.len(), 2);
            assert_eq!(d.setup().len(), BUILTIN.len());
            // Both layouts already contain git once, immediately after dir.
            for variant in d.theme().variants {
                let segments: Vec<_> = variant
                    .iter()
                    .flat_map(|line| line.nodes())
                    .filter_map(|n| {
                        if let crate::template::compile::Node::Segment { seg, .. } = n {
                            Some(*seg)
                        } else {
                            None
                        }
                    })
                    .collect();
                assert_eq!(segments.iter().filter(|s| **s == 3).count(), 1);
                let git = segments.iter().position(|s| *s == 3).unwrap();
                assert_eq!(segments[git - 1], 1);
            }
        }
        for (id, _, _) in SETUP {
            assert!(segment(id).is_some(), "{id}");
        }
    }

    // 이것을 실패시키는 것: 기본 레이아웃을 1줄로 바꾸는 것(윗줄 필드가 빔), `char`를 입력 줄에서 빼는 것.
    #[test]
    fn wide_is_two_lines_with_char_on_the_input_line() {
        for shell in [Shell::Zsh, Shell::Bash, Shell::Fish] {
            let r = draw(shell, 100);
            assert!(!r.upper.is_empty(), "{shell:?}");
            assert!(
                String::from_utf8_lossy(&r.upper).contains("bingsu"),
                "{shell:?}"
            );
            assert!(
                String::from_utf8_lossy(&r.left).contains('\u{276F}'),
                "{shell:?}"
            );
        }
    }

    // 입력 앞의 한 칸: 입력 줄(넓은 구간과 narrow 구간), 줄인 지난 줄, vi 줄이 모두 `char`(와 꼬리) 뒤에 기본 배경의
    // 빈 칸으로 끝난다. 칸은 SGR 초기화 뒤에 온다.
    // 이것을 실패시키는 것: 생성기가 마지막 줄 끝에 공백을 붙이지 않는 것(넓은 구간), `NARROW_TEMPLATE` 끝 공백을 빼는 것,
    // `transient`나 `vi` 템플릿의 `{char} `에서 공백을 빼는 것, 공백을 SGR 초기화 앞(블록 배경 안)에 두는 것.
    #[test]
    fn input_gets_one_default_blank_after_the_marker() {
        for width in [100, 59] {
            let r = draw(Shell::Fish, width);
            for (what, field) in [
                ("left", &r.left),
                ("transient", &r.transient_left),
                ("vi_insert", &r.vi_insert),
                ("vi_command", &r.vi_command),
            ] {
                let t = String::from_utf8_lossy(field);
                assert!(
                    t.ends_with("\u{1b}[0m ") || (t.ends_with(' ') && !t.contains('\u{1b}')),
                    "{what} at {width}: {t:?}"
                );
                assert!(!t.ends_with("  "), "{what} at {width}: {t:?}");
            }
        }
    }

    // 이것을 실패시키는 것: narrow 구간을 빼거나 경계를 바꾸는 것(59칸에서 duration이 입력 줄로 내려오지 않음).
    #[test]
    fn narrow_band_moves_duration_beside_char() {
        let wide = draw(Shell::Fish, 60);
        let narrow = draw(Shell::Fish, 59);
        assert!(String::from_utf8_lossy(&wide.upper).contains("3.0s"));
        assert!(String::from_utf8_lossy(&narrow.left).contains("3.0s"));
        assert!(!String::from_utf8_lossy(&narrow.upper).contains("3.0s"));
    }

    // 이것을 실패시키는 것: narrow 템플릿의 간격을 리터럴 공백으로 되돌리는 것(`lean` 생성기처럼).
    // 값 없는 duration이 입력 줄을 한 칸 들여쓰거나, 값 없는 host·git이 윗줄 앞뒤에 공백을 남긴다.
    #[test]
    fn narrow_gaps_vanish_with_their_segment() {
        for shell in [Shell::Zsh, Shell::Bash, Shell::Fish] {
            let r = draw_with(shell, 59, false);
            let strip = |b: &[u8]| {
                // Drop SGR runs and the shell's invisible-span markers.
                let t = String::from_utf8_lossy(b).into_owned();
                let mut out = String::new();
                let mut esc = false;
                for c in t.chars() {
                    match (esc, c) {
                        (false, '\u{1b}') => esc = true,
                        (true, 'm') => esc = false,
                        (false, c) => out.push(c),
                        _ => {}
                    }
                }
                out.replace("%{", "")
                    .replace("%}", "")
                    .replace(['\u{1}', '\u{2}'], "")
            };
            let left = strip(&r.left);
            assert_eq!(left, "\u{276F} ", "{shell:?} input line indented: {left:?}");
            let upper = strip(&r.upper);
            assert_eq!(
                upper,
                upper.trim(),
                "{shell:?} stray space on line 1: {upper:?}"
            );
        }
    }

    // 이것을 실패시키는 것: dir을 required에서 빼는 것(좁은 폭에서 경로가 사라짐), char의 우선순위를 dir보다 낮추는 것.
    #[test]
    fn dir_and_char_are_required() {
        let d = DefaultTheme::new(Mode::Dark).unwrap();
        let s = |id| d.setup()[BUILTIN.iter().position(|x| x.id == id).unwrap()];
        assert!(s("dir").required && s("char").required);
        assert!(s("char").priority > s("dir").priority);
        assert!(!s("dir").methods.is_empty());
    }
}
