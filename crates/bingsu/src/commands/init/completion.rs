//! Tab completion for `bingsu`, written into the output of `bingsu init`.
//!
//! One source: the table behind `--help` (`usage::COMMANDS`). The three
//! scripts are generated from it, so a command, an option or a value added
//! to the table completes in every shell with no second list to keep.
//!
//! The scripts are static. Tab reads no settings, no folder and runs no
//! binary: every word and description is baked into the init output.
//!
//! Not offered: `prompt` (the shell hook runs it; `EXCLUDED`) and the internal
//! entry points (`__refresh-v1`, the relay and the supervisors; they are not
//! in the table, so nothing here can name them).
use super::super::usage::{COMMANDS, Cmd, Opt};
use bingsu_core::diag_help::HELP;
use bingsu_core::field::BUILTIN;
use bingsu_core::shell_word::Shell;

/// Commands in the table that are not for a user to type.
const EXCLUDED: &[&str] = &["prompt"];

/// What `-h` and `--help` do, as the help text says it.
const HELP_WHAT: &str = "print this help";

/// What follows an option or an operand.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Values {
    /// A flag that takes nothing.
    Flag,
    /// A value no list can name (`--width N`).
    Free,
    /// A file.
    File,
    /// One of these words.
    Words(Vec<String>),
}

struct OptSpec {
    flag: String,
    what: &'static str,
    values: Values,
}

/// Where a word stands: the path of command words typed so far.
struct Node {
    path: Vec<&'static str>,
    kids: Vec<(&'static str, &'static str)>,
    opts: Vec<OptSpec>,
    operand: Values,
}

fn segments() -> Vec<String> {
    BUILTIN.iter().map(|d| d.id.to_owned()).collect()
}

fn codes() -> Vec<String> {
    HELP.iter().map(|h| h.code.to_string()).collect()
}

/// The values a placeholder or a `a|b|c` list in `Opt::words` names.
fn spec_values(spec: &str) -> Values {
    if spec.contains('|') {
        return Values::Words(spec.split('|').map(str::to_owned).collect());
    }
    match spec {
        "FILE" | "PATH" => Values::File,
        "N" => Values::Free,
        "SEGMENT" => Values::Words(segments()),
        "<code>" => Values::Words(codes()),
        other => {
            debug_assert!(false, "completion: unknown placeholder {other:?}");
            Values::Free
        }
    }
}

/// `--flag [SPEC]` or a bare operand `SPEC`: its flag, if any, and values.
fn split_words(words: &str) -> (Option<&str>, Values) {
    let mut it = words.split(' ');
    let first = it.next().unwrap_or("");
    let rest = it.next();
    debug_assert!(it.next().is_none(), "completion: odd words {words:?}");
    if first.starts_with('-') {
        (Some(first), rest.map_or(Values::Flag, spec_values))
    } else {
        (None, spec_values(first))
    }
}

fn help_opts(opts: &mut Vec<OptSpec>) {
    for flag in ["-h", "--help"] {
        opts.push(OptSpec {
            flag: flag.to_owned(),
            what: HELP_WHAT,
            values: Values::Flag,
        });
    }
}

fn take_opts(opts: &[Opt], keep: impl Fn(&str) -> bool) -> (Vec<OptSpec>, Values) {
    let mut out = Vec::new();
    let mut operand = Values::Flag;
    for o in opts {
        match split_words(o.words) {
            (Some(flag), values) if keep(flag) => out.push(OptSpec {
                flag: flag.to_owned(),
                what: o.what,
                values,
            }),
            (None, values) => operand = values,
            _ => {}
        }
    }
    (out, operand)
}

fn leaf(path: Vec<&'static str>, c: &Cmd, keep: impl Fn(&str) -> bool) -> Node {
    let (mut opts, operand) = take_opts(c.opts, keep);
    if c.help {
        help_opts(&mut opts);
    }
    Node {
        path,
        kids: Vec::new(),
        opts,
        operand,
    }
}

/// Every place a word can stand, the top level first.
fn nodes() -> Vec<Node> {
    let user: Vec<&Cmd> = COMMANDS
        .iter()
        .filter(|c| !EXCLUDED.contains(&c.name))
        .collect();
    let mut top = Node {
        path: Vec::new(),
        kids: user
            .iter()
            .filter(|c| !c.name.starts_with('-'))
            .map(|c| (c.name, c.what))
            .collect(),
        opts: Vec::new(),
        operand: Values::Flag,
    };
    for c in user.iter().filter(|c| c.name.starts_with('-')) {
        top.opts.push(OptSpec {
            flag: c.name.to_owned(),
            what: c.what,
            values: Values::Flag,
        });
    }
    help_opts(&mut top.opts);
    let mut out = vec![top];
    for c in user.iter().filter(|c| !c.name.starts_with('-')) {
        if c.subs.is_empty() {
            out.push(leaf(vec![c.name], c, |_| true));
            continue;
        }
        // The options of the command belong to the sub that names them in its
        // usage line (`list presets [--preview ...]`).
        let mut head = leaf(vec![c.name], c, |_| false);
        head.kids = c.subs.iter().map(|s| (s.name, s.what)).collect();
        out.push(head);
        for s in c.subs {
            let owned = |flag: &str| s.args.contains(flag);
            let mut n = leaf(vec![c.name, s.name], s, |_| true);
            let (mut more, _) = take_opts(c.opts, owned);
            n.opts.append(&mut more);
            out.push(n);
        }
    }
    out
}

fn key(path: &[&str]) -> String {
    let mut k = String::from("bingsu");
    for p in path {
        k.push(' ');
        k.push_str(p);
    }
    k
}

/// The `case` pattern that lists every place a command word leads to.
fn transitions(nodes: &[Node]) -> String {
    let mut arms: Vec<String> = Vec::new();
    for n in nodes.iter().filter(|n| !n.path.is_empty()) {
        arms.push(format!("'{}'", key(&n.path)));
    }
    arms.join("|")
}

fn zsh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// An `_describe` item: the name, then the description with `:` escaped.
fn zsh_item(name: &str, what: &str) -> String {
    zsh_quote(&format!("{}:{}", name, what.replace(':', "\\:")))
}

fn zsh(nodes: &[Node], out: &mut String) {
    out.push_str(
        "_bingsu_opts() {\n  local -a o seen\n  local s\n  seen=( \"${(@)words[2,CURRENT-1]}\" )\n  for s in \"$@\"; do\n    (( ${seen[(I)${s%%:*}]} )) || o+=( \"$s\" )\n  done\n  (( ${#o} )) && _describe -t options option o\n}\n",
    );
    out.push_str("_bingsu() {\n  local node=bingsu w\n  local -a k seen\n  seen=( \"${(@)words[2,CURRENT-1]}\" )\n  for w in \"${(@)seen}\"; do\n    case \"$node $w\" in\n      ");
    out.push_str(&transitions(nodes));
    out.push_str(") node=\"$node $w\" ;;\n    esac\n  done\n  case $node in\n");
    for n in nodes {
        out.push_str(&format!("    {})\n", zsh_quote(&key(&n.path))));
        let valued: Vec<&OptSpec> = n.opts.iter().filter(|o| o.values != Values::Flag).collect();
        if !valued.is_empty() {
            out.push_str("      case $words[CURRENT-1] in\n");
            for o in valued {
                let act = match &o.values {
                    Values::File => "_files".to_owned(),
                    Values::Words(w) => format!("compadd -- {}", w.join(" ")),
                    _ => ":".to_owned(),
                };
                out.push_str(&format!("        {}) {act}; return ;;\n", o.flag));
            }
            out.push_str("      esac\n");
        }
        let items = |o: &[OptSpec]| {
            o.iter()
                .map(|o| zsh_item(&o.flag, o.what))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let has_args = !n.kids.is_empty() || n.operand != Values::Flag;
        let opt_call = if n.opts.is_empty() {
            String::new()
        } else {
            format!("_bingsu_opts {}", items(&n.opts))
        };
        let arg_call = if !n.kids.is_empty() {
            let kids = n
                .kids
                .iter()
                .map(|(name, what)| zsh_item(name, what))
                .collect::<Vec<_>>()
                .join(" ");
            format!("k=( {kids} ); _describe -t commands command k")
        } else {
            match &n.operand {
                Values::File => "_files".to_owned(),
                Values::Words(w) => format!("compadd -- {}", w.join(" ")),
                _ => ":".to_owned(),
            }
        };
        if has_args && !opt_call.is_empty() {
            out.push_str(&format!(
                "      if [[ $PREFIX == -* ]]; then {opt_call}; else {arg_call}; fi\n"
            ));
        } else if has_args {
            out.push_str(&format!("      {arg_call}\n"));
        } else if !opt_call.is_empty() {
            out.push_str(&format!("      {opt_call}\n"));
        }
        out.push_str("      ;;\n");
    }
    out.push_str("  esac\n}\n");
    // Top level runs under the user's options. `whence -w` needs no module
    // (`$+functions[...]` fails under NO_UNSET without zsh/parameter and under
    // KSH_ARRAYS with GLOB_SUBST), and the `if` form survives ERR_EXIT when
    // compinit has not run.
    out.push_str(
        "if \\builtin whence -w compdef >/dev/null 2>&1; then compdef _bingsu bingsu; fi\n",
    );
}

fn bash_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn bash(nodes: &[Node], out: &mut String) {
    out.push_str("_bingsu_pick() {\n  local IFS=$' \\t\\n'\n  mapfile -t COMPREPLY < <(compgen -W \"$1\" -- \"$cur\")\n}\n");
    out.push_str("_bingsu_complete() {\n  local cur=${COMP_WORDS[COMP_CWORD]} prev node=bingsu w i\n  prev=${COMP_WORDS[COMP_CWORD-1]}\n  COMPREPLY=()\n  for (( i = 1; i < COMP_CWORD; i++ )); do\n    w=${COMP_WORDS[i]}\n    case \"$node $w\" in\n      ");
    out.push_str(&transitions(nodes));
    out.push_str(") node=\"$node $w\" ;;\n    esac\n  done\n  case $node in\n");
    let files = "compopt -o filenames; mapfile -t COMPREPLY < <(compgen -f -- \"$cur\")";
    for n in nodes {
        out.push_str(&format!("    {})\n", bash_quote(&key(&n.path))));
        let valued: Vec<&OptSpec> = n.opts.iter().filter(|o| o.values != Values::Flag).collect();
        if !valued.is_empty() {
            out.push_str("      case $prev in\n");
            for o in valued {
                let act = match &o.values {
                    Values::File => files.to_owned(),
                    Values::Words(w) => format!("_bingsu_pick {}", bash_quote(&w.join(" "))),
                    _ => ":".to_owned(),
                };
                out.push_str(&format!("        {}) {act}; return ;;\n", o.flag));
            }
            out.push_str("      esac\n");
        }
        let opt_words = n
            .opts
            .iter()
            .map(|o| o.flag.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        let arg_call = if !n.kids.is_empty() {
            let names = n.kids.iter().map(|k| k.0).collect::<Vec<_>>().join(" ");
            format!("_bingsu_pick {}", bash_quote(&names))
        } else {
            match &n.operand {
                Values::File => files.to_owned(),
                Values::Words(w) => format!("_bingsu_pick {}", bash_quote(&w.join(" "))),
                _ => ":".to_owned(),
            }
        };
        let has_args = !n.kids.is_empty() || n.operand != Values::Flag;
        let opt_call = format!("_bingsu_pick {}", bash_quote(&opt_words));
        if has_args {
            out.push_str(&format!(
                "      if [[ $cur == -* ]]; then {opt_call}; else {arg_call}; fi\n"
            ));
        } else {
            out.push_str(&format!("      {opt_call}\n"));
        }
        out.push_str("      ;;\n");
    }
    // `set -a` marks each function definition for export; keep both out of
    // the environment of every child (test_set_a_leaks_nothing).
    out.push_str("  esac\n}\ncomplete -F _bingsu_complete bingsu\nexport -n -f _bingsu_pick _bingsu_complete\n");
}

fn fish_quote(s: &str) -> String {
    format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
}

fn fish(nodes: &[Node], out: &mut String) {
    out.push_str("complete -e -c bingsu\ncomplete -c bingsu -f\n");
    out.push_str("function __bingsu_node\n  set -l node bingsu\n  set -l toks (commandline -opc)\n  set -e toks[1]\n  for w in $toks\n    switch \"$node $w\"\n      case ");
    out.push_str(&transitions(nodes).split('|').collect::<Vec<_>>().join(" "));
    out.push_str("\n        set node \"$node $w\"\n    end\n  end\n  echo $node\nend\n");
    out.push_str("function __bingsu_at\n  test (__bingsu_node) = $argv[1]\nend\n");
    out.push_str("function __bingsu_unseen\n  not contains -- $argv[1] (commandline -opc)\nend\n");
    // An option that takes a value must also match while its value is being
    // completed, when the option is the last word before the cursor.
    out.push_str("function __bingsu_unseen_value\n  set -l t (commandline -opc)\n  set -e t[-1]\n  not contains -- $argv[1] $t\nend\n");
    for n in nodes {
        let at = format!("__bingsu_at \"{}\"", key(&n.path));
        for (name, what) in &n.kids {
            out.push_str(&format!(
                "complete -c bingsu -n {} -a {} -d {}\n",
                fish_quote(&at),
                name,
                fish_quote(what)
            ));
        }
        match &n.operand {
            Values::File => {
                out.push_str(&format!("complete -c bingsu -n {} -F\n", fish_quote(&at)))
            }
            Values::Words(w) => out.push_str(&format!(
                "complete -c bingsu -n {} -a {}\n",
                fish_quote(&at),
                fish_quote(&w.join(" "))
            )),
            _ => {}
        }
        for o in &n.opts {
            let seen = if o.values == Values::Flag {
                "__bingsu_unseen"
            } else {
                "__bingsu_unseen_value"
            };
            let cond = format!("{at}; and {seen} {}", o.flag);
            let flag = if o.flag == "-h" {
                "-s h".to_owned()
            } else {
                format!("-l {}", o.flag.trim_start_matches('-'))
            };
            let tail = match &o.values {
                Values::Flag => String::new(),
                Values::Free => " -x".to_owned(),
                Values::File => " -r -F".to_owned(),
                Values::Words(w) => format!(" -x -a {}", fish_quote(&w.join(" "))),
            };
            out.push_str(&format!(
                "complete -c bingsu -n {} {flag}{tail} -d {}\n",
                fish_quote(&cond),
                fish_quote(o.what)
            ));
        }
    }
}

/// The completion script for `shell`, to append after the hook.
pub fn render(shell: Shell) -> String {
    let nodes = nodes();
    let mut out = String::new();
    match shell {
        Shell::Zsh => zsh(&nodes, &mut out),
        Shell::Bash => bash(&nodes, &mut out),
        Shell::Fish => fish(&nodes, &mut out),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::process::Command;

    const SHELLS: [Shell; 3] = [Shell::Zsh, Shell::Bash, Shell::Fish];

    /// Every word a user can complete to, read from the table without the
    /// generator's own parsing: command, subcommand and option words, and the
    /// words of every `a|b|c` value list. `prompt` is not a command to
    /// complete (see `EXCLUDED`).
    fn expected_words() -> BTreeSet<String> {
        fn walk(c: &Cmd, out: &mut BTreeSet<String>) {
            out.insert(c.name.to_owned());
            for o in c.opts {
                for token in o.words.split(' ') {
                    if token.starts_with('-') {
                        out.insert(token.to_owned());
                    } else if token.contains('|') {
                        out.extend(token.split('|').map(str::to_owned));
                    }
                }
            }
            for s in c.subs {
                walk(s, out);
            }
        }
        let mut out = BTreeSet::new();
        for c in COMMANDS.iter().filter(|c| c.name != "prompt") {
            walk(c, &mut out);
        }
        out.extend(["-h".to_owned(), "--help".to_owned()]);
        out.extend(segments());
        out.extend(codes());
        out
    }

    /// The words one script offers: what `_describe`, `compadd`, `compgen -W`
    /// and `complete -a/-l/-s` are given.
    fn offered(shell: Shell, text: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for line in text.lines() {
            let t = line.trim();
            match shell {
                Shell::Zsh => {
                    for rest in t.split("compadd -- ").skip(1) {
                        let words = rest.split(';').next().unwrap_or("");
                        out.extend(words.split(' ').map(str::to_owned));
                    }
                    // An item opens with a quote and runs to its first colon; a
                    // quote inside a description is `'\''` and never matches.
                    for piece in t.split('\'').skip(1) {
                        if let Some((name, _)) = piece.split_once(':') {
                            let word = !name.is_empty()
                                && name
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
                            if word && (t.contains("_describe") || t.contains("_bingsu_opts ")) {
                                out.insert(name.to_owned());
                            }
                        }
                    }
                }
                Shell::Bash => {
                    for rest in t.split("_bingsu_pick '").skip(1) {
                        let words = rest.split('\'').next().unwrap_or("");
                        out.extend(words.split(' ').map(str::to_owned));
                    }
                }
                Shell::Fish => {
                    if !t.starts_with("complete -c bingsu -n") {
                        continue;
                    }
                    let tail = t.rsplit_once(" -d ").map_or(t, |(a, _)| a);
                    let after_cond = tail.rsplit_once("' ").map_or("", |(_, b)| b);
                    let mut it = after_cond.split_whitespace().peekable();
                    while let Some(w) = it.next() {
                        match w {
                            "-l" => {
                                if let Some(v) = it.next() {
                                    out.insert(format!("--{v}"));
                                }
                            }
                            "-s" => {
                                if let Some(v) = it.next() {
                                    out.insert(format!("-{v}"));
                                }
                            }
                            "-a" => {
                                let rest: Vec<&str> = it.by_ref().collect();
                                let joined = rest.join(" ");
                                let words = joined.trim_matches('\'');
                                out.extend(words.split(' ').map(str::to_owned));
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        out.remove("");
        out
    }

    // 이것을 실패시키는 것: 표의 명령·하위 명령·옵션·값을 한 셸의 스크립트에서 빼는 것, `-h`·`--help`·`--version`을
    // 빼는 것, `prompt`를 후보에 넣는 것(EXCLUDED를 비우는 것).
    #[test]
    fn every_command_option_and_value_is_offered_in_each_shell() {
        assert!(COMMANDS.iter().any(|c| c.name == "prompt"));
        assert_eq!(EXCLUDED, ["prompt"]);
        let want = expected_words();
        for shell in SHELLS {
            let got = offered(shell, &render(shell));
            let missing: Vec<&String> = want.difference(&got).collect();
            assert!(missing.is_empty(), "{shell:?} lacks {missing:?}");
            assert!(
                !got.contains("prompt"),
                "{shell:?} offers the hook's own command"
            );
            let extra: Vec<&String> = got.difference(&want).collect();
            assert!(
                extra.is_empty(),
                "{shell:?} offers what the table does not have: {extra:?}"
            );
        }
    }

    // 이것을 실패시키는 것: 같은 값 목록(`json text`)을 쓰는 옵션 하나에서 값을 빼는 것(전체 낱말 집합 검사는 놓친다).
    #[test]
    fn each_value_list_is_offered_once_per_option_that_takes_it() {
        let mut lists: Vec<(String, usize)> = Vec::new();
        fn walk(c: &Cmd, lists: &mut Vec<(String, usize)>) {
            for o in c.opts {
                for token in o.words.split(' ').filter(|t| t.contains('|')) {
                    let list = token.replace('|', " ");
                    match lists.iter_mut().find(|(l, _)| *l == list) {
                        Some((_, n)) => *n += 1,
                        None => lists.push((list, 1)),
                    }
                }
            }
            for s in c.subs {
                walk(s, lists);
            }
        }
        for c in COMMANDS.iter().filter(|c| c.name != "prompt") {
            walk(c, &mut lists);
        }
        assert!(lists.iter().any(|(l, n)| l == "json text" && *n >= 3));
        for shell in SHELLS {
            let text = render(shell);
            for (list, n) in &lists {
                // `--format` of `list presets` is not a table option of `list`
                // itself, but `--icons` belongs to one node and is written once.
                let got = text.matches(&format!("'{list}'")).count()
                    + text.matches(&format!("-- {list};")).count();
                assert_eq!(got, *n, "{shell:?} {list}");
            }
        }
    }

    // 이것을 실패시키는 것: `-h`/`--help`를 도움말이 없는 낱말(list의 주제)에 붙이는 것, 도움말이 있는 명령에서 빼는 것.
    #[test]
    fn help_options_follow_the_help_flag_of_the_table() {
        let nodes = nodes();
        for n in &nodes {
            let has = n.opts.iter().any(|o| o.flag == "--help");
            let want = match n.path.as_slice() {
                [] => true,
                [c] => COMMANDS
                    .iter()
                    .find(|x| x.name == *c)
                    .is_some_and(|x| x.help),
                [c, s] => COMMANDS
                    .iter()
                    .find(|x| x.name == *c)
                    .and_then(|x| x.subs.iter().find(|y| y.name == *s))
                    .is_some_and(|y| y.help),
                _ => unreachable!(),
            };
            assert_eq!(has, want, "{:?}", n.path);
        }
    }

    // 이것을 실패시키는 것: `list`의 옵션을 presets 밖 주제에 붙이는 것, presets에서 빼는 것.
    #[test]
    fn list_options_belong_to_presets_only() {
        for n in nodes().iter().filter(|n| n.path.first() == Some(&"list")) {
            let has = n.opts.iter().any(|o| o.flag == "--preview");
            assert_eq!(has, n.path == ["list", "presets"], "{:?}", n.path);
        }
    }

    // 이것을 실패시키는 것: 설명의 `:`를 zsh에서 `\:`로 쓰지 않는 것, `'`를 닫고 여는 것으로 쓰지 않는 것(fish는 `\'`).
    #[test]
    fn descriptions_are_quoted_for_each_shell() {
        assert_eq!(zsh_item("x", "a:b it's"), "'x:a\\:b it'\\''s'");
        assert_eq!(fish_quote("it's a\\b"), "'it\\'s a\\\\b'");
        for shell in SHELLS {
            assert!(render(shell).is_ascii(), "{shell:?}");
        }
        // Every description of the table reaches zsh and fish through that quoting.
        let zsh = render(Shell::Zsh);
        let fish = render(Shell::Fish);
        for c in COMMANDS.iter().filter(|c| c.name != "prompt") {
            assert!(
                zsh.contains(&c.what.replace('\'', "'\\''").replace(':', "\\:")),
                "{}",
                c.name
            );
            assert!(fish.contains(&fish_quote(c.what)), "{}", c.name);
        }
    }

    // 이것을 실패시키는 것: 지원하지 않는 자리표시자를 `Free`로 조용히 넘기는 것(디버그 빌드에서 멈춘다), `SEGMENT`·`<code>`를
    // 코어의 목록에서 읽지 않는 것.
    #[test]
    fn placeholders_resolve_to_core_lists() {
        assert_eq!(spec_values("SEGMENT"), Values::Words(segments()));
        assert!(segments().contains(&"dir".to_owned()));
        assert!(codes().contains(&"E201".to_owned()));
        assert_eq!(spec_values("FILE"), Values::File);
        assert_eq!(spec_values("PATH"), Values::File);
        assert_eq!(spec_values("N"), Values::Free);
        assert_eq!(split_words("--width N"), (Some("--width"), Values::Free));
        assert_eq!(
            split_words("--terminal"),
            (Some("--terminal"), Values::Flag)
        );
        if cfg!(debug_assertions) {
            assert!(std::panic::catch_unwind(|| spec_values("WHAT")).is_err());
        }
    }

    // 이것을 실패시키는 것: 셸 문법이 틀린 스크립트(따옴표·case 팔·함수 닫기). 그 셸이 없는 기계에서는 건너뛴다(CI에는 있다).
    #[test]
    fn scripts_parse_in_their_shell() {
        for (shell, argv) in [
            (Shell::Zsh, vec!["zsh", "-n"]),
            (Shell::Bash, vec!["bash", "-n"]),
            (Shell::Fish, vec!["fish", "--no-execute"]),
        ] {
            let file = std::env::temp_dir().join(format!(
                "bingsu-completion-{}-{shell:?}",
                std::process::id()
            ));
            std::fs::write(&file, render(shell)).expect("write the script");
            let out = Command::new(argv[0]).args(&argv[1..]).arg(&file).output();
            let _ = std::fs::remove_file(&file);
            let out = match out {
                Ok(o) => o,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => panic!("{}: {e}", argv[0]),
            };
            assert!(
                out.status.success(),
                "{shell:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
