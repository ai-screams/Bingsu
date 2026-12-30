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

/// Options that only parse after another one: `(command, subject, option,
/// the option it needs first)`. The usage line writes them nested
/// (`[--preview [--icons ...]]`); a test pins this table to that line.
const REQUIRES: &[(&str, &str, &str, &str)] = &[("list", "presets", "--icons", "--preview")];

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
    /// The option that must be on the line before this one is offered.
    needs: Option<&'static str>,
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
            needs: None,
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
                needs: None,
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
            needs: None,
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
            for o in &mut n.opts {
                o.needs = REQUIRES
                    .iter()
                    .find(|r| r.0 == c.name && r.1 == s.name && r.2 == o.flag)
                    .map(|r| r.3);
            }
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
    let arms: Vec<String> = nodes
        .iter()
        .filter(|n| !n.path.is_empty())
        .map(|n| format!("'{}'", key(&n.path)))
        .collect();
    arms.join("|")
}

/// `'node --flag'` patterns of the options that take a value (`valued`) or
/// do not. Empty when there is none.
fn flag_patterns(nodes: &[Node], valued: bool) -> String {
    let mut arms = Vec::new();
    for n in nodes {
        for o in &n.opts {
            if (o.values != Values::Flag) == valued {
                arms.push(format!("'{} {}'", key(&n.path), o.flag));
            }
        }
    }
    arms.join("|")
}

/// A word the scripts hand to `compadd`, `compgen -W` or `complete -a`
/// unquoted. Nothing a shell would expand, split or glob.
fn word_ok(w: &str) -> bool {
    !w.is_empty()
        && w.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
}

fn check_words(nodes: &[Node]) {
    for n in nodes {
        let kids = n.kids.iter().map(|k| k.0);
        let flags = n.opts.iter().map(|o| o.flag.as_str());
        let mut values: Vec<&str> = Vec::new();
        for v in n.opts.iter().map(|o| &o.values).chain(Some(&n.operand)) {
            if let Values::Words(w) = v {
                values.extend(w.iter().map(String::as_str));
            }
        }
        for w in kids.chain(flags).chain(values) {
            debug_assert!(word_ok(w), "completion: word {w:?} needs quoting");
        }
    }
}

fn zsh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// An `_describe` item: the name, then the description with `:` escaped.
fn zsh_item(name: &str, what: &str) -> String {
    zsh_quote(&format!("{}:{}", name, what.replace(':', "\\:")))
}

/// The operand or subcommand candidates of a node, or `None` when it has no
/// arguments. `compadd`, `_files` or `_describe` for zsh.
fn zsh_args(n: &Node) -> Option<String> {
    if !n.kids.is_empty() {
        let kids = n
            .kids
            .iter()
            .map(|(name, what)| zsh_item(name, what))
            .collect::<Vec<_>>()
            .join(" ");
        return Some(format!("k=( {kids} ); _describe -t commands command k"));
    }
    match &n.operand {
        Values::File => Some("_files".to_owned()),
        Values::Words(w) => Some(format!("compadd -- {}", w.join(" "))),
        Values::Free => Some(":".to_owned()),
        Values::Flag => None,
    }
}

fn zsh(nodes: &[Node], out: &mut String) {
    // The tag is `flags`, not `options`: compsys offers an `options` tag only
    // for a word that starts with a dash, so options after a used operand
    // (`bingsu init zsh <Tab>`) would never list.
    // `seen` and `used` come from the caller's walk (dynamic scope).
    out.push_str(
        "_bingsu_opts() {\n  local -a o\n  local s\n  for s in \"$@\"; do\n    (( ${seen[(Ie)${s%%:*}]} )) || o+=( \"$s\" )\n  done\n  (( ${#o} )) && _describe -t flags option o\n}\n",
    );
    out.push_str("_bingsu() {\n  local node=bingsu w pend= i\n  local -i used=0\n  local -a seen k g\n  for (( i = 2; i < CURRENT; i++ )); do\n    w=$words[i]\n    if [[ -n $pend ]]; then pend=; continue; fi\n    case \"$node $w\" in\n      ");
    out.push_str(&transitions(nodes));
    out.push_str(") node=\"$node $w\" ;;\n      ");
    out.push_str(&flag_patterns(nodes, true));
    out.push_str(") pend=$w; seen+=( \"$w\" ) ;;\n      ");
    out.push_str(&flag_patterns(nodes, false));
    out.push_str(") seen+=( \"$w\" ) ;;\n      *) [[ $w == -* ]] || used=$(( used + 1 )) ;;\n    esac\n  done\n");
    out.push_str("  if [[ -n $pend ]]; then\n    case \"$node $pend\" in\n");
    for n in nodes {
        for o in n.opts.iter().filter(|o| o.values != Values::Flag) {
            let act = match &o.values {
                Values::File => "_files".to_owned(),
                Values::Words(w) => format!("compadd -- {}", w.join(" ")),
                _ => continue,
            };
            out.push_str(&format!("      '{} {}') {act} ;;\n", key(&n.path), o.flag));
        }
    }
    out.push_str("    esac\n    return\n  fi\n  case $node in\n");
    for n in nodes {
        out.push_str(&format!("    {})\n", zsh_quote(&key(&n.path))));
        let item = |o: &OptSpec| zsh_item(&o.flag, o.what);
        let plain: Vec<String> = n
            .opts
            .iter()
            .filter(|o| o.needs.is_none())
            .map(item)
            .collect();
        let gated: Vec<&OptSpec> = n.opts.iter().filter(|o| o.needs.is_some()).collect();
        let mut opt_call = String::new();
        if let Some(need) = gated.first().and_then(|o| o.needs) {
            debug_assert!(gated.iter().all(|o| o.needs == Some(need)));
            let items = gated.iter().map(|o| item(o)).collect::<Vec<_>>().join(" ");
            opt_call.push_str(&format!(
                "g=(); (( ${{seen[(Ie){need}]}} )) && g=( {items} ); "
            ));
        }
        if !plain.is_empty() || !gated.is_empty() {
            opt_call.push_str(&format!("_bingsu_opts {} \"${{(@)g}}\"", plain.join(" ")));
        }
        match (zsh_args(n), opt_call.is_empty()) {
            (Some(args), false) => out.push_str(&format!(
                "      if [[ $PREFIX == -* ]] || (( used )); then {opt_call}; else {args}; fi\n"
            )),
            (Some(args), true) => out.push_str(&format!(
                "      if [[ $PREFIX != -* ]] && (( ! used )); then {args}; fi\n"
            )),
            (None, false) => out.push_str(&format!("      {opt_call}\n")),
            (None, true) => {}
        }
        out.push_str("      ;;\n");
    }
    out.push_str("  esac\n}\n");
    // Top level runs under the user's options. A shell function is the only
    // thing that may be called: `whence -w` also passes for an executable
    // named compdef on PATH, which would run at shell start. `typeset -f`
    // needs no module (`$+functions[...]` fails under NO_UNSET without
    // zsh/parameter) and the `if` form survives ERR_EXIT without compinit.
    out.push_str(
        "if \\builtin typeset -f compdef >/dev/null 2>&1; then compdef _bingsu bingsu; fi\n",
    );
}

fn bash_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn bash(nodes: &[Node], out: &mut String) {
    // `seen` and `cur` come from the caller (dynamic scope). Options already
    // on the line are dropped from the candidates.
    out.push_str("_bingsu_pick() {\n  local IFS=$' \\t\\n' x out=\n  for x in $1; do\n    [[ $seen == *\" $x \"* ]] || out+=\"$x \"\n  done\n  mapfile -t COMPREPLY < <(compgen -W \"$out\" -- \"$cur\")\n}\n");
    out.push_str("_bingsu_complete() {\n  local cur=${COMP_WORDS[COMP_CWORD]} node=bingsu w pend= seen=' ' ow i\n  local -i used=0\n  COMPREPLY=()\n  for (( i = 1; i < COMP_CWORD; i++ )); do\n    w=${COMP_WORDS[i]}\n    if [[ -n $pend ]]; then pend=; continue; fi\n    case \"$node $w\" in\n      ");
    out.push_str(&transitions(nodes));
    out.push_str(") node=\"$node $w\" ;;\n      ");
    out.push_str(&flag_patterns(nodes, true));
    out.push_str(") pend=$w; seen+=\"$w \" ;;\n      ");
    out.push_str(&flag_patterns(nodes, false));
    out.push_str(") seen+=\"$w \" ;;\n      *) [[ $w == -* ]] || used=$(( used + 1 )) ;;\n    esac\n  done\n");
    let files = "compopt -o filenames; mapfile -t COMPREPLY < <(compgen -f -- \"$cur\")";
    out.push_str("  if [[ -n $pend ]]; then\n    case \"$node $pend\" in\n");
    for n in nodes {
        for o in n.opts.iter().filter(|o| o.values != Values::Flag) {
            let act = match &o.values {
                Values::File => files.to_owned(),
                Values::Words(w) => format!("_bingsu_pick {}", bash_quote(&w.join(" "))),
                _ => continue,
            };
            out.push_str(&format!("      '{} {}') {act} ;;\n", key(&n.path), o.flag));
        }
    }
    out.push_str("    esac\n    return\n  fi\n  case $node in\n");
    for n in nodes {
        out.push_str(&format!("    {})\n", bash_quote(&key(&n.path))));
        let plain: Vec<&str> = n
            .opts
            .iter()
            .filter(|o| o.needs.is_none())
            .map(|o| o.flag.as_str())
            .collect();
        let mut opt_call = format!("ow={}; ", bash_quote(&plain.join(" ")));
        for o in n.opts.iter().filter(|o| o.needs.is_some()) {
            let need = o.needs.unwrap_or_default();
            opt_call.push_str(&format!(
                "[[ $seen == *' {need} '* ]] && ow+=' {}'; ",
                o.flag
            ));
        }
        opt_call.push_str("_bingsu_pick \"$ow\"");
        let args = if !n.kids.is_empty() {
            let names = n.kids.iter().map(|k| k.0).collect::<Vec<_>>().join(" ");
            Some(format!("_bingsu_pick {}", bash_quote(&names)))
        } else {
            match &n.operand {
                Values::File => Some(files.to_owned()),
                Values::Words(w) => Some(format!("_bingsu_pick {}", bash_quote(&w.join(" ")))),
                Values::Free => Some(":".to_owned()),
                Values::Flag => None,
            }
        };
        match args {
            Some(a) => out.push_str(&format!(
                "      if [[ $cur == -* ]] || (( used )); then {opt_call}; else {a}; fi\n"
            )),
            None => out.push_str(&format!("      {opt_call}\n")),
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
    let fish_case = |s: String| s.split('|').collect::<Vec<_>>().join(" ");
    out.push_str("function __bingsu_state\n  set -g __bingsu_node bingsu\n  set -g __bingsu_used 0\n  set -g __bingsu_pend ''\n  set -g __bingsu_seen\n  set -l toks (commandline -opc)\n  set -e toks[1]\n  for w in $toks\n    if test -n \"$__bingsu_pend\"\n      set __bingsu_pend ''\n      continue\n    end\n    switch \"$__bingsu_node $w\"\n      case ");
    out.push_str(&fish_case(transitions(nodes)));
    out.push_str("\n        set __bingsu_node \"$__bingsu_node $w\"\n      case ");
    out.push_str(&fish_case(flag_patterns(nodes, true)));
    out.push_str("\n        set __bingsu_pend $w\n        set -a __bingsu_seen $w\n      case ");
    out.push_str(&fish_case(flag_patterns(nodes, false)));
    out.push_str("\n        set -a __bingsu_seen $w\n      case '*'\n        switch $w\n          case '-*'\n          case '*'\n            set __bingsu_used (math $__bingsu_used + 1)\n        end\n    end\n  end\nend\n");
    out.push_str("function __bingsu_arg\n  __bingsu_state\n  test \"$__bingsu_node\" = $argv[1]; and test $__bingsu_used -eq 0; and test -z \"$__bingsu_pend\"\nend\n");
    // An option matches while its own value is being completed, when it is
    // the pending one; otherwise only when it is unseen and its needs are on
    // the line.
    out.push_str("function __bingsu_opt\n  __bingsu_state\n  test \"$__bingsu_node\" = $argv[1]; or return 1\n  test \"$__bingsu_pend\" = $argv[2]; and return 0\n  test -n \"$__bingsu_pend\"; and return 1\n  contains -- $argv[2] $__bingsu_seen; and return 1\n  if set -q argv[3]\n    contains -- $argv[3] $__bingsu_seen; or return 1\n  end\n  return 0\nend\n");
    for n in nodes {
        let at = format!("__bingsu_arg \"{}\"", key(&n.path));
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
            let need = o.needs.map(|x| format!(" {x}")).unwrap_or_default();
            let cond = format!("__bingsu_opt \"{}\" {}{need}", key(&n.path), o.flag);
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

/// The first and the last line of the full script. The stub loads output
/// only when both are there, so a wrong binary, a truncated script or a
/// record printed by a stand-in is never evaluated.
pub const HEADER: &str = "# bingsu completion v1";
pub const FOOTER: &str = "# bingsu completion v1 end";

/// The full completion script for `shell`: what `bingsu __complete-v1 SHELL`
/// prints, and what the stub in the init output loads on the first Tab.
pub fn render(shell: Shell) -> String {
    let nodes = nodes();
    check_words(&nodes);
    let mut out = String::new();
    out.push_str(HEADER);
    out.push('\n');
    match shell {
        Shell::Zsh => zsh(&nodes, &mut out),
        Shell::Bash => bash(&nodes, &mut out),
        Shell::Fish => fish(&nodes, &mut out),
    }
    out.push_str(FOOTER);
    out.push('\n');
    out
}

/// The name the stub passes: versioned, so a later format can coexist.
pub const ENTRY: &str = "__complete-v1";

const STUB_ZSH: &str = r#"_bingsu() {
  \builtin setopt \local_options \no_aliases \no_warn_create_global \no_csh_junkie_quotes
  if (( ${+_bingsu_comp_tried} )); then return 1; fi
  typeset -g _bingsu_comp_tried=1
  local _bingsu_s
  _bingsu_s=$(@EXE@ @ENTRY@ zsh 2>/dev/null) || return 1
  if [[ ${_bingsu_s%%$'\n'*} != '@HEADER@' || ${_bingsu_s##*$'\n'} != '@FOOTER@' ]]; then return 1; fi
  if ! \builtin eval "$_bingsu_s" 2>/dev/null; then return 1; fi
  _bingsu
}
\builtin unset _bingsu_comp_tried
if \builtin typeset -f compdef >/dev/null 2>&1; then compdef _bingsu bingsu; fi
"#;

// Under `set -a` nothing the loader assigns may reach a child: allexport is
// off while it runs and back on afterwards, on every path. `if` and `||`
// keep `set -e` from ending the shell on a failed attempt.
const STUB_BASH: &str = r#"_bingsu_load() {
  local _bingsu_s _bingsu_a=0 _bingsu_r
  _bingsu_s=$(@EXE@ @ENTRY@ bash 2>/dev/null) || return 1
  if [[ ${_bingsu_s%%$'\n'*} != '@HEADER@' || ${_bingsu_s##*$'\n'} != '@FOOTER@' ]]; then return 1; fi
  if shopt -q expand_aliases; then _bingsu_a=1; fi
  shopt -u expand_aliases
  if eval "$_bingsu_s" 2>/dev/null; then _bingsu_r=0; else _bingsu_r=1; fi
  if (( _bingsu_a )); then shopt -s expand_aliases; fi
  return $_bingsu_r
}
_bingsu_complete() {
  if [[ -n ${_bingsu_comp_tried-} ]]; then return 1; fi
  case $- in
    *a*)
      set +a
      _bingsu_comp_tried=1
      if _bingsu_load; then set -a; _bingsu_complete || return 1; else set -a; return 1; fi ;;
    *)
      _bingsu_comp_tried=1
      if _bingsu_load; then _bingsu_complete || return 1; else return 1; fi ;;
  esac
}
complete -F _bingsu_complete bingsu
unset _bingsu_comp_tried
export -n -f _bingsu_load _bingsu_complete
"#;

// The first Tab loads the script inside the argument function and answers
// from it with `complete -C`, so the first Tab already lists.
const STUB_FISH: &str = r#"complete -e -c bingsu
set -e __bingsu_comp_tried
function __bingsu_lazy
  set -q __bingsu_comp_tried; and return
  set -g __bingsu_comp_tried 1
  set -l lines (@EXE@ @ENTRY@ fish 2>/dev/null); or return
  test "$lines[1]" = '@HEADER@'; and test "$lines[-1]" = '@FOOTER@'; or return
  begin; printf '%s\n' $lines | source; end 2>/dev/null; or return
  complete -C (commandline -cp)
end
complete -c bingsu -f -a '(__bingsu_lazy)'
"#;

/// What init writes instead of the full script: a small function that, on the
/// first Tab, runs the pinned binary once, evaluates its output and completes
/// with the real functions. `exe_word` is the encoded word of the hooks'
/// `bingsu` path, inserted byte for byte (it need not be UTF-8) and never a
/// name looked up on `PATH`. Output is loaded only between `HEADER` and
/// `FOOTER`. A failure is remembered in `_bingsu_comp_tried`
/// (`__bingsu_comp_tried` in fish), set before the attempt, so nothing is
/// retried on a later Tab and nothing can recurse. Re-running init clears the
/// variable and puts the stub back.
pub fn stub(shell: Shell, exe_word: &[u8]) -> Vec<u8> {
    let template = match shell {
        Shell::Zsh => STUB_ZSH,
        Shell::Bash => STUB_BASH,
        Shell::Fish => STUB_FISH,
    }
    .replace("@ENTRY@", ENTRY)
    .replace("@HEADER@", HEADER)
    .replace("@FOOTER@", FOOTER);
    let mut out = Vec::new();
    let mut rest = template.as_str();
    while let Some((head, tail)) = rest.split_once("@EXE@") {
        out.extend_from_slice(head.as_bytes());
        out.extend_from_slice(exe_word);
        rest = tail;
    }
    out.extend_from_slice(rest.as_bytes());
    out
}

/// `bingsu __complete-v1 zsh|bash|fish`: prints the completion script and
/// nothing else. Reads no settings, no folder and no environment. A missing
/// or unknown shell exits 2 with nothing on stdout.
pub(in crate::commands) fn entry(args: &[std::ffi::OsString]) -> std::process::ExitCode {
    entry_to(args, crate::commands::usage::write_stdout)
}

/// `entry` with the sink for stdout given (a test collects the bytes).
fn entry_to(
    args: &[std::ffi::OsString],
    sink: impl FnOnce(&[u8]) -> bool,
) -> std::process::ExitCode {
    let Some(script) = script_for(args) else {
        return std::process::ExitCode::from(2);
    };
    if sink(script.as_bytes()) {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::from(1)
    }
}

/// The script `entry` prints for these arguments; `None` for anything but
/// exactly one of `zsh`, `bash` and `fish`.
fn script_for(args: &[std::ffi::OsString]) -> Option<String> {
    let [word] = args else { return None };
    let shell = match word.to_str()? {
        "zsh" => Shell::Zsh,
        "bash" => Shell::Bash,
        "fish" => Shell::Fish,
        _ => return None,
    };
    Some(render(shell))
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
                            if word
                                && (t.contains("_describe")
                                    || t.contains("_bingsu_opts ")
                                    || t.contains("g=( "))
                            {
                                out.insert(name.to_owned());
                            }
                        }
                    }
                }
                Shell::Bash => {
                    for delim in ["_bingsu_pick '", "ow='", "ow+=' "] {
                        for rest in t.split(delim).skip(1) {
                            let words = rest.split('\'').next().unwrap_or("");
                            out.extend(words.split(' ').map(str::to_owned));
                        }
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
                    + text.matches(&format!("-- {list};")).count()
                    + text.matches(&format!("-- {list} ;")).count();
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

    /// What a node offers, in table order: subcommands, options, operand.
    fn context_line(n: &Node) -> (String, String, String) {
        let kids = n.kids.iter().map(|k| k.0).collect::<Vec<_>>().join(" ");
        let opts = n
            .opts
            .iter()
            .map(|o| o.flag.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        let operand = match &n.operand {
            Values::Flag | Values::Free => String::new(),
            Values::File => "FILE".to_owned(),
            Values::Words(w) => w.join(" "),
        };
        (kids, opts, operand)
    }

    fn expected_contexts() -> Vec<(&'static str, &'static str, &'static str, String)> {
        let h = "-h --help";
        let seg = segments().join(" ");
        let code = codes().join(" ");
        vec![
            (
                "bingsu",
                "config doctor explain help init list reload setup",
                "--version -h --help",
                String::new(),
            ),
            (
                "bingsu config",
                "check edit path schema use",
                h,
                String::new(),
            ),
            (
                "bingsu config check",
                "",
                "--explain --format -h --help",
                String::new(),
            ),
            ("bingsu config edit", "", h, String::new()),
            ("bingsu config path", "", h, String::new()),
            (
                "bingsu config schema",
                "",
                "--theme -h --help",
                String::new(),
            ),
            ("bingsu config use", "", h, "FILE".to_owned()),
            (
                "bingsu doctor",
                "",
                "--format --terminal --evidence-stdin -h --help",
                String::new(),
            ),
            (
                "bingsu explain",
                "",
                "--width --config --format -h --help",
                seg,
            ),
            ("bingsu help", "", h, code),
            ("bingsu init", "", h, "zsh bash fish".to_owned()),
            (
                "bingsu list",
                "presets segments flavors roles shorteners icons",
                h,
                String::new(),
            ),
            (
                "bingsu list presets",
                "",
                "--preview --icons",
                String::new(),
            ),
            ("bingsu list segments", "", "", String::new()),
            ("bingsu list flavors", "", "", String::new()),
            ("bingsu list roles", "", "", String::new()),
            ("bingsu list shorteners", "", "", String::new()),
            ("bingsu list icons", "", "", String::new()),
            ("bingsu reload", "", h, String::new()),
            (
                "bingsu setup",
                "",
                "--yes --plain --no-motion --icons --mode -h --help",
                String::new(),
            ),
        ]
    }

    // 이것을 실패시키는 것: 한 맥락의 후보를 다른 맥락과 맞바꾸는 것(config edit와 config schema의 옵션 목록 맞바꿈),
    // 옵션·하위 명령·피연산자 하나를 빼거나 더하는 것.
    #[test]
    fn each_context_has_its_own_candidates() {
        let nodes = nodes();
        let want = expected_contexts();
        assert_eq!(nodes.len(), want.len());
        for (n, (k, kids, opts, operand)) in nodes.iter().zip(&want) {
            assert_eq!(key(&n.path), *k);
            assert_eq!(
                context_line(n),
                (kids.to_string(), opts.to_string(), operand.clone()),
                "{k}"
            );
        }
    }

    /// The words one `case` arm of the bash script offers (options with their
    /// gated ones, subcommands, operand words).
    fn bash_arm_words(text: &str, key: &str) -> BTreeSet<String> {
        let head = format!("    '{key}')\n");
        let start = text.find(&head).expect("arm") + head.len();
        let arm = &text[start
            ..text[start..]
                .find("      ;;")
                .map(|i| i + start)
                .expect("end")];
        offered(Shell::Bash, arm)
    }

    // 이것을 실패시키는 것: bash 스크립트의 한 맥락(case 팔)이 다른 맥락의 목록을 쓰는 것, 한 팔에서 옵션이나 값을 빼는 것
    // (전체 낱말 집합 검사는 놓친다).
    #[test]
    fn each_bash_arm_offers_only_its_context() {
        let text = render(Shell::Bash);
        for (n, (k, kids, opts, operand)) in nodes().iter().zip(expected_contexts()) {
            let mut want: BTreeSet<String> = BTreeSet::new();
            for part in [kids, opts, operand.as_str()] {
                want.extend(
                    part.split(' ')
                        .filter(|w| !w.is_empty() && *w != "FILE")
                        .map(str::to_owned),
                );
            }
            assert_eq!(bash_arm_words(&text, &key(&n.path)), want, "{k}");
        }
    }

    // 이것을 실패시키는 것: 사용법 줄에서 `--icons`를 `--preview` 안으로 중첩한 표기를 바꾸고 REQUIRES를 그대로 두는 것
    // (표와 사용법 줄이 갈라진다), REQUIRES에서 줄을 빼는 것.
    #[test]
    fn option_order_table_matches_the_usage_line() {
        let usage = super::super::super::usage::find(&["list", "presets"])
            .expect("presets")
            .args;
        assert!(usage.contains("[--preview [--icons "), "{usage}");
        assert_eq!(REQUIRES, [("list", "presets", "--icons", "--preview")]);
        let n = nodes();
        let presets = n
            .iter()
            .find(|n| n.path == ["list", "presets"])
            .expect("node");
        let icons = presets
            .opts
            .iter()
            .find(|o| o.flag == "--icons")
            .expect("icons");
        assert_eq!(icons.needs, Some("--preview"));
        assert!(
            presets
                .opts
                .iter()
                .filter(|o| o.flag != "--icons")
                .all(|o| o.needs.is_none())
        );
    }

    // 이것을 실패시키는 것: 따옴표 없이 셸에 넘기는 낱말에 셸이 풀 문자(공백, `$`, `*`, `;`, 따옴표)를 허용하는 것
    // (word_ok를 항상 true로 하는 것), 낱말 검사를 render에서 빼는 것.
    #[test]
    fn words_given_unquoted_have_no_shell_characters() {
        for bad in [
            "", "a b", "a$b", "a*", "a;b", "a'b", "a\"b", "a`b", "a|b", "a(b", "~x", "a\\b", "a\nb",
        ] {
            assert!(!word_ok(bad), "{bad:?}");
        }
        for good in ["--format", "E201", "a.b", "x/y", "nerd"] {
            assert!(word_ok(good), "{good}");
        }
        for n in nodes() {
            check_words(std::slice::from_ref(&n));
            for k in &n.kids {
                assert!(word_ok(k.0));
            }
        }
        if cfg!(debug_assertions) {
            let bad = Node {
                path: vec!["x"],
                kids: vec![("a b", "")],
                opts: Vec::new(),
                operand: Values::Flag,
            };
            assert!(std::panic::catch_unwind(|| check_words(std::slice::from_ref(&bad))).is_err());
        }
    }

    // 이것을 실패시키는 것: `__complete-v1`이 stdout에 생성기와 다른 바이트를 쓰는 것(주석 한 줄을 덧붙이는 것 포함), 틀린 인자
    // (없음, 둘, 모르는 셸, 대문자)를 받아들이거나 그때 stdout에 쓰는 것, `ENTRY`를 `COMMANDS`에 넣는 것.
    #[test]
    fn the_entry_prints_what_the_generator_makes() {
        let os = |w: &[&str]| w.iter().map(std::ffi::OsString::from).collect::<Vec<_>>();
        for (word, shell) in [
            ("zsh", Shell::Zsh),
            ("bash", Shell::Bash),
            ("fish", Shell::Fish),
        ] {
            assert_eq!(script_for(&os(&[word])), Some(render(shell)), "{word}");
            let mut got = Vec::new();
            let code = entry_to(&os(&[word]), |b| {
                got.extend_from_slice(b);
                true
            });
            assert_eq!(code, std::process::ExitCode::SUCCESS);
            assert_eq!(
                got,
                render(shell).into_bytes(),
                "{word}: exactly the generator's bytes"
            );
        }
        for bad in [&[][..], &["nu"], &["zsh", "bash"], &["ZSH"], &["-h"], &[""]] {
            let mut wrote = false;
            let code = entry_to(&os(bad), |_| {
                wrote = true;
                true
            });
            assert_eq!(code, std::process::ExitCode::from(2), "{bad:?}");
            assert!(!wrote, "{bad:?}: nothing on stdout");
            assert_eq!(script_for(&os(bad)), None, "{bad:?}");
        }
        assert!(
            COMMANDS.iter().all(|c| c.name != ENTRY),
            "the entry is not a user command"
        );
    }

    // 이것을 실패시키는 것: 머리줄이나 꼬리줄을 빼거나 다른 글로 바꾸는 것, 꼬리줄 뒤에 글을 덧붙이는 것(스텁은 마지막 줄을 본다),
    // 스텁이 읽는 줄과 생성기의 줄이 갈라지는 것.
    #[test]
    fn the_script_is_framed_by_the_header_and_the_footer() {
        for shell in SHELLS {
            let text = render(shell);
            assert_eq!(text.lines().next(), Some(HEADER), "{shell:?}");
            assert_eq!(text.lines().last(), Some(FOOTER), "{shell:?}");
            assert!(text.ends_with(&format!("\n{FOOTER}\n")), "{shell:?}");
            assert_eq!(
                text.matches(HEADER).count(),
                2,
                "{shell:?}: header and footer only"
            );
            let stub = String::from_utf8(stub(shell, b"'/x'")).expect("utf8");
            assert!(
                stub.contains(&format!("'{HEADER}'")) && stub.contains(&format!("'{FOOTER}'")),
                "{shell:?}"
            );
        }
    }

    // 이것을 실패시키는 것: 고정한 실행 파일 단어를 UTF-8로 바꿔 넣는 것(`from_utf8_lossy`는 FF를 EF BF BD로 바꾼다), 단어를 한 번 넘게
    // 넣거나 빼는 것.
    #[test]
    fn the_stub_keeps_the_exe_word_bytes() {
        let word: &[u8] = b"'/p/\xff\xfe bin'";
        for shell in SHELLS {
            let text = stub(shell, word);
            let mut call = word.to_vec();
            call.extend_from_slice(format!(" {ENTRY} ").as_bytes());
            assert_eq!(
                text.windows(call.len())
                    .filter(|w| *w == call.as_slice())
                    .count(),
                1,
                "{shell:?}"
            );
            assert!(
                !text.windows(3).any(|w| w == [0xef, 0xbf, 0xbd]),
                "{shell:?}: no replacement character"
            );
        }
    }

    // 이것을 실패시키는 것: 전체 스크립트(맥락별 case 팔, 도우미 함수)를 init 출력에 되돌려 넣는 것, 고정한 경로 대신
    // 이름만 쓰는 것, 항목 이름 뒤에 셸 이름을 빼는 것, 시작 때 항목을 실행하는 것(스텁 밖에서 부르는 줄).
    #[test]
    fn the_stub_is_small_and_names_the_pinned_binary() {
        for (shell, name, helper) in [
            (Shell::Zsh, "zsh", "_bingsu_opts"),
            (Shell::Bash, "bash", "_bingsu_pick"),
            (Shell::Fish, "fish", "__bingsu_arg"),
        ] {
            let text = String::from_utf8(stub(shell, b"'/pin/bin/bingsu'")).expect("utf8");
            assert!(text.len() < 2500, "{shell:?}: {} bytes", text.len());
            assert!(!text.contains(helper), "{shell:?}");
            assert!(!text.contains("case $node in"), "{shell:?}");
            let call = format!("'/pin/bin/bingsu' {ENTRY} {name}");
            assert_eq!(text.matches(&call).count(), 1, "{shell:?}");
            // The only other place the word `bingsu` starts a command is the registration.
            assert_eq!(text.matches(ENTRY).count(), 1, "{shell:?}");
            assert!(
                text.contains("_comp_tried"),
                "{shell:?}: the failure is remembered"
            );
        }
    }
}
