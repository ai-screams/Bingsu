# CLAUDE.md

This file guides Claude Code (claude.ai/code) when working in this repository.

## Project overview

**bingsu** is a cross-shell terminal theme and prompt engine for bash, zsh and fish.
One set of OKLCH color tokens drives the prompt, the terminal color scheme and CLI tool configs.
The engine is the "ice"; themes, segments and plugins are "toppings" layered on top.

- **Language**: Rust workspace: product crates `bingsu-core` and `bingsu`; the rest are test, bench and tool crates. Windows is checked in CI; macOS and Linux are first-class.
- **License**: MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`).
- **Stage**: M3a (config, snapshot, refresh helper), M3b (collector process protocol, supervision, publication) and
  M3c (git, path facts, safe reads), M3d (performance and process gates, measured budgets), M4 (zsh integration) and
  M6 (running user-defined commands) are done; M7 is in progress: the first-use commands (`setup`, `list`, `explain`, `doctor`, `help`, `config edit`, `--version`), the eight built-in presets,
  tab completion in zsh, bash and fish (generated from the `--help` table, loaded on the first Tab by the internal entry `__complete-v1`) and JSON and YAML config files are done, and the first release is not made (the workspace version is `0.1.0-rc.3`). Known gaps so far:
  `bingsu explain --timings` is not built, the shell checks of `bingsu doctor` work in zsh only, and a `config.yaml` in the settings folder
  is not read. M5 (bash and fish integration) is deferred until after M7. M4 is closed with open items: the shell time gate runs on Linux only and records its
  verdict without failing the job, some of its runs can end BLOCKED, and the redraw time has no recorded value on Linux or macOS.
  M6 is closed with open items: on macOS the helper's `PATH` folder check takes about 20 ms per round (p50 measured on
  one Mac; first command value only; the prompt does not wait); macOS prompt time is a record-only run on one Mac, not
  a verdict (p50 against M4 0.94–1.00 times in three cases, inside that run's noise of about 6–8%; 32 commands add
  about 0.5–0.7 ms p50, inside noise; six cases have no number (five passed the record-only noise limit; the env
  segment case could not be compared because the M4 build does not know its config key); the macOS method will be
  fixed in the next milestone), and the Linux CI prompt gate gives the verdict.
  `bingsu prompt` renders the built-in default
  theme or the user's TOML config through a snapshot the refresh helper publishes; the helper runs the pinned
  `bingsu-collect` worker under its sandbox for screens that show `dir` or `git`, and the prompt shows the collected git
  status and folder facts from the next prompt on; zsh also prints status notices, keeps the exit status and duration, shortens
  past prompts (transient line), switches the vi mode prompt without calling `bingsu`, and redraws on a width change without
  starting the refresh helper; bash and fish already handle the exit status and duration, but the fixed notices, transient line, vi mode switch and width redraw stay for M5, which comes after M7;
  text, command and env segments are drawn and commands run in the background on Linux and macOS (M6, `docs/config.md`); there is no release. `README.md` lists features as planned until they ship and records working behavior in its Status table.
- **Repository**: `ai-screams/Bingsu`, public.

## Layout

| Path | What |
| -- | -- |
| `crates/bingsu-core` | I/O-free core (no files, processes, clocks, environment, network or threads; the purity gate enforces it): `front` makes prompt decisions, `envelope` parses shell input, `shell_values` fills segments; `config` (merge, check, compile, edit, schema), `template`, `layout`/`render`/`bands`, `snapshot`/`snapshot_codec` (helper to prompt hand-off), `diag*` (`diag_json` and `schema/diag-output-v1.json` for `--format json`, `diag_help` for `bingsu help CODE`), `listing`/`preview`/`decision_text` (`list`, `explain`), `terminal_width`/`terminal_reply` (`doctor` terminal checks), `config/{json,starter}`; status grammar, B1 record encoder, shell words, sanitize, width, icons, color, built-in default theme |
| `crates/bingsu` | CLI: `src/prompt.rs` renders a record from the envelope and the published snapshot (`prompt_read.rs` reads it, `prompt_spawn.rs` starts the refresh helper before the filter unless the shell passed `--redraw`, `prompt_io.rs` writes under the deadline; these and `sandbox.rs` are hash-pinned); `src/commands/` holds `init` (pins the binary path and four roots), `config`/`reload`/`refresh`/`helper` (load, trust, publish), `collector_process`/`collector_supervisor` (spawn, pidfd supervision, deadlines), `collection_store`/`collection_gc` (per-folder responses, reclaim), the first-use commands `setup`, `list` and `explain` (width from `out_width`), `doctor` (with `doctor_evidence` for the shell's facts, `terminal` and `tty` for terminal queries), `help` and `version`, `config edit` (`config_edit`, `editor`, `signal_guard` for the wait on the editor) and `config_yaml`, messages and libc wrappers; `src/sandbox.rs` installs the Linux seccomp filter, with allowed calls in `prompt-syscalls.tsv`; shell scripts are embedded from `src/shell/{zsh,bash,fish}` |
| `crates/bingsu-prompt` | The prompt alone: `src/main.rs` compiles the prompt files of `crates/bingsu/src` through `#[path]` (one exact shape per platform, `core-cfg-check --prompt-main`), so the binary links no other command; init writes its path into the hooks when it sits beside `bingsu` with the same build and role, otherwise the hooks call `bingsu prompt`; the hook's `--helper-exe=` word names the refresh helper |
| `crates/bingsu-core-tests` | Property and byte-golden tests of core, kept out of core's dependency graph |
| `crates/bingsu-core-bench` | Callgrind instruction-count benches (gungraun) for CI job `icount` |
| `crates/bingsu-golden` | Prints render output for fixed inputs; native (its test) and wasm32-wasip1 (CI) must equal `tests/golden/render/render.tsv` byte for byte; regenerate with `cargo run -q -p bingsu-golden --release > tests/golden/render/render.tsv` and review the diff |
| `crates/bingsu-collect` | Collector worker binary pinned by `init`: startup limits, then on Linux Landlock and seccomp (`collector-syscalls.tsv`), then one request/response exchange with the helper; the product and bench dependency graphs are pinned in `dependencies.allowlist.tsv` (`scripts/check_collector_dependencies.py`) |
| `crates/bingsu-bench` | M1 measurement code |
| `tests/golden/record` | Reader golden vectors run in each shell (`run.py`, `run-all.sh`) |
| `tests/shell` | PTY tests (`pty_session.py`) and screen tests (`screen_session.py`, a terminal model), a pinned oh-my-zsh run, minimum-shell containers, X-01 probes; `test_collector_security.py` maps the collector security rows (`tests/collector-acceptance.tsv`) to tests |
| `tests/hostile` | Hostile-value matrix shared by core, golden and PTY tests |
| `scripts/`, `tools/core-cfg-check` | Purity, prompt-forbid and diagnostic-code gates; `scripts/pin_tcb.py` re-pins TCB hashes |
| `tools/fsbudget`, `tools/gen-ucd-tables` | strace filesystem budget check; generator for `src/ucd.rs` |

## Collaboration rules (MUST FOLLOW)

- **Every change goes through a pull request.** Never commit to `main` directly.
  A ruleset on `main` requires a pull request, squash merges and the CI checks, and blocks force-pushes and deletion.
  A local `pre-push` hook also refuses pushes to `main`.
- **Ask before anything outward-facing.** Pushing a branch, creating a pull request and merging each need an explicit go-ahead
  for that specific item. "Fix this" or "finish it" does not authorize a push, a PR or a merge.
- **Squash merge only.** The PR title becomes the commit on `main`, so it must follow Conventional Commits.
- Assign PRs and issues to the user (`gh pr create --assignee @me`). Do not add reviewers unless asked.
- Titles of PRs, issues and commits are in English: `type(scope): summary`, imperative, no trailing period.
- No session links, attribution trailers or internal tool names in commits, PR bodies or committed docs.
  Write what changed and why, not who or what pointed it out.

## Branches and commits

- Branch: `<type>/<issue>-<summary>` or `<type>/<summary>`, kebab-case. `type` matches the main commit type.
- Types: `feat` `fix` `perf` `refactor` `docs` `test` `build` `ci` `chore` `revert`; `chore(deps)` for dependency updates.
- One topic per PR. Do not mix setup, docs and features.

## Commands

```bash
cargo build
cargo test --workspace --all-features            # schema test: BINGSU_SCHEMA_PY=<venv python with scripts/schema-requirements.txt>
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
scripts/check-core-purity.sh                       # core purity + CLI prompt-path forbid gate
cargo check -p bingsu --target x86_64-unknown-linux-musl   # CI builds musl; libc APIs differ (getentropy is not there)
tests/golden/record/run-all.sh                     # record golden vectors; SHELLS="bash zsh fish", BINGSU_PY=<python>
BINGSU_TEST_SHELLS="zsh fish bash" python -m pytest tests/shell tests/golden/record/test_overrides.py tests/golden/record/test_mixed_versions.py -q -rf -p no:cacheprovider
```

Shell tests (`tests/shell`):
- The minimum-shell images have no cargo or cc: a pytest under `tests/shell` must not build. Generate fixtures on the host before docker (see `BINGSU_SHAPE_ONLY_FIXTURE` in `shell.yml`); tests needing a glibc test binary run in the `filter-calls` gnu debug job.
- `tests/hostile/classes.tsv` is the one source for core, golden and PTY hostile-value tests; add a row, not a per-shell case.
- NUL outcomes per shell, version and locale live in `tests/golden/record/nul_expected.tsv` (first match wins; `*` rows generalise beyond what was observed).
- Minimum shells (bash 5.1, zsh 5.8, fish 3.6) run in `tests/shell/containers/*.Dockerfile`; in a container run tests as root with a root-owned copy of the binary and `--basetemp` outside `/tmp`, because init warns about a folder above the binary that another user can change.
- Blocked-mount tests (`blocked_mount.py`): resolve every path under the mount before stopping its daemon; a later `realpath` or `stat` through it hangs.
- `BINGSU_RECORD_OBSERVATIONS=1` prints `OBSERVE` lines only for unpinned cells; pinned cells still assert.
- The strace test (Linux) allows only loader/library paths, `/proc/self/maps`, the binary and the four pinned roots; a new distro path needs a reason before it joins the list.

Changelog (git-cliff, config in `cliff.toml`):

```bash
git cliff --unreleased --prepend CHANGELOG.md
git cliff --tag vX.Y.Z -o CHANGELOG.md
```

## CI

| Workflow | Jobs | Notes |
| -- | -- | -- |
| `ci.yml` | Detect project, Lint workflows (actionlint), Lint (rustfmt, clippy, musl check), Test on ubuntu, macos, windows, Core purity gate, Core wasm32 build (also runs the render golden under wasmtime as wasm32-wasip1), Unicode tables (`ucd`), Core instruction counts (`icount`, PRs only), Filesystem budget (strace), Prompt time and size gate (`prompt-gate`, PRs only: fails on FAIL, warns on BLOCKED; stripped size caps of 2,500,000 B for the prompt and collector together and 7,000,000 B for the three shipped files, `GATE_SIZE_CAP_BYTES` and `GATE_INSTALLED_CAP_BYTES` in `ci.yml`, judged by `bench/size_gate.py`), Shell time gate (`shell-time-gate`, PRs only, zsh on the runner and in the min-u22 image: compares the zsh hook cost of base and candidate with a stand-in binary; the verdict is recorded and never fails the job) | Rust jobs run only when `Cargo.toml` exists (detect job) |
| `shell.yml` | Golden vectors and PTY tests in the min-u22, min-d12 and cur-d13 containers and on macOS Homebrew, one job per shell; Prompt filter calls (Linux x86_64, GNU and musl, debug and release) | `workflow_dispatch` input `record_observations` prints unpinned cells; a split job keeps the required check on its bare name (`Shell PTY (cur-d13)`), and `test_gate_acceptance.py` pins the cells and where shell-independent files run |
| `release.yml` | Tag and commit (meta), Build (three targets), Sign and notarize (macOS), Package, Verify (five cells), Attest and draft the release | A `v*` tag builds the archives and `SHA256SUMS` and leaves a draft release; `workflow_dispatch` and pull requests that touch the workflow run the dry run (no signing, attestation or release). Decisions live in `scripts/release_tool.py`, tested by `scripts/test_release_tool.py` (CI job fsbudget). Only `sign-macos` and `publish` use environment `release`; the tagged commit must be on main with every required check passed |
| `security.yml` | Secret scan (gitleaks), Dependency advisories (cargo-audit) | gitleaks scans full history; weekly cron; cargo-audit needs `Cargo.lock` |
| `dependabot.yml` | github-actions and cargo, weekly | |

- Pin every action to a full commit SHA with a version comment. Dependabot updates both.
- Downloaded tool binaries (actionlint, gitleaks, wasmtime) are pinned by version and verified with `sha256sum --check`.
  Dependabot does not track them; bump the version variables by hand.
- The Rust toolchain is pinned through the `toolchain:` input of `dtolnay/rust-toolchain` (1.100.1; MSRV 1.95.0, `ICOUNT_RUST`
  and the fuzz nightly keep their own pins). Dependabot does not raise it; move it in its own PR once everything passes on the new release.
- gitleaks runs as the CLI, not `gitleaks-action`, because the action needs a license key for organization repositories.
- Keep `permissions: contents: read` and `persist-credentials: false` unless a job truly needs more.
- `icount` measures the base tip (`HEAD^1` of the PR merge commit) and the merge result in one job and fails when
  instructions grow past `crates/bingsu-core-bench/limits.txt` (`ir=1%`); raise it in the same PR with the reason.
  Callgrind runs only on Linux; locally check `cargo build -p bingsu-core-bench --benches`.
  It benches two packages: `bingsu-core-bench` and `bingsu-collector-fuzz` (`fuzz/collector/benches/`, collector parsing compiled under
  `cfg(collector_fuzz)` as a separate copy, for regression comparison only); a package missing from either loop fails the job.
- Each bench group is its own bench target (`benches/<group>.rs`, `harness = false`), because benches in one binary
  changed each other's inlining and counts. CI runs every bench target of the package; a target new since the base tip records only.
  Put the measured work in an `#[inline(never)]` helper: inlined into the bench wrapper, Callgrind on aarch64 undercounts it.
- gungraun: keep `main!` at top level (inside `fn main` it measures nothing and exits 0), and keep `[profile.bench]`
  `strip = false` (a stripped bench counts 0 instructions). The runner version must equal the locked library version.

## Design rules

Anything visible must line up. Before changing a segment, a generator or a style:

1. Colors come from role tokens; never hard-code a color.
2. Contrast: text at least 4.5:1, non-text marks at least 3:1. Color is never the only signal.
3. Width is counted in terminal cells. Separators are exactly one cell; right-aligned content ends on the last cell.
   Watch East Asian ambiguous-width characters and Nerd Font glyph widths.
4. Every Nerd Font icon has Unicode and ASCII fallbacks.
5. The prompt never blocks: slow work (git status, plugins) gets a time budget and runs in the background.

## Verifying changes

- For each new test or condition, make it fail once with a deliberate mutation before trusting it.
- For claims like "none", "all" or "always" in PR bodies or docs, have the search command that proves it.
- Run actionlint on workflow changes and gitleaks on the working tree before pushing.
- The core purity gate rejects `static` items and every `cfg` except `test`: build tables with `const fn` into `const` items and keep reference implementations under `#[cfg(test)]`. Core tests also run in release, so a test cannot rely on an overflow panic.
- Tests that read repository sources and edit them as text normalize `\r\n` to `\n` first; Windows checkouts are CRLF.
- Changing a hash-pinned prompt file (TCB): review it as a security change, then `scripts/pin_tcb.py --write`.
- Gate bypass shapes live in `tools/core-cfg-check/tests/fixtures/bypass/` and run through the real gates via `scripts/test_gate_bypass.py`; add a fixture per new rule.
- Python test dependencies are hash-pinned (`pip install --require-hashes --only-binary=:all: -r …`); regenerate with `uv pip compile --universal --generate-hashes`.

## Internal notes

`.docs/` holds internal design notes, decision records and research. It is gitignored. **Never commit it**
and never link to it from committed files.
