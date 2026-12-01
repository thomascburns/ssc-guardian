# Changelog

What changed in each release of Software Supply Chain Guardian (`ssc-guardian`), for the people
who use it. The newest release comes first.

## 1.0.3 (2026-12-01)

1.0.3 changes only documentation. Its Guardian is 1.0.2's: the package files are the same, and
only the version differs. It brings the documents that changed since 1.0.2 into a release and
onto PyPI's project page, which shows the README of the newest upload.

### Documentation

- The README's Known limits no longer lists the ecosystems Guardian supports today as planned
  work. "Python packages and GitHub Actions only; Homebrew, npm and Cargo come in a later
  release." now opens Scope and platform, and the planned group is headed "Coming in v1.1".
- The README gains "From PyPI" and SECURITY.md gains "A copy from PyPI". From 1.0.2, the release
  workflow uploads each published release's wheel to PyPI, byte for byte, through Trusted
  Publishing; its SHA-256 on PyPI equals the release's `.sha256` file, and the same
  `gh attestation verify` command checks a copy downloaded from PyPI. The repository has carried
  these sections since 2026-12-01, between releases; 1.0.3 is the first release to include them.
- The README's Edge cases say that `check --envs` dates Guardian's own install, from the release
  wheel or from PyPI, by PyPI's upload of that version. For 21 days after each upload, a path
  that covers uv's tool folder reports the install as a `cooldown` violation; after that it
  passes. A version PyPI does not hold, such as 1.0.1 and earlier, still gives an `unknown-age`
  skip.

## 1.0.2 (2026-11-29)

### Fixed

- `check` now works inside Claude Code's sandbox. Claude Code's sandbox proxy drops the end of a
  response body when the server closes the connection
  ([anthropics/claude-code#112309](https://github.com/anthropics/claude-code/issues/112309)).
  Guardian 1.0.1 asked every server to close the connection, so inside the sandbox every feed
  failed: `check` exited 2 with a `feed-failure` skip and the message "not JSON". Guardian 1.0.2
  works around the fault: it asks each server to keep the connection open, and the proxy then
  delivers the whole body.
- Guardian now refuses a response body that a length check shows was cut short: a body shorter
  than its Content-Length, or a chunked body that ends early. It reports
  "`<host>` sent a body cut short: got `<n>` of `<m>` bytes" (or "got `<n>` bytes" for a chunked
  body), and never parses that body as JSON or compares it with a SHA-256. Requests to OSV, PyPI,
  and CISA retry it as they retry a connection failure, within the same 2 retries and 60
  seconds; a GitHub request does not retry.
  If the body is still cut short, the request fails, and Guardian reports what it could not read
  as unknown, not safe. So Guardian now reports its own pip wheel, cut short on the way, as cut
  short, not as a SHA-256 mismatch. Guardian cannot check a body with neither a Content-Length
  nor chunked encoding for a cut; for such a body, the JSON parse or the wheel's SHA-256 check
  stays the only guard, as in 1.0.1.

### Changed

- **For JSON readers:** `format_version` is now "1.1". When `install`, `pin`, or `protect` shows
  a change and writes nothing because no one confirmed it, the report now lists the new in-scope
  skip `awaiting-confirmation`; 1.0.1 listed `check-error` ("the check failed"). Format 1.1 adds
  only that value to the skip `reason` set: no key, other value, or exit code changes, and such a
  run still exits 2. A reader of format 1.0 that treats every in-scope skip as unknown stays
  safe.
- **For JSON readers:** a dry run (a run of `install`, `pin`, or `protect` that shows its change
  and writes nothing) passed every check when it exits 2, has no finding with
  `"level": "violation"`, lists at least one skip with `"in_scope": true`, and has
  `"reason": "awaiting-confirmation"` on every such skip. Run the same command again with
  `--yes`, or answer yes at the terminal, to write the change. Any other in-scope reason beside
  it, such as `check-error`, still means Guardian could not check that part.
- Text output lists the new skip under its own heading, `Awaiting confirmation:`, never under
  `Skipped (unknown, not safe):`. When it is the only in-scope skip, the last line reads
  `exit 2: every check passed; nothing written until confirmed.` in place of
  `exit 2: a check could not finish. Skipped is unknown, not safe.` `acknowledge` and
  `override add` keep `check-error` when someone declines them at the terminal.

### Documentation

- The README, SECURITY.md, CONTRIBUTING.md, and the project site now describe Guardian as a
  reference implementation suitable for development work, not production.
- The README and the project site now open with a drawing of the 2026 supply chain attacks on Trivy,
  litellm, telnyx, lightning, and durabletask, a sourced account of each, what stopped them (a pin
  to a full commit SHA and a 21-day cooldown), answers to two questions about cooldowns, and a link
  to the author's article *Twenty-One Days and a Commit Hash*.
- [reference.md](reference.md) gains "Reading a dry run", and its exit codes, skip reasons, and
  versioning cover `awaiting-confirmation` and format 1.1. The README's exit codes name the new
  skip.
- [agent-instructions.md](agent-instructions.md) tells an agent how to read a dry run whose
  checks passed. It also says that standard output that does not parse as JSON, or whose
  `exit_code` differs from the process exit code, comes from an unfinished run: treat it as
  exit 2.
- The README's and the project site's March 2025 attack example follows its sources: the moved
  `reviewdog/action-setup` tag likely exposed a token, and the attackers then moved the tags of
  `tj-actions/changed-files`. The site and the repository have carried this correction since
  2026-11-24, between releases; 1.0.2 is the first release to include it.

## 1.0.1 (2026-11-19)

### Fixed

- `check --envs` no longer exits 2 when the venv it checks is activated. The venv's own `bin`
  folder on `PATH` is no longer read as a place a base installation is reached from.
- `protect` no longer ends with "every installation … is protected" right after reporting an
  installation it cannot protect, such as a venv made with Apple's Python 3.9. When it writes
  nothing and an installation is still unprotected, it says how many cannot be protected as they
  stand and points at the report.
- A pip that ignores the cooldown on Python older than 3.10 is given a remedy that works there:
  recreate the venv with Python 3.10 or later, or, for a base installation such as Apple's
  Python, use a newer Python for this work. On Python 3.10 or later the remedy reads "upgrade pip
  or leave this installation out of the paths you name", since Guardian has no exclude setting.
- The text report's summary line uses the singular for a count of one: "1 violation, 1 warning,
  1 notice", not "1 violations, 1 warnings, 1 notices".
- An `unknown-age` skip names the package and its version as installed, for example
  `(my-tool 1.0.0)`, so the skip that Guardian's own wheel install gives under a `check --envs`
  path now says which package it is. `install --venv`'s skip for a file PyPI gives no upload time
  names the package and version too.

### Changed

- **For JSON readers:** `check --path <path>`, with both ecosystems in scope, where the path holds
  no Python environment, now gives one `pypi` `check-error` skip at the path, as `check --envs`
  already did; the text report says "no Python environment at or under the named path". It gave two
  generic skips before: one for `pypi` with no place, and one at the path with no ecosystem. So
  `skipped` holds one entry where it held two, and `summary.skipped_in_scope` drops from 2 to 1.
  The exit code is still 2.
- **For JSON readers:** `default-scope` is no longer a skip reason. No command in 1.0.0 emitted
  it, so no output changes. The out-of-scope reasons are now exactly `filtered`, `later-release`,
  `deeper-than-one-level` and `local-install`; every other reason is in scope.
- When `pin`, `protect` or `install` runs without `--yes` and without a terminal, it now shows the
  change it would make before it says the change was not confirmed. Nothing is written, as before.
- After a file Guardian could not use (a refused `.ssc-guardian.toml` or lock file, or a workflow
  it could not read), the repository's skip names that file, `(see <file>)`, in place of a bare
  "the check failed".
- A message already printed on standard error in a `check` run is not printed again, so GitHub's
  hourly rate limit is reported once.
- When the exemption for Guardian's own repository keeps it from blocking as young or
  little-used, one note on standard error says so.
- A `pin` message no longer carries an internal reference code.
- Help text: `install` describes `--venv`, `protect`'s installer argument has a description, and
  `--version` reads "show the version and exit".

### Releases and documentation

- Release tags have three parts from this release on, so 1.0.1 is tagged `v1.0.1-reference`, the
  same version the wheel and `ssc-guardian --version` give. The `v1.0-reference` tag of 1.0.0
  stays as it is.
- New: [reference.md](reference.md), the reference for users: each command and its flags, the
  exit codes, every rule and skip reason, the JSON format with a full example, the field
  grammars, the settings, overrides and the lock file.
- The README is rewritten, with a quick start that shows real output.
- [gate-snippet.md](gate-snippet.md) says where each release gives the wheel's SHA-256 and how to
  check it, and how to keep the commit gate in a versioned hooks folder.
- The test suite is published with the source and runs on every push and pull request;
  CONTRIBUTING.md says how to run it.
- CONTRIBUTING.md's test setup names a Python 3.11 or later for the venv, since `python3` on a
  Mac is Apple's Python 3.9, which the tests cannot use.
- The local-only statement in the README and on the overview site now says what each lookup
  carries, including what pip tells PyPI during `install`; SECURITY.md describes pip's own
  User-Agent.
- CI runs the test suite on Python 3.11, 3.12 and 3.13, the versions the package metadata names.
- The package metadata lists the project's links (source, issues, security policy and this
  changelog), classifiers and keywords.
- New issue form for a question or idea, and a pull-request template that explains why outside
  pull requests cannot be merged here.
- The published documents now say exactly what `check` reads, what `pin` does inside the cooldown,
  when an override ends and what Guardian verifies, and the project site links the release's
  source from its top.

### Added

- A NOTICE file, in the repository and the wheel, names the author for the credit the Apache
  License asks of anyone who reuses the code.

## 1.0.0 (2026-11-16)

The first release, a reference release (not for production), tagged `v1.0-reference`. On macOS
it checks the Python environments you name and a repository's GitHub Actions workflows: it holds
new releases for a cooldown (21 days by default), reports malware and known vulnerabilities from
OSV, GitHub's advisories and PyPI, pins Actions to commits it has verified and records them in a
lock file, writes the installers' own cooldown setting into environments (`protect`), installs
checked packages into a venv (`install`), and records a person's exceptions (`acknowledge` and
`override add`). It uses only Python's standard library, prints text or JSON from the same
findings, and exits 0, 1 or 2.
