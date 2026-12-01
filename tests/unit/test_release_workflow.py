# Copyright 2026 Thomas C. Burns
# SPDX-License-Identifier: Apache-2.0
"""The release workflow keeps its safety properties (plan §5 "Release workflow"; part 3 of #12).

``.github/workflows/release.yml`` is read with Guardian's own YAML reader
(``ssc_guardian.yaml_subset``), which keeps every value as text and ``on`` as the key ``on``; the
pin comments, which a reader drops, are read from the plain text. Each property is a function
that returns the problems it finds, so the real file must give none and a planted copy must give
at least one. A planted copy is the real file with one exact substitution, made only after the
test has checked that the text it replaces is there exactly once, so a negative case can never
pass because the file moved on.

The properties: every ``uses:`` is pinned to a full commit SHA with its version in a comment,
the pins are the reviewed ones and checkout and setup-python reuse tests.yml's; the build tool comes
only from ``requirements-release.txt``, from wheels, with ``--require-hashes`` and builds without
isolation; the top level reads only and each write scope sits only in the job that needs it; no
pull-request or branch-push trigger, only the one tag pattern ``v*-reference``, the public
repository runs only on a pushed tag and the development repository only on a manual run (job
conditions are compared whole, so a condition that ORs a safeguard away fails); no ``${{ }}``
expression inside a ``run:`` script; the attestation runs only in the public repository and the
public draft waits for it; the release is created as a draft with the wheel and its SHA-256
attached and is never changed afterwards, also not through GraphQL; the version step, run under
bash, refuses a release tag whose wheel version differs. The integrity steps (#231): every
checkout takes only ``persist-credentials: false`` (no ``ref``); the record step, run under
bash, hashes exactly one wheel; the attest and release jobs each run ``sha256sum -c`` on the
downloaded wheel before they use it; the attested subject is the wheel. A release tag has three
parts, ``v<major>.<minor>.<patch>-reference`` (#327): the tag step refuses a two-part tag such as
``v1.1-reference`` and the version step no longer pads one. The checked-in ``pyproject.toml``
version passes both steps under its own three-part tag (#294); a checked-in release candidate
(``1.0.2rc1``) builds instead under its rehearsal tag (``v1.0.2-rc1-reference``), which passes the
tag step outside the public repository, is refused in it, and passes the version step, which
does not compare a rehearsal's version. Any other pre-release (``a<n>``, ``b<n>``, ``.dev<n>``) has
no tag form and is a problem. The pre-release rule is ``tests/unit/test_release_docs.py``'s. The release
notes stay true once the release is published (#309): they name the commit, the wheel and its
SHA-256, point at SECURITY.md and end with a ``Known issues:`` line, with no draft-only wording
and no link to the development repository. The PyPI upload (#299) runs only in the public
repository, on a published release or a manual run: ``pypi-verify``, with no environment and no
OIDC token, checks the tag, verifies the attestation, the release and its wheel, and passes the
wheel on; ``pypi`` alone holds the ``pypi`` environment and the OIDC token, checks the wheel
against the verified SHA-256 and uploads it with the pinned uploader image, ``password`` given as
the empty string that selects Trusted Publishing. No network;
nothing is written outside ``tmp_path``.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from ssc_guardian.yaml_subset import parse, to_python
from tests.unit.test_release_docs import is_prerelease, rehearsal_tag

# doc_content: the notes checks name SECURITY.md, so a docs-only commit reruns this module (#181).
pytestmark = [pytest.mark.unit, pytest.mark.doc_content]

REPO = Path(__file__).resolve().parents[2]
RELEASE = REPO / ".github" / "workflows" / "release.yml"
TESTS_WORKFLOW = REPO / ".github" / "workflows" / "tests.yml"
REQUIREMENTS = REPO / "requirements-release.txt"
PYPROJECT = REPO / "pyproject.toml"
PUBLIC_REPOSITORY = "thomascburns/ssc-guardian"
# Another repository of the same owner, whose name starts with the public one's, stands in for any
# repository but the public one, so a prefix or glob comparison is still caught. This file holds no
# form of the development repository's name; the checks that need it run in that repository (#325).
OTHER_REPOSITORY = "thomascburns/ssc-guardian-fork"

IMAGE_REF = re.compile(r"^docker://[a-z0-9.-]+(?:/[a-z0-9._-]+)+@sha256:[0-9a-f]{64}$")
SHA_REF = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^@\s]+)?@[0-9a-f]{40}$")
USES_LINE = re.compile(r"^\s*(?:-\s+)?uses:\s*(?P<ref>\S+)(?P<rest>.*)$")
VERSION_COMMENT = re.compile(r"^\s+#\s+(?P<version>v\d+(?:\.\d+){0,2})\s*$")
REQUIREMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9.+!-]+$")
HASH_OPTION = re.compile(r"^--hash=sha256:[0-9a-f]{64}$")

# The reviewed pins (commit SHA, release). A new pin is a release at least 21 days old, named
# with its date in the commit message that adds it; checkout and setup-python reuse tests.yml's.
EXPECTED_PINS: dict[str, tuple[str, str]] = {
    "actions/checkout": ("3d3c42e5aac5ba805825da76410c181273ba90b1", "v7.0.1"),
    "actions/setup-python": ("5fda3b95a4ea91299a34e894583c3862153e4b97", "v7.0.0"),
    "actions/upload-artifact": ("cf430e030ddbb5b0abf93d22962f4752f3646cd9", "v7.0.2"),
    "actions/download-artifact": ("9000827ccba6bdab643e8b6fd33ac0654aef8333", "v8.0.2"),
    "actions/attest": ("1e69f48acb82d1966a394da916b4c1698aa569d6", "v4.2.2"),
    # Not an Action pin: pypa/gh-action-pypi-publish's own image, the one its v1.14.3 commit
    # 7245906fb61fa33a13554f9d5fb856fe61758086 runs, pinned by digest (owner's ruling of 2026-11-30, #299).
    "docker://ghcr.io/pypa/gh-action-pypi-publish": (
        "sha256:411241df99067c98b6d08fd8e26d14e86740a22460599c2af571e6dc26e27ffc",
        "v1.14.3",
    ),
}
REUSED_FROM_CI = ("actions/checkout", "actions/setup-python")

# The job conditions, compared whole: a substring test would accept a condition that ORs the
# safeguard away. build: the public repository releases only from a pushed tag (so the wheel is
# built from the tagged commit) and the development repository only from a manual rehearsal.
# attest: the public repository only. release: the build succeeded and, in the public repository,
# so did the attestation.
BUILD_CONDITION = (
    f"(github.event_name == 'push' && github.repository == '{PUBLIC_REPOSITORY}')"
    f" || (github.event_name == 'workflow_dispatch' && github.repository != '{PUBLIC_REPOSITORY}')"
)
ATTEST_CONDITION = f"github.repository == '{PUBLIC_REPOSITORY}'"
RELEASE_CONDITION = (
    "!cancelled() && needs.build.result == 'success' && (needs.attest.result == 'success'"
    f" || (needs.attest.result == 'skipped' && github.repository != '{PUBLIC_REPOSITORY}'))"
)
VERSION_STEP = "Check the wheel version against the tag"
RECORD_STEP = "Record the wheel's SHA-256"
TAG_PATTERN = "v*-reference"
WHEEL_GLOB = "ssc_guardian-*-py3-none-any.whl"
HASH_CHECK = f"sha256sum -c {WHEEL_GLOB}.sha256"
CHECKOUT_WITH = {"persist-credentials": "false"}

# PyPI (#299): two jobs, public repository only, on a published release or a manual run, never on
# the tag push; compared whole, like the conditions above. pypi-verify makes every refusal with no
# environment and no OIDC token; pypi alone holds the environment and the OIDC token, and uploads
# with the uploader's image, every input given (the action's defaults do not apply to its image).
PYPI_CONDITION = (
    f"github.repository == '{PUBLIC_REPOSITORY}'"
    " && (github.event_name == 'release' || github.event_name == 'workflow_dispatch')"
)
PYPI_VERIFY, PYPI = "pypi-verify", "pypi"
PYPI_PERMISSIONS = {
    PYPI_VERIFY: {"contents": "read", "attestations": "read"},
    PYPI: {"contents": "read", "id-token": "write"},
}
UPLOADER = "docker://ghcr.io/pypa/gh-action-pypi-publish"
UPLOADER_WITH = {
    "user": "__token__",
    "password": "",
    "repository-url": "https://upload.pypi.org/legacy/",
    "packages-dir": "pypi-dist",
    "verify-metadata": "true",
    "skip-existing": "false",
    "verbose": "true",
    "print-hash": "true",
    "attestations": "true",
}
RELEASE_TRIGGER = {"types": ["published"]}
CONCURRENCY = {
    "group": f"${{{{ github.repository == '{PUBLIC_REPOSITORY}'"
    " && github.event_name != 'push' && 'pypi' || 'release' }}",
    "cancel-in-progress": "false",
}
VERIFY_STEP = "Verify the release's wheel"
PYPI_CHECK_STEP = "Check the wheel against the verified SHA-256"
PYPI_TAG_TEST = '[[ ! "$RELEASE_TAG" =~ ^v[0-9]+\\.[0-9]+\\.[0-9]+-reference$ ]]'
# The flags SECURITY.md gives users, so the attestation is this workflow's, for this tag, made on
# GitHub's runners.
ATTESTATION_VERIFY = (
    'gh attestation verify "$assets/$wheel" --repo thomascburns/ssc-guardian'
    " --signer-workflow thomascburns/ssc-guardian/.github/workflows/release.yml"
    ' --source-ref "refs/tags/$RELEASE_TAG" --deny-self-hosted-runners'
)
RELEASE_VERIFY = ('gh release verify "$RELEASE_TAG"', 'gh release verify-asset "$RELEASE_TAG" "$assets/$wheel"')


@dataclass(frozen=True)
class Workflow:
    text: str
    doc: dict[str, Any]


def read_workflow(text: str, source: str) -> Workflow:
    doc = to_python(parse(text, source))
    assert isinstance(doc, dict), f"{source}: not a mapping"
    return Workflow(text, doc)


def _jobs(wf: Workflow) -> dict[str, dict[str, Any]]:
    jobs = wf.doc.get("jobs")
    assert isinstance(jobs, dict), "workflow has no jobs mapping"
    return jobs


def _steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    steps = job.get("steps") or []
    assert isinstance(steps, list)
    return steps


def _uses(job: dict[str, Any]) -> list[str]:
    refs = [job["uses"]] if "uses" in job else []
    return refs + [step["uses"] for step in _steps(job) if "uses" in step]


def _run_lines(job: dict[str, Any]) -> list[str]:
    """The job's ``run:`` scripts as logical lines (backslash continuations joined)."""
    lines: list[str] = []
    for step in _steps(job):
        run = step.get("run")
        if isinstance(run, str):
            lines += [line.strip() for line in run.replace("\\\n", " ").splitlines() if line.strip()]
    return lines


def _action(ref: str) -> str:
    if ref.startswith("docker://"):
        return ref.split("@", 1)[0]
    return "/".join(ref.split("@", 1)[0].split("/")[:2])


def _condition(job: dict[str, Any]) -> str:
    raw = str(job.get("if", "")).strip()
    if raw.startswith("${{") and raw.endswith("}}"):
        raw = raw[3:-2].strip()
    return raw


def _attest_jobs(wf: Workflow) -> dict[str, dict[str, Any]]:
    return {n: j for n, j in _jobs(wf).items() if any(_action(r) == "actions/attest" for r in _uses(j))}


def _upload_jobs(wf: Workflow) -> dict[str, dict[str, Any]]:
    return {n: j for n, j in _jobs(wf).items() if any(_action(r) == UPLOADER for r in _uses(j))}


def _release_jobs(wf: Workflow) -> dict[str, dict[str, Any]]:
    return {n: j for n, j in _jobs(wf).items() if any("gh release create" in line for line in _run_lines(j))}


# --- the checks ----------------------------------------------------------------


def unpinned_uses(wf: Workflow) -> list[str]:
    """Every ``uses:`` that is not ``owner/repo@<40-hex commit SHA>`` or a Docker image by digest."""
    return [
        f"{name}: {ref}"
        for name, job in _jobs(wf).items()
        for ref in _uses(job)
        if not SHA_REF.match(ref) and not IMAGE_REF.match(ref)
    ]


def pin_comment_problems(wf: Workflow) -> list[str]:
    """Each ``uses:`` line names a reviewed pin and ends with that pin's version as a comment."""
    problems: list[str] = []
    for number, line in enumerate(wf.text.splitlines(), 1):
        m = USES_LINE.match(line)
        if m is None:
            continue
        ref, rest = m.group("ref"), m.group("rest")
        expected = EXPECTED_PINS.get(_action(ref))
        if expected is None:
            problems.append(f"line {number}: {ref} is not a reviewed pin")
            continue
        sha, version = expected
        if ref.split("@", 1)[-1] != sha:
            problems.append(f"line {number}: {ref} is not the reviewed commit {sha}")
        comment = VERSION_COMMENT.match(rest)
        if comment is None or comment.group("version") != version:
            problems.append(f"line {number}: {ref} lacks the version comment '# {version}'")
    return problems


def pin_reuse_problems(wf: Workflow, source: Workflow, source_name: str = "tests.yml") -> list[str]:
    """checkout and setup-python use exactly the commits the workflow *source* uses."""
    source_refs = {ref for job in _jobs(source).values() for ref in _uses(job)}
    return [
        f"{name}: {ref} is not {source_name}'s pin"
        for name, job in _jobs(wf).items()
        for ref in _uses(job)
        if _action(ref) in REUSED_FROM_CI and ref not in source_refs
    ]


def build_tool_problems(wf: Workflow) -> list[str]:
    """The build tool is installed only from requirements-release.txt, from wheels, with
    --require-hashes, and the build runs without isolation (an isolated build, or pip building a
    source distribution, would fetch an unpinned backend). Nothing else builds or fetches packages."""
    problems: list[str] = []
    lines = [line for job in _jobs(wf).values() for line in _run_lines(job)]
    installs = [line for line in lines if re.search(r"\bpip\s+install\b", line)]
    builds = [line for line in lines if re.search(r"-m\s+build\b", line)]
    if not installs:
        problems.append("no pip install of the build tool")
    if not builds:
        problems.append("no build step")
    for line in installs:
        if "--require-hashes" not in line.split():
            problems.append(f"pip install without --require-hashes: {line}")
        if "-r requirements-release.txt" not in line:
            problems.append(f"pip install not from requirements-release.txt: {line}")
        if "--only-binary :all:" not in line:
            problems.append(f"pip install may build a source distribution (no --only-binary :all:): {line}")
    problems += [f"build with isolation: {line}" for line in builds if "--no-isolation" not in line.split()]
    for line in lines:
        if re.search(
            r"\b(?:uv\s+(?:pip\s+install|add|tool\s+install|build)|pipx\s+install|pip\s+(?:wheel|download))\b", line
        ):
            problems.append(f"installer outside the locked route: {line}")
    return problems


def requirement_problems(text: str) -> list[str]:
    """Every requirement is pinned with == and carries SHA-256 hashes; build and setuptools are there."""
    problems: list[str] = []
    names: set[str] = set()
    for line in text.replace("\\\n", " ").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        spec, *options = stripped.split()
        if not REQUIREMENT.match(spec):
            problems.append(f"not pinned with ==: {spec}")
            continue
        names.add(spec.split("==", 1)[0].lower())
        hashes = [opt for opt in options if HASH_OPTION.match(opt)]
        if not hashes or len(hashes) != len(options):
            problems.append(f"{spec}: every option must be --hash=sha256:<64 hex>, and one at least")
    problems += [f"{name} is not locked" for name in ("build", "setuptools") if name not in names]
    return problems


WRITE_NEEDS: dict[str, tuple[str, Callable[[str, Workflow], bool]]] = {
    "contents": ("creates the release", lambda name, wf: name in _release_jobs(wf)),
    "id-token": ("attests or uploads to PyPI", lambda name, wf: name in _attest_jobs(wf) or name in _upload_jobs(wf)),
    "attestations": ("attests", lambda name, wf: name in _attest_jobs(wf)),
}


def permission_problems(wf: Workflow) -> list[str]:
    """The top level reads only; every job declares its permissions; a write scope sits only in
    the job that needs it."""
    problems: list[str] = []
    if wf.doc.get("permissions") != {"contents": "read"}:
        problems.append(f"top-level permissions are {wf.doc.get('permissions')!r}, not contents: read")
    for name, job in _jobs(wf).items():
        perms = job.get("permissions")
        if not isinstance(perms, dict):
            problems.append(f"{name}: permissions {perms!r} are not an explicit per-scope mapping")
            continue
        for scope, level in perms.items():
            if level in ("read", "none"):
                continue
            need = WRITE_NEEDS.get(scope)
            if level != "write" or need is None:
                problems.append(f"{name}: {scope}: {level} is never needed")
            elif not need[1](name, wf):
                problems.append(f"{name}: {scope}: write in a job that never {need[0]}")
    return problems


def trigger_problems(wf: Workflow) -> list[str]:
    """Only a pushed tag, a published release and a manual run start it: no pull request of any
    kind, no branch push, no other release activity (a draft's). The build job, which every other
    job but the two PyPI jobs needs, runs on a pushed tag only in the public repository and on a
    manual run only in the development repository; the PyPI jobs run only in the public repository,
    on a published release or a manual run, never on the tag push (#299)."""
    on = wf.doc.get("on")
    if not isinstance(on, dict):
        return [f"triggers {on!r} are not a mapping of push, release and workflow_dispatch"]
    problems = [f"trigger {key} is not allowed" for key in on if key not in ("push", "release", "workflow_dispatch")]
    if "release" in on and on["release"] != RELEASE_TRIGGER:
        problems.append(f"release trigger {on['release']!r} is not {RELEASE_TRIGGER!r}")
    push = on.get("push")
    if push is not None and (not isinstance(push, dict) or set(push) != {"tags"}):
        problems.append(f"push trigger {push!r} is not tags only")
    elif isinstance(push, dict) and push.get("tags") != [TAG_PATTERN]:
        problems.append(f"push tags {push.get('tags')!r} are not the one tag pattern {TAG_PATTERN!r}")
    build = _jobs(wf).get("build")
    if build is None or _condition(build) != BUILD_CONDITION:
        found = "no build job" if build is None else repr(_condition(build) or "always")
        problems.append(f"build: runs when {found}, not when {BUILD_CONDITION!r}")
    for name, job in _jobs(wf).items():
        needs = job.get("needs") or []
        if name in (PYPI_VERIFY, PYPI):
            if _condition(job) != PYPI_CONDITION:
                problems.append(f"{name}: runs when {_condition(job) or 'always'!r}, not when {PYPI_CONDITION!r}")
        elif name != "build" and "build" not in ([needs] if isinstance(needs, str) else needs):
            problems.append(f"{name}: does not need build, so the build job's condition does not gate it")
    return problems


def expressions_in_run(wf: Workflow) -> list[str]:
    """No ``${{ }}`` expression inside a run: script; values reach the shell through env."""
    return [
        f"{name}: step {index}: ${{{{ }}}} inside run"
        for name, job in _jobs(wf).items()
        for index, step in enumerate(_steps(job), 1)
        if "${{" in str(step.get("run", ""))
    ]


def attestation_problems(wf: Workflow) -> list[str]:
    """The attestation job runs only in the public repository, and every draft-creating job waits
    for it there; only the development repository, where it is skipped, drafts without it."""
    attest = _attest_jobs(wf)
    if not attest:
        return ["no attestation step"]
    problems = [
        f"{name}: runs when {_condition(job) or 'always'!r}, not only when {ATTEST_CONDITION}"
        for name, job in attest.items()
        if _condition(job) != ATTEST_CONDITION
    ]
    for name, job in attest.items():
        problems += [f"{name}: step {i} has its own if" for i, step in enumerate(_steps(job), 1) if "if" in step]
    if set(attest) != {"attest"}:
        problems.append(f"the attestation must run in the one job named attest, not {sorted(attest)}")
    for name, job in _release_jobs(wf).items():
        needs = job.get("needs") or []
        needs = [needs] if isinstance(needs, str) else needs
        if "attest" not in needs:
            problems.append(f"{name}: does not wait for attest")
        if _condition(job) != RELEASE_CONDITION:
            problems.append(
                f"{name}: drafts when {_condition(job) or 'always'!r}, not only after a successful build"
                f" and, in the public repository, a successful attestation ({RELEASE_CONDITION!r})"
            )
    return problems


def draft_problems(wf: Workflow) -> list[str]:
    """The release is created as a draft with the wheel and its SHA-256 attached at creation
    (fact 16); the workflow never publishes, edits or adds files to a release."""
    problems: list[str] = []
    lines = [line for job in _jobs(wf).values() for line in _run_lines(job)]
    creates = [line for line in lines if "gh release create" in line]
    if not creates:
        problems.append("no gh release create")
    for line in creates:
        tokens = line.split()
        if "--draft" not in tokens or any(t.startswith("--draft=") for t in tokens):
            problems.append(f"release not created as a draft: {line}")
        # Positional arguments after `create`: the tag, then the files; a file and the same name
        # with .sha256 must both be there.
        after = tokens[tokens.index("create") + 1 :]
        positional = [
            t.strip("\"'") for t in after[: next((i for i, t in enumerate(after) if t.startswith("-")), None)]
        ]
        files = positional[1:]
        if not any(f"{name}.sha256" in files for name in files):
            problems.append(f"wheel and SHA-256 not attached at creation: {line}")
    problems += [
        f"changes a release after creation: {line}"
        for line in lines
        if re.search(r"gh release (?:edit|upload|delete)\b", line)
        or re.search(r"\bdraft=", line)
        or re.search(r"\bgh\s+api\b.*\breleases\b", line)
        # GitHub's GraphQL API changes a release through mutations such as updateRelease.
        or re.search(r"\bgh\s+api\b.*\bgraphql\b", line)
        or re.search(r"\b(?:create|update|delete)Release(?:Asset)?\b", line, re.IGNORECASE)
    ]
    return problems


# The release notes (#309). Publishing keeps them, so they must read true on the published release;
# a link to the development repository would be built on a rehearsal, where GH_REPO is that one.
NOTES_ARG = re.compile(r"--notes(?![\w-])(?:=|\s+)(\"(?:[^\"\\]|\\.)*\"|'[^']*'|[^\s\"']+)")
# Every way gh takes notes; gh keeps the last one given, so the notes must be given exactly once.
# --generate-notes counts too: on a rehearsal it would list the development repository's pull requests.
NOTES_FLAGS = re.compile(r"(?<![\w-])(?:--notes(?:-file|-from-tag|-start-tag)?|--generate-notes|-n|-F)(?![\w-])")
NOTES_VAR = re.compile(r"\"\$(?:\{(\w+)\}|(\w+))\"")
SHELL_VAR = re.compile(r"(?<!\\)\$(?:\{(\w+)\}|(\w+))")
COMMAND_SUBSTITUTION = re.compile(r"\$\([^)]*\)")
URL = re.compile(r"https?://[^\s)\"'>\]]+")
PUBLIC_LINK = f"https://github.com/{PUBLIC_REPOSITORY}/blob/$RELEASE_TAG/"
NOTES_FORBIDDEN: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"before publishing", re.IGNORECASE), "draft-only wording, false once published"),
    (re.compile(r"draft built", re.IGNORECASE), "draft-only wording, false once published"),
    (re.compile(r"\$\{?GITHUB_REPOSITORY\b"), "names the development repository on a rehearsal"),
    (re.compile(r"\$\{?GH_REPO\b"), "names the development repository on a rehearsal"),
)


def _shell_word(token: str) -> str:
    """The text of one quoted shell word; only \\" is unescaped, so an escaped \\$ stays literal."""
    if len(token) >= 2 and token[0] == token[-1] and token[0] in "\"'":
        inner = token[1:-1]
        return inner.replace('\\"', '"') if token[0] == '"' else inner
    return token


def _assignments(script: str, name: str, end: int) -> list[str]:
    """The values assigned to shell variable *name* before offset *end*: a whole ``"$(...)"``
    (whose command may hold quotes of its own), a quoted word, or a bare word. An append
    (``name+=``), an ``export``/``declare``/``local``/``readonly`` assignment and a ``printf -v
    name`` each count too, so a second write to the notes is never missed."""
    value = r"(\"\$\([^)]*\)\"|\"(?:[^\"\\]|\\.)*\"|'[^']*'|\S*)"
    prefix = r"(?:(?:export|declare|local|readonly)(?:[ \t]+-\w+)*[ \t]+)?"
    pattern = re.compile(rf"^[ \t]*{prefix}{re.escape(name)}\+?={value}", re.MULTILINE)
    printf_v = re.compile(rf"\bprintf[ \t]+-v[ \t]*{re.escape(name)}\b(.*)")
    return [m.group(1) for m in pattern.finditer(script, 0, end)] + [
        m.group(1) for m in printf_v.finditer(script, 0, end)
    ]


def notes_problems(wf: Workflow, forbidden: tuple[tuple[re.Pattern[str], str], ...] = NOTES_FORBIDDEN) -> list[str]:
    """The release notes read true both on the draft and once published (#309): they name
    SECURITY.md, the commit (``$GITHUB_SHA``), the wheel and its SHA-256 read from the ``.sha256``
    file, end with a ``Known issues:`` line pointing at the README's Known limits, hold no
    draft-only wording, never name the development repository, and link only the public repository
    at the release tag. The whole script of the step that runs ``gh release create`` is read, since
    multi-line notes span several lines; they may be inline or a ``"$var"`` assigned earlier in it.
    Fail-closed: the notes are given once (no second ``--notes``, ``--notes-file`` or
    ``--generate-notes``), double-quoted so the shell fills in their values, and a variable is
    written once: any other bare mention of its name before the release counts as a second
    write."""
    steps = [s for job in _jobs(wf).values() for s in _steps(job) if "gh release create" in str(s.get("run", ""))]
    if len(steps) != 1:
        return [f"{len(steps)} steps run gh release create, not one, so the release notes cannot be read"]
    script = str(steps[0]["run"]).replace("\\\n", " ")
    create = script.index("gh release create")
    arg = NOTES_ARG.search(script, create)
    if arg is None:
        return ['the release notes are missing: gh release create has no --notes "..." (--notes-file is not read)']
    flags = NOTES_FLAGS.findall(script, create)
    if len(flags) != 1:
        return [f"the release notes are given {len(flags)} times ({', '.join(flags)}), not once with --notes"]
    if arg.group(1).startswith("'"):
        return ["the release notes are single-quoted, so the shell never fills in their values"]
    notes = _shell_word(arg.group(1))
    var = NOTES_VAR.fullmatch(arg.group(1))
    if var is not None:
        name = var.group(1) or var.group(2)
        values = _assignments(script, name, arg.start())
        if len(values) != 1:
            return [
                f"the release notes are missing: ${name} is assigned {len(values)} times before the release, not once"
            ]
        if not values[0].startswith('"'):
            return [f"${name} is not double-quoted, so the shell never fills in the notes' values"]
        # Fail-closed: any other bare mention of the name before the release (a same-line or
        # conditional append, typeset, read, a quoted printf -v) is a possible second write.
        before = script[: arg.start()].replace(values[0], "", 1)
        writes = len(re.findall(rf"(?<![\w${{-]){re.escape(name)}(?![\w-])", before))
        if writes != 1:
            return [f"${name} is written {writes} times before the release, not once"]
        notes = _shell_word(values[0])

    def reads(needle: str) -> bool:
        """A variable or command substitution in the notes takes its value from text holding *needle*."""
        names = {m.group(1) or m.group(2) for m in SHELL_VAR.finditer(notes)}
        sources = COMMAND_SUBSTITUTION.findall(notes) + [v for n in names for v in _assignments(script, n, arg.start())]
        return any(needle in source for source in sources)

    def names(variable: str) -> bool:
        return any((m.group(1) or m.group(2)) == variable for m in SHELL_VAR.finditer(notes))

    problems: list[str] = []
    if "SECURITY.md" not in notes:
        problems.append("the notes do not say how to verify the wheel before installing it (SECURITY.md)")
    if not names("GITHUB_SHA"):
        problems.append("the notes do not name the commit the release was built from ($GITHUB_SHA)")
    if not reads(WHEEL_GLOB):
        problems.append(f"the notes do not name the wheel ({WHEEL_GLOB})")
    if not reads(".sha256"):
        problems.append("the notes do not give the wheel's SHA-256 read from its .sha256 file")
    lines = [line.strip() for line in notes.splitlines() if line.strip()]
    if not lines or not lines[-1].startswith("Known issues:"):
        problems.append("the notes do not end with a 'Known issues:' line")
    elif "Known limits" not in lines[-1]:
        problems.append("the 'Known issues:' line does not point at the README's Known limits section")
    for pattern, why in forbidden:
        problems += [f"the notes hold {m.group()!r}: {why}" for m in pattern.finditer(notes)]
    problems += [
        f"the notes link {url}, not the public repository at the release tag ({PUBLIC_LINK})"
        for url in URL.findall(notes)
        if not url.startswith(PUBLIC_LINK)
    ]
    return problems


def _step_index(steps: list[dict[str, Any]], match: Callable[[dict[str, Any]], bool]) -> int | None:
    return next((i for i, step in enumerate(steps) if match(step)), None)


def integrity_step_problems(wf: Workflow) -> list[str]:
    """The steps that keep the artifact honest (#231): every checkout takes only
    ``persist-credentials: false`` (no ``ref``, so the build is of the commit that ran it, the
    pushed tag); the attest and release jobs each check the downloaded wheel against its SHA-256
    before they attest or attach it; the attestation's subject is the wheel itself."""
    problems: list[str] = []
    jobs = _jobs(wf)
    for name, job in jobs.items():
        for index, step in enumerate(_steps(job), 1):
            if _action(str(step.get("uses", ""))) == "actions/checkout" and step.get("with") != CHECKOUT_WITH:
                problems.append(
                    f"{name}: step {index}: checkout takes {step.get('with')!r}, not only {CHECKOUT_WITH!r}"
                    " (a ref or repository builds some other commit; credentials must not persist)"
                )
    users: dict[str, tuple[str, Callable[[dict[str, Any]], bool]]] = {
        "attest": ("attests it", lambda s: _action(str(s.get("uses", ""))) == "actions/attest"),
        "release": ("attaches it", lambda s: "gh release create" in str(s.get("run", ""))),
    }
    for name, (what, uses_wheel) in users.items():
        steps = _steps(jobs.get(name) or {})
        download = _step_index(steps, lambda s: _action(str(s.get("uses", ""))) == "actions/download-artifact")
        use = _step_index(steps, uses_wheel)
        checks = [
            i
            for i, s in enumerate(steps)
            if str(s.get("run", "")).strip() == HASH_CHECK and s.get("working-directory") == "dist"
        ]
        if download is None or use is None or not any(download < i < use for i in checks):
            problems.append(f"{name}: no '{HASH_CHECK}' step in dist between the download and the step that {what}")
    subjects = [
        step.get("with", {}).get("subject-path")
        for job in jobs.values()
        for step in _steps(job)
        if _action(str(step.get("uses", ""))) == "actions/attest"
    ]
    if subjects != [f"dist/{WHEEL_GLOB}"]:
        problems.append(f"the attested subject-path is {subjects!r}, not the wheel dist/{WHEEL_GLOB}")
    return problems


def _named_step(job: dict[str, Any], name: str) -> tuple[int | None, dict[str, Any]]:
    index = _step_index(_steps(job), lambda s: s.get("name") == name)
    return index, (_steps(job)[index] if index is not None else {})


def pypi_problems(wf: Workflow) -> list[str]:
    """The PyPI upload (#299). pypi-verify (no environment, no OIDC token) checks the tag before
    any gh call, verifies the attestation with SECURITY.md's flags and the release and its asset,
    and passes the wheel on; pypi needs it, runs in the pypi environment, checks the wheel against
    the verified SHA-256 and uploads only pypi-dist with the reviewed inputs, password the empty
    string that selects Trusted Publishing (the image's script reads it under set -u). No
    checkout, no secret; builds and uploads queue apart."""
    problems: list[str] = []
    jobs = _jobs(wf)
    if wf.doc.get("concurrency") != CONCURRENCY:
        problems.append(f"concurrency {wf.doc.get('concurrency')!r} is not {CONCURRENCY!r}")
    if "secrets." in wf.text:
        problems.append("a job reads a secret")
    if set(_upload_jobs(wf)) != {PYPI}:
        problems.append(f"the uploader runs in {sorted(_upload_jobs(wf))}, not only in {PYPI}")
    verify, upload = jobs.get(PYPI_VERIFY), jobs.get(PYPI)
    if verify is None or upload is None:
        return [*problems, f"no {PYPI_VERIFY} and {PYPI} jobs"]
    for name, job in ((PYPI_VERIFY, verify), (PYPI, upload)):
        if job.get("permissions") != PYPI_PERMISSIONS[name]:
            problems.append(f"{name}: permissions {job.get('permissions')!r} are not {PYPI_PERMISSIONS[name]!r}")
        if any(_action(r) == "actions/checkout" for r in _uses(job)):
            problems.append(f"{name}: checks out code")
    if "environment" in verify:
        problems.append(f"{PYPI_VERIFY}: runs in an environment, so the owner would approve before the checks")
    if upload.get("environment") != "pypi":
        problems.append(f"{PYPI}: environment {upload.get('environment')!r} is not 'pypi'")
    if upload.get("needs") not in (PYPI_VERIFY, [PYPI_VERIFY]):
        problems.append(f"{PYPI}: does not need {PYPI_VERIFY}")
    if verify.get("outputs") != {"sha256": "${{ steps.verify.outputs.sha256 }}"}:
        problems.append(f"{PYPI_VERIFY}: does not pass on the verified SHA-256")

    index, step = _named_step(verify, VERIFY_STEP)
    run = str(step.get("run", "")).replace("\\\n", " ")
    lines = [" ".join(line.split()) for line in run.splitlines()]
    if index is None or step.get("id") != "verify":
        problems.append(f"{PYPI_VERIFY}: no step {VERIFY_STEP!r} with id verify")
    if (step.get("env") or {}).get("GH_REPO") != PUBLIC_REPOSITORY:
        problems.append(f"{PYPI_VERIFY}: GH_REPO is not {PUBLIC_REPOSITORY}")
    tag_test = next((i for i, line in enumerate(lines) if PYPI_TAG_TEST in line), None)
    first_gh = next((i for i, line in enumerate(lines) if re.search(r"(?:^|\$\(|\s)gh\s", line)), None)
    if tag_test is None or first_gh is None or tag_test > first_gh:
        problems.append(f"{PYPI_VERIFY}: the tag is not checked against the release pattern before the first gh call")
    for command in (ATTESTATION_VERIFY, *RELEASE_VERIFY):
        if command not in lines:
            problems.append(f"{PYPI_VERIFY}: no `{command}`")
    after = _step_index(
        _steps(verify),
        lambda s: (
            _action(str(s.get("uses", ""))) == "actions/upload-artifact"
            and s.get("with", {}).get("name") == "pypi-wheel"
        ),
    )
    if index is None or after is None or after < index:
        problems.append(f"{PYPI_VERIFY}: the verified wheel is not passed on after the checks")

    steps = _steps(upload)
    download = _step_index(
        steps,
        lambda s: (
            _action(str(s.get("uses", ""))) == "actions/download-artifact"
            and s.get("with") == {"name": "pypi-wheel", "path": "pypi-dist"}
        ),
    )
    check, check_step = _named_step(upload, PYPI_CHECK_STEP)
    uploader = _step_index(steps, lambda s: _action(str(s.get("uses", ""))) == UPLOADER)
    if download is None or check is None or uploader is None or not download < check < uploader:
        problems.append(f"{PYPI}: not download, then {PYPI_CHECK_STEP!r}, then upload")
    if check_step.get("working-directory") != "pypi-dist" or "sha256sum -c -" not in str(check_step.get("run", "")):
        problems.append(f"{PYPI}: {PYPI_CHECK_STEP!r} does not check pypi-dist")
    if uploader is not None and steps[uploader].get("with", {}).get("password") != "":
        problems.append(f"{PYPI}: password is not given as the empty string, so Trusted Publishing is not selected")
    if uploader is not None and steps[uploader].get("with") != UPLOADER_WITH:
        problems.append(f"{PYPI}: the upload takes {steps[uploader].get('with')!r}, not {UPLOADER_WITH!r}")
    return problems


ALL_WORKFLOW_CHECKS: tuple[Callable[[Workflow], list[str]], ...] = (
    unpinned_uses,
    pin_comment_problems,
    build_tool_problems,
    permission_problems,
    trigger_problems,
    expressions_in_run,
    attestation_problems,
    draft_problems,
    notes_problems,
    integrity_step_problems,
    pypi_problems,
)


# --- the real files --------------------------------------------------------------


@pytest.fixture(scope="module")
def release() -> Workflow:
    return read_workflow(RELEASE.read_text(encoding="utf-8"), str(RELEASE))


def test_release_workflow_reads_with_guardians_reader(release: Workflow) -> None:
    assert release.doc["name"] == "Release"
    assert set(_jobs(release)) == {"build", "attest", "release", PYPI_VERIFY, PYPI}


@pytest.mark.parametrize("check", ALL_WORKFLOW_CHECKS, ids=lambda c: c.__name__)
def test_real_release_workflow_passes(release: Workflow, check: Callable[[Workflow], list[str]]) -> None:
    assert check(release) == []


def test_checkout_and_setup_python_reuse_tests_workflow_pins(release: Workflow) -> None:
    tests = read_workflow(TESTS_WORKFLOW.read_text(encoding="utf-8"), str(TESTS_WORKFLOW))
    assert pin_reuse_problems(release, tests) == []
    used = {_action(ref) for job in _jobs(release).values() for ref in _uses(job)}
    assert set(REUSED_FROM_CI) <= used


def test_requirements_release_is_hash_locked() -> None:
    assert requirement_problems(REQUIREMENTS.read_text(encoding="utf-8")) == []


def test_build_job_never_gets_a_write_scope_or_an_oidc_token(release: Workflow) -> None:
    assert _jobs(release)["build"]["permissions"] == {"contents": "read"}


def test_checks_are_idempotent(release: Workflow) -> None:
    before = hashlib.sha256(RELEASE.read_bytes()).hexdigest()
    first = [check(release) for check in ALL_WORKFLOW_CHECKS]
    again = read_workflow(RELEASE.read_text(encoding="utf-8"), str(RELEASE))
    assert again == release
    assert [check(again) for check in ALL_WORKFLOW_CHECKS] == first
    assert hashlib.sha256(RELEASE.read_bytes()).hexdigest() == before


# --- planted copies --------------------------------------------------------------


def _planted(tmp_path: Path, old: str, new: str) -> Workflow:
    text = RELEASE.read_text(encoding="utf-8")
    assert text.count(old) == 1, f"the planted text must occur exactly once: {old!r}"
    planted = tmp_path / "release.yml"
    planted.write_text(text.replace(old, new), encoding="utf-8")
    return read_workflow(planted.read_text(encoding="utf-8"), str(planted))


ATTEST_PIN = "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6"
ATTEST_IF = "    if: github.repository == 'thomascburns/ssc-guardian'\n"
RELEASE_IF = f"    if: ${{{{ {RELEASE_CONDITION} }}}}\n"
BUILD_IF = f"    if: {BUILD_CONDITION}\n"
WHEEL_LINE = '          wheel="$(ls ssc_guardian-*-py3-none-any.whl)"\n'
EPOCH_LINE = "          export SOURCE_DATE_EPOCH\n"
NOTES_FLAG = '--notes "$notes"'
GH_CREATE = '          gh release create "$RELEASE_TAG"'
OLD_NOTES_FLAG = (
    '--notes "Draft built by the release workflow from $GITHUB_SHA. Verify the wheel before publishing (SECURITY.md)."'
)
SECURITY_LINK = f"in [SECURITY.md]({PUBLIC_LINK}SECURITY.md)"

PLANTS = [
    pytest.param(unpinned_uses, ATTEST_PIN, "actions/attest@v4", "actions/attest@v4", id="unpinned-uses-tag"),
    pytest.param(unpinned_uses, ATTEST_PIN, "actions/attest@1e69f48", "@1e69f48", id="unpinned-uses-short-sha"),
    pytest.param(pin_comment_problems, " # v4.2.2", "", "version comment", id="pin-without-version-comment"),
    pytest.param(
        pin_comment_problems,
        ATTEST_PIN,
        "actions/attest@0000000000000000000000000000000000000000",
        "not the reviewed commit",
        id="pin-not-reviewed",
    ),
    pytest.param(
        build_tool_problems,
        "pip install --require-hashes",
        "pip install",
        "--require-hashes",
        id="missing-require-hashes",
    ),
    pytest.param(
        build_tool_problems,
        "-r requirements-release.txt",
        "build setuptools",
        "requirements-release.txt",
        id="unlocked",
    ),
    pytest.param(
        build_tool_problems, "build --wheel --no-isolation", "build --wheel", "isolation", id="isolated-build"
    ),
    pytest.param(build_tool_problems, " --only-binary :all:", "", "--only-binary", id="sdist-allowed"),
    pytest.param(
        build_tool_problems,
        EPOCH_LINE,
        EPOCH_LINE + "          pip download --no-deps -d dist setuptools\n",
        "outside the locked route",
        id="pip-download",
    ),
    pytest.param(
        build_tool_problems,
        EPOCH_LINE,
        EPOCH_LINE + "          uv build --wheel\n",
        "outside the locked route",
        id="uv-build",
    ),
    pytest.param(
        permission_problems,
        "permissions:\n  contents: read\n\nconcurrency",
        "permissions:\n  contents: write\n\nconcurrency",
        "top-level",
        id="top-level-write",
    ),
    pytest.param(
        permission_problems,
        "permissions:\n  contents: read\n\nconcurrency",
        "permissions: write-all\n\nconcurrency",
        "top-level",
        id="top-level-write-all",
    ),
    pytest.param(
        permission_problems,
        "    timeout-minutes: 15\n    permissions:\n      contents: read\n",
        "    timeout-minutes: 15\n    permissions:\n      contents: read\n      id-token: write\n",
        "build: id-token",
        id="oidc-in-build-job",
    ),
    pytest.param(
        permission_problems,
        "      contents: read\n      id-token: write\n",
        "      contents: write\n      id-token: write\n",
        "attest: contents",
        id="contents-write-in-attest-job",
    ),
    pytest.param(
        trigger_problems, "on:\n  push:\n", "on:\n  pull_request_target:\n  push:\n", "pull_request_target", id="prt"
    ),
    pytest.param(
        trigger_problems, "on:\n  push:\n", "on:\n  pull_request:\n  push:\n", "pull_request", id="pull-request"
    ),
    pytest.param(
        trigger_problems,
        '    tags:\n      - "v*-reference"\n',
        "    branches:\n      - main\n",
        "tags only",
        id="push-to-main",
    ),
    pytest.param(trigger_problems, BUILD_IF, "", "build: runs when", id="tag-push-runs-in-this-repository"),
    pytest.param(
        trigger_problems,
        BUILD_IF,
        "    if: github.event_name == 'workflow_dispatch' || github.repository == 'thomascburns/ssc-guardian'\n",
        "build: runs when",
        id="manual-run-in-public-repository",
    ),
    pytest.param(
        trigger_problems,
        "  attest:\n    needs: build\n",
        "  attest:\n",
        "attest: does not need build",
        id="attest-not-gated-by-build",
    ),
    pytest.param(
        expressions_in_run,
        'gh release create "$RELEASE_TAG"',
        'gh release create "${{ inputs.tag }}"',
        "inside run",
        id="expression-in-run",
    ),
    pytest.param(attestation_problems, ATTEST_IF, "", "not only when", id="attest-in-every-repository"),
    pytest.param(
        attestation_problems,
        ATTEST_IF,
        f"    if: github.repository == '{OTHER_REPOSITORY}'\n",
        "not only when",
        id="attest-in-another-repository",
    ),
    pytest.param(
        attestation_problems,
        ATTEST_IF,
        "    if: github.repository == 'thomascburns/ssc-guardian' || true\n",
        "not only when",
        id="attest-or-true",
    ),
    pytest.param(
        attestation_problems, RELEASE_IF, "    if: ${{ !cancelled() }}\n", "not only after", id="draft-unconditional"
    ),
    pytest.param(
        attestation_problems,
        RELEASE_IF,
        RELEASE_IF.replace(" && github.repository != 'thomascburns/ssc-guardian'", ""),
        "not only after",
        id="public-draft-with-skipped-attestation",
    ),
    pytest.param(
        attestation_problems,
        RELEASE_IF,
        "    if: ${{ !cancelled() && (needs.attest.result == 'success' || needs.attest.result == 'skipped'"
        " || github.repository != 'thomascburns/ssc-guardian') }}\n",
        "not only after",
        id="safeguard-ored-away",
    ),
    pytest.param(
        attestation_problems,
        RELEASE_IF,
        RELEASE_IF.replace("needs.build.result == 'success' && ", ""),
        "not only after",
        id="draft-after-failed-build",
    ),
    pytest.param(
        attestation_problems,
        "      - build\n      - attest\n",
        "      - build\n",
        "wait for attest",
        id="no-attest-need",
    ),
    pytest.param(draft_problems, "            --draft \\\n", "", "draft", id="draft-off"),
    pytest.param(draft_problems, "--draft \\", "--draft=false \\", "draft", id="draft-false"),
    pytest.param(draft_problems, ' "$wheel.sha256"', "", "SHA-256", id="sha256-not-attached"),
    pytest.param(
        draft_problems,
        WHEEL_LINE,
        WHEEL_LINE + '          gh api -X PATCH "repos/$GH_REPO/releases/1" -F draft=false\n',
        "changes a release",
        id="publish-through-gh-api",
    ),
    pytest.param(
        draft_problems,
        WHEEL_LINE,
        WHEEL_LINE + '          gh release upload "$RELEASE_TAG" extra.txt\n',
        "changes a release",
        id="upload-after-creation",
    ),
    pytest.param(
        draft_problems,
        WHEEL_LINE,
        WHEEL_LINE
        + '          gh api graphql -f query=\'mutation { updateRelease(input: {releaseId: "1", isDraft: false})'
        + " { release { id } } }'\n",
        "changes a release",
        id="publish-through-graphql",
    ),
    pytest.param(
        trigger_problems,
        '      - "v*-reference"\n',
        '      - "v*-reference"\n      - "*"\n',
        "tag pattern",
        id="any-tag-pushed",
    ),
    pytest.param(notes_problems, NOTES_FLAG, OLD_NOTES_FLAG, "Draft built", id="notes-old-draft-text"),
    pytest.param(notes_problems, NOTES_FLAG, OLD_NOTES_FLAG, "before publishing", id="notes-old-before-publishing"),
    pytest.param(notes_problems, SECURITY_LINK, "on the project page", "SECURITY.md", id="notes-without-security"),
    pytest.param(
        notes_problems,
        PUBLIC_LINK + "SECURITY.md",
        "https://github.com/$GITHUB_REPOSITORY/blob/$RELEASE_TAG/SECURITY.md",
        "$GITHUB_REPOSITORY",
        id="notes-link-through-github-repository",
    ),
    pytest.param(
        notes_problems,
        PUBLIC_LINK + "SECURITY.md",
        "https://github.com/$GH_REPO/blob/$RELEASE_TAG/SECURITY.md",
        "$GH_REPO",
        id="notes-link-through-gh-repo",
    ),
    pytest.param(
        notes_problems,
        PUBLIC_LINK + "SECURITY.md",
        "https://example.invalid/SECURITY.md",
        "not the public repository",
        id="notes-link-elsewhere",
    ),
    pytest.param(notes_problems, "commit $GITHUB_SHA.", "the tagged commit.", "$GITHUB_SHA", id="notes-without-commit"),
    pytest.param(notes_problems, "          - Wheel: $wheel\n", "", "name the wheel", id="notes-without-wheel"),
    pytest.param(notes_problems, "          - SHA-256: $sha256\n", "", "SHA-256", id="notes-without-sha256"),
    pytest.param(
        notes_problems,
        "\n\n          Known issues: see [Known limits]",
        " See [Known limits]",
        "Known issues:",
        id="notes-without-known-issues",
    ),
    pytest.param(
        notes_problems,
        "Known issues: see [Known limits]",
        "Known issues: none",
        "Known limits",
        id="known-issues-no-pointer",
    ),
    pytest.param(notes_problems, " \\\n            " + NOTES_FLAG, "", "notes are missing", id="notes-flag-missing"),
    pytest.param(notes_problems, NOTES_FLAG, "--notes-file notes.md", "notes are missing", id="notes-file"),
    pytest.param(
        notes_problems,
        WHEEL_LINE,
        WHEEL_LINE + '          notes="other"\n',
        "assigned 2 times",
        id="notes-assigned-twice",
    ),
    pytest.param(
        notes_problems,
        GH_CREATE,
        '          notes+=" Draft built"\n' + GH_CREATE,
        "assigned 2 times",
        id="notes-appended",
    ),
    pytest.param(
        notes_problems,
        GH_CREATE,
        '          export notes="Draft built"\n' + GH_CREATE,
        "assigned 2 times",
        id="notes-exported-again",
    ),
    pytest.param(
        notes_problems,
        GH_CREATE,
        '          printf -v notes "Draft built"\n' + GH_CREATE,
        "assigned 2 times",
        id="notes-printf-v",
    ),
    pytest.param(
        notes_problems,
        GH_CREATE,
        '          [ "$GH_REPO" != thomascburns/ssc-guardian ] || notes+=" Draft built"\n' + GH_CREATE,
        "written 2 times",
        id="notes-conditional-append",
    ),
    pytest.param(
        notes_problems,
        GH_CREATE,
        '          read -r notes <<<"Draft built"\n' + GH_CREATE,
        "written 2 times",
        id="notes-read",
    ),
    pytest.param(
        notes_problems, NOTES_FLAG, NOTES_FLAG + ' --notes "Draft built"', "given 2 times", id="second-notes-flag"
    ),
    pytest.param(
        notes_problems, NOTES_FLAG, NOTES_FLAG + " --notes-file draft.md", "given 2 times", id="notes-file-appended"
    ),
    pytest.param(
        notes_problems, NOTES_FLAG, NOTES_FLAG + " --generate-notes", "given 2 times", id="generate-notes-appended"
    ),
    pytest.param(
        notes_problems, NOTES_FLAG, "--notes 'Built from $GITHUB_SHA'", "single-quoted", id="inline-single-quoted"
    ),
    pytest.param(
        notes_problems,
        '          notes="Software',
        "          notes='Software'\n          unused=\"Software",
        "not double-quoted",
        id="notes-variable-single-quoted",
    ),
]

HASH_STEP = (
    f"      - name: Check the wheel against its SHA-256\n        working-directory: dist\n        run: {HASH_CHECK}\n"
)
ATTEST_STEP = f"      - uses: {ATTEST_PIN} # v4.2.2\n        with:\n          subject-path: dist/{WHEEL_GLOB}\n"
DRAFT_COMMENT = "      # A draft: the owner publishes"
ONE_WHEEL_BLOCK = (
    '          if [ "${#wheels[@]}" -ne 1 ]; then\n'
    '            echo "Expected exactly one ssc_guardian wheel, found ${#wheels[@]}." >&2\n'
    "            exit 1\n"
    "          fi\n"
)
CHECKOUT_STEP = (
    "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n"
    "        with:\n"
    "          persist-credentials: false\n"
)


@pytest.mark.parametrize(("check", "old", "new", "expected"), PLANTS)
def test_planted_copy_fails_its_check(
    tmp_path: Path, check: Callable[[Workflow], list[str]], old: str, new: str, expected: str
) -> None:
    problems = check(_planted(tmp_path, old, new))
    assert problems, "the planted defect went unnoticed"
    assert any(expected in p for p in problems), problems


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        pytest.param(HASH_STEP + ATTEST_STEP, ATTEST_STEP, "attest: no 'sha256sum -c", id="attest-hash-step-deleted"),
        pytest.param(HASH_STEP + DRAFT_COMMENT, DRAFT_COMMENT, "release: no 'sha256sum -c", id="release-hash-deleted"),
        pytest.param(
            HASH_STEP + ATTEST_STEP, ATTEST_STEP + HASH_STEP, "attest: no 'sha256sum -c", id="attest-hash-step-after"
        ),
        pytest.param(
            HASH_STEP + DRAFT_COMMENT,
            HASH_STEP.replace("sha256sum -c", "sha256sum") + DRAFT_COMMENT,
            "release: no 'sha256sum -c",
            id="release-hash-not-checked",
        ),
        pytest.param(
            f"subject-path: dist/{WHEEL_GLOB}\n",
            f"subject-path: dist/{WHEEL_GLOB}.sha256\n",
            "subject-path",
            id="hash-file-attested",
        ),
    ],
)
def test_hash_steps_and_attested_subject_are_present(
    release: Workflow, tmp_path: Path, old: str, new: str, expected: str
) -> None:
    assert integrity_step_problems(release) == []
    problems = integrity_step_problems(_planted(tmp_path, old, new))
    assert any(expected in p for p in problems), problems


@pytest.mark.parametrize(
    "new",
    [
        pytest.param(CHECKOUT_STEP + "          ref: main\n", id="ref-main"),
        pytest.param(CHECKOUT_STEP + "          repository: someone/fork\n", id="other-repository"),
        pytest.param(CHECKOUT_STEP.replace("false", "true"), id="credentials-persist"),
        pytest.param(CHECKOUT_STEP.split("        with:")[0], id="credentials-persist-by-default"),
    ],
)
def test_build_checkout_has_no_ref(release: Workflow, tmp_path: Path, new: str) -> None:
    build_checkouts = [
        s for s in _steps(_jobs(release)["build"]) if _action(str(s.get("uses", ""))) == "actions/checkout"
    ]
    assert [s.get("with") for s in build_checkouts] == [CHECKOUT_WITH]
    problems = integrity_step_problems(_planted(tmp_path, CHECKOUT_STEP, new))
    assert any(p.startswith("build: step 2: checkout takes") for p in problems), problems


def test_record_step_refuses_any_count_but_one_wheel(release: Workflow, tmp_path: Path) -> None:
    """Runs the step's own script under bash: one wheel gets its SHA-256; none or two is refused."""

    def run(workflow: Workflow, wheels: int) -> tuple[subprocess.CompletedProcess[str], Path]:
        dist = tmp_path / f"dist-{len(list(tmp_path.iterdir()))}"
        dist.mkdir()
        for n in range(wheels):
            (dist / f"ssc_guardian-1.0.{n}-py3-none-any.whl").write_bytes(f"wheel {n}".encode())
        return _run_step(_step_script(workflow, RECORD_STEP), tmp_path, dist, {}), dist

    result, dist = run(release, 1)
    assert result.returncode == 0, result.stderr
    wheel = dist / "ssc_guardian-1.0.0-py3-none-any.whl"
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    assert (dist / f"{wheel.name}.sha256").read_text().split() == [digest, wheel.name]
    for count in (0, 2):
        result, dist = run(release, count)
        assert result.returncode != 0 and "Expected exactly one ssc_guardian wheel" in result.stderr
        assert not list(dist.glob("*.sha256"))
    # Negative control: without the count check, two wheels pass and only the first is hashed.
    result, _dist = run(_planted(tmp_path, ONE_WHEEL_BLOCK, ""), 2)
    assert result.returncode == 0, result.stderr


def _step_script(release: Workflow, name: str) -> str:
    steps = [s for s in _steps(_jobs(release)["build"]) if s.get("name") == name]
    assert len(steps) == 1, f"the build job must have one step named {name!r}"
    run = steps[0]["run"]
    assert isinstance(run, str)
    return run


def _run_step(script_text: str, tmp_path: Path, cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    """Run a step's own script under bash the way GitHub does (-e, pipefail)."""
    script = tmp_path / "step.sh"
    script.write_text(script_text, encoding="utf-8")
    return subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", str(script)],
        cwd=cwd,
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), **env},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


@pytest.mark.parametrize(
    ("tag", "repository", "passes"),
    [
        pytest.param("v1.0.0-reference", PUBLIC_REPOSITORY, True, id="release-in-public"),
        pytest.param("v1.0.1-reference", PUBLIC_REPOSITORY, True, id="patch-in-public"),
        pytest.param("v1.0.1-rc1-reference", OTHER_REPOSITORY, True, id="rehearsal-off-public"),
        pytest.param("v1.0.1-rc1-reference", PUBLIC_REPOSITORY, False, id="rehearsal-in-public"),
        # Negative control (#327): a two-part tag is refused, release or rehearsal, in either repository.
        pytest.param("v1.1-reference", PUBLIC_REPOSITORY, False, id="two-part-release"),
        pytest.param("v1.0-reference", OTHER_REPOSITORY, False, id="two-part-release-off-public"),
        pytest.param("v1.0-rc1-reference", OTHER_REPOSITORY, False, id="two-part-rehearsal"),
        pytest.param("v1.0.1.1-reference", PUBLIC_REPOSITORY, False, id="four-part"),
        pytest.param("v1.0.1", PUBLIC_REPOSITORY, False, id="no-reference-suffix"),
        pytest.param("v1.0.1-reference; echo injected", OTHER_REPOSITORY, False, id="shell-text"),
    ],
)
def test_tag_step_accepts_only_release_tags_and_rehearsals_off_public(
    release: Workflow, tmp_path: Path, tag: str, repository: str, passes: bool
) -> None:
    script = _step_script(release, "Check the release tag")
    result = _run_step(script, tmp_path, tmp_path, {"RELEASE_TAG": tag, "GITHUB_REPOSITORY": repository})
    assert (result.returncode == 0) is passes, result.stdout + result.stderr
    if not passes:
        assert "Refusing" in result.stderr


@pytest.mark.parametrize(
    ("tag", "version", "passes"),
    [
        pytest.param("v1.0.0-reference", "1.0.0", True, id="release"),
        pytest.param("v1.0.1-reference", "1.0.1", True, id="patch-release"),
        pytest.param("v1.0.1-rc1-reference", "1.0.0.dev0", True, id="rehearsal-any-version"),
        pytest.param("v1.0.1-reference", "1.0.1.dev0", False, id="dev-version-under-release-tag"),
        pytest.param("v1.0.0-reference", "1.0.1", False, id="wrong-patch"),
        pytest.param("v1.0.1-reference", "1.0.0", False, id="patch-tag-old-wheel"),
        # A two-part tag is no longer padded to three parts (#327).
        pytest.param("v1.0-reference", "1.0.0", False, id="two-part-tag-not-padded"),
    ],
)
def test_version_step_refuses_a_wheel_that_does_not_match_its_tag(
    release: Workflow, tmp_path: Path, tag: str, version: str, passes: bool
) -> None:
    """Runs the step's own script under bash in a scratch dist/."""
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / f"ssc_guardian-{version}-py3-none-any.whl").write_bytes(b"")
    result = _run_step(_step_script(release, VERSION_STEP), tmp_path, dist, {"RELEASE_TAG": tag})
    assert (result.returncode == 0) is passes, result.stdout + result.stderr
    if not passes:
        assert "Refusing" in result.stderr


NOTES_SHA = "0123456789abcdef0123456789abcdef01234567"  # the commit a rehearsal is built from


def published_notes(release: Workflow, tmp_path: Path) -> tuple[str, str, str]:
    """Runs the release step's own script under bash with a stand-in ``gh`` that records its
    arguments, as a rehearsal in another repository would; returns (notes, wheel name, SHA-256)."""
    steps = [s for s in _steps(_jobs(release)["release"]) if s.get("name") == "Create the draft release"]
    assert len(steps) == 1
    dist = tmp_path / "dist"
    dist.mkdir()
    wheel = dist / "ssc_guardian-1.0.1-py3-none-any.whl"
    wheel.write_bytes(b"wheel")
    digest = hashlib.sha256(b"wheel").hexdigest()
    (dist / f"{wheel.name}.sha256").write_text(f"{digest}  {wheel.name}\n", encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stub = bin_dir / "gh"
    stub.write_text('#!/bin/sh\nprintf \'%s\\0\' "$@" > "$GH_ARGS"\n', encoding="utf-8")
    stub.chmod(0o755)
    record = tmp_path / "gh-args"
    env = {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '/usr/bin:/bin')}",
        "RELEASE_TAG": "v1.0.1-reference",
        "GITHUB_SHA": NOTES_SHA,
        "GH_REPO": OTHER_REPOSITORY,
        "GITHUB_REPOSITORY": OTHER_REPOSITORY,
        "GH_ARGS": str(record),
    }
    result = _run_step(str(steps[0]["run"]), tmp_path, dist, env)
    assert result.returncode == 0, result.stdout + result.stderr
    args = record.read_text(encoding="utf-8").split("\0")[:-1]
    assert args[:6] == ["release", "create", "v1.0.1-reference", wheel.name, f"{wheel.name}.sha256", "--draft"]
    assert args.count("--notes") == 1
    return args[args.index("--notes") + 1], wheel.name, digest


def test_release_step_passes_notes_that_stay_true_once_published(release: Workflow, tmp_path: Path) -> None:
    """The notes the release step passes (#309) name the wheel, its real SHA-256 and the commit,
    link SECURITY.md in the public repository at the tag, and end with the Known issues line."""
    notes, wheel_name, digest = published_notes(release, tmp_path)
    for text in (
        wheel_name,
        digest,
        NOTES_SHA,
        "https://github.com/thomascburns/ssc-guardian/blob/v1.0.1-reference/SECURITY.md",
    ):
        assert text in notes, text
    assert notes.splitlines()[-1].startswith("Known issues: see [Known limits](")
    # The running repository's name never reaches the notes.
    assert "$" not in notes
    assert OTHER_REPOSITORY not in notes and OTHER_REPOSITORY.split("/")[1] not in notes
    assert "before publishing" not in notes.lower() and "draft" not in notes.lower()


def _checked_in_version(pyproject: Path) -> str:
    """The ``[project]`` version of a ``pyproject.toml``; a missing or unreadable one fails clearly."""
    try:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"{pyproject}: cannot read the version: {exc}") from exc
    project = data.get("project")
    version = project.get("version") if isinstance(project, dict) else None
    if not isinstance(version, str) or not version:
        raise ValueError(f"{pyproject}: no [project] version")
    return version


def version_tag_problems(release: Workflow, tmp_path: Path, version: str) -> list[str]:
    """What goes wrong when ``version`` is built under the tag it is built for.

    A release builds under ``v<version>-reference``, which must pass the tag step in the public
    repository. A release candidate builds under its rehearsal tag (``rehearsal_tag``), which must
    pass the tag step in another repository and be refused in the public one. Either way the
    version step must then accept the wheel; for a rehearsal it skips the comparison, so its exit
    0 shows only that the step accepts the tag. Any other pre-release has no tag form."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    runs: tuple[tuple[str, bool], ...]
    if is_prerelease(version):
        tag = rehearsal_tag(version)
        if tag is None:
            return [f"pre-release {version} has no tag form: only <major>.<minor>.<patch>rc<n> builds as a rehearsal"]
        runs = ((OTHER_REPOSITORY, True), (PUBLIC_REPOSITORY, False))
    else:
        tag = f"v{version}-reference"
        runs = ((PUBLIC_REPOSITORY, True),)
    problems: list[str] = []
    for repository, passes in runs:
        result = _run_step(
            _step_script(release, "Check the release tag"),
            tmp_path,
            tmp_path,
            {"RELEASE_TAG": tag, "GITHUB_REPOSITORY": repository},
        )
        if (result.returncode == 0) is not passes or (not passes and "Refusing" not in result.stderr):
            verdict = "refused" if passes else "did not refuse"
            problems.append(f"version {version}: the tag step {verdict} {tag} in {repository}: {result.stderr}")
    dist = tmp_path / "dist"
    dist.mkdir(exist_ok=True)
    (dist / f"ssc_guardian-{version}-py3-none-any.whl").write_bytes(b"")
    result = _run_step(_step_script(release, VERSION_STEP), tmp_path, dist, {"RELEASE_TAG": tag})
    if result.returncode != 0:
        problems.append(f"version {version}: the version step refused {tag}: {result.stdout}{result.stderr}")
    return problems


def test_checked_in_version_matches_the_release_tag(release: Workflow, tmp_path: Path) -> None:
    """The checked-in version passes the workflow's steps under the tag it builds under: a
    release under its three-part release tag, so a two-part version fails here; a release
    candidate under its rehearsal tag, only outside the public repository; any other pre-release,
    such as `.dev0`, has no tag form and fails here (#294, #327)."""
    assert version_tag_problems(release, tmp_path, _checked_in_version(PYPROJECT)) == []


def test_prerelease_rehearsal_tag_passes_only_in_this_repository(release: Workflow, tmp_path: Path) -> None:
    """Edge case: a planted ``1.0.2rc1`` builds under ``v1.0.2-rc1-reference``, which passes the tag
    step in another repository and is refused in the public one; the release 1.0.2 passes under
    its release tag; an alpha, beta or dev version has no tag form."""
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text('[project]\nname = "ssc-guardian"\nversion = "1.0.2rc1"\n', encoding="utf-8")
    version = _checked_in_version(pyproject)
    assert rehearsal_tag(version) == "v1.0.2-rc1-reference"
    assert version_tag_problems(release, tmp_path / "rc", version) == []
    assert version_tag_problems(release, tmp_path / "release", "1.0.2") == []
    for other in ("1.0.2a1", "1.0.2b1", "1.0.2.dev0"):
        assert version_tag_problems(release, tmp_path / other, other) == [
            f"pre-release {other} has no tag form: only <major>.<minor>.<patch>rc<n> builds as a rehearsal"
        ]
    # Error path: a tag step that let a rehearsal through in the public repository is reported.
    leaky = _planted(
        tmp_path,
        '&& "$GITHUB_REPOSITORY" == "thomascburns/ssc-guardian" ]]',
        '&& "$GITHUB_REPOSITORY" == "nobody/nothing" ]]',
    )
    problems = version_tag_problems(leaky, tmp_path / "leaky", version)
    assert len(problems) == 1, problems
    assert problems[0].startswith(
        f"version 1.0.2rc1: the tag step did not refuse v1.0.2-rc1-reference in {PUBLIC_REPOSITORY}"
    )


@pytest.mark.parametrize(
    ("text", "message"),
    [
        pytest.param('[project]\nname = "ssc-guardian"\n', r"no \[project\] version", id="missing-version"),
        pytest.param("[project]\nversion = 1\n", r"no \[project\] version", id="version-not-text"),
        pytest.param('version = "1.0.0"\n', r"no \[project\] version", id="no-project-table"),
        pytest.param('[project\nversion = "1.0.0"\n', "cannot read the version", id="not-toml"),
        pytest.param(None, "cannot read the version", id="no-file"),
    ],
)
def test_version_read_fails_clearly_on_a_planted_pyproject(tmp_path: Path, text: str | None, message: str) -> None:
    planted = tmp_path / "pyproject.toml"
    if text is not None:
        planted.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        _checked_in_version(planted)


def test_planted_checkout_pin_differing_from_tests_workflow_fails(tmp_path: Path) -> None:
    tests = read_workflow(TESTS_WORKFLOW.read_text(encoding="utf-8"), str(TESTS_WORKFLOW))
    planted = _planted(
        tmp_path,
        "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        "actions/checkout@1111111111111111111111111111111111111111",
    )
    assert pin_reuse_problems(planted, tests) == ["build: actions/checkout@" + "1" * 40 + " is not tests.yml's pin"]


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        pytest.param("build==1.6.1", "build>=1.6.1", "not pinned", id="range-not-pin"),
        pytest.param(
            "    --hash=sha256:51cc11666391ab6f092070437ac747002ff46f3e4113a3622177ee6b488bfc53 \\\n"
            "    --hash=sha256:ecd351a4be9d35a9eaaba244a7687143c9c7d4aea6ac964e7e7ddab20cbcf4e7\n",
            "",
            "build==1.6.1",
            id="no-hash",
        ),
        pytest.param("setuptools==84.2.1", "# setuptools==84.2.1", "setuptools is not locked", id="backend-missing"),
    ],
)
def test_planted_requirements_fail(old: str, new: str, expected: str) -> None:
    text = REQUIREMENTS.read_text(encoding="utf-8")
    assert text.count(old) == 1
    problems = requirement_problems(text.replace(old, new))
    assert any(expected in p for p in problems), problems


# --- PyPI (#299) -------------------------------------------------------------------

PYPI_VERIFY_IF = f"    # the owner is asked to approve the upload.\n    if: {PYPI_CONDITION}\n"
PYPI_IF = f"names this workflow and environment.\n    if: {PYPI_CONDITION}\n"
TAG_PUSH_TOO = (
    f"github.repository == '{PUBLIC_REPOSITORY}' && (github.event_name == 'release'"
    " || github.event_name == 'workflow_dispatch' || github.event_name == 'push')"
)
UPLOADER_LINE = "      - uses: docker://ghcr.io/pypa/gh-action-pypi-publish@sha256:411241df"
PYPI_PLANTS = [
    pytest.param(
        trigger_problems,
        PYPI_IF,
        PYPI_IF.replace(PYPI_CONDITION, TAG_PUSH_TOO),
        "pypi: runs when",
        id="pypi-on-tag-push",
    ),
    pytest.param(
        trigger_problems,
        PYPI_VERIFY_IF,
        PYPI_VERIFY_IF.replace(PYPI_CONDITION, TAG_PUSH_TOO),
        "pypi-verify: runs when",
        id="pypi-verify-on-tag-push",
    ),
    pytest.param(
        trigger_problems,
        PYPI_IF,
        PYPI_IF.replace(f"github.repository == '{PUBLIC_REPOSITORY}' && ", ""),
        "pypi: runs when",
        id="pypi-in-every-repository",
    ),
    pytest.param(trigger_problems, PYPI_IF, PYPI_IF.split("    if:")[0], "pypi: runs when", id="pypi-always"),
    pytest.param(
        trigger_problems,
        "      - published\n",
        "      - published\n      - created\n",
        "release trigger",
        id="draft-created-event",
    ),
    pytest.param(
        trigger_problems, "      - published\n", "      - created\n", "release trigger", id="draft-event-only"
    ),
    pytest.param(
        unpinned_uses,
        UPLOADER_LINE,
        "      - uses: docker://ghcr.io/pypa/gh-action-pypi-publish:v1.14.3 # v1.14.3\n" + UPLOADER_LINE,
        "gh-action-pypi-publish:v1.14.3",
        id="image-by-tag",
    ),
    pytest.param(
        unpinned_uses,
        "      - uses: docker://ghcr.io/pypa/gh-action-pypi-publish@sha256:411241df99067c98b6d08fd8e26d14e86740a22460599c2af571e6dc26e27ffc",
        "      - uses: pypa/gh-action-pypi-publish@release/v1",
        "pypa/gh-action-pypi-publish@release/v1",
        id="action-by-branch",
    ),
    pytest.param(
        pin_comment_problems,
        "@sha256:411241df99067c98b6d08fd8e26d14e86740a22460599c2af571e6dc26e27ffc",
        "@sha256:" + "0" * 64,
        "not the reviewed commit",
        id="image-digest-not-reviewed",
    ),
    pytest.param(
        permission_problems,
        "      contents: read\n      attestations: read\n",
        "      contents: read\n      attestations: read\n      id-token: write\n",
        "pypi-verify: id-token",
        id="oidc-in-pypi-verify",
    ),
    pytest.param(
        pypi_problems,
        "      contents: read\n      attestations: read\n",
        "      contents: write\n      attestations: read\n",
        "pypi-verify: permissions",
        id="pypi-verify-writes",
    ),
    pytest.param(
        pypi_problems,
        "      id-token: write\n      contents: read\n",
        "      id-token: write\n      contents: read\n      packages: write\n",
        "pypi: permissions",
        id="pypi-extra-scope",
    ),
    pytest.param(pypi_problems, "    environment: pypi\n", "", "environment None", id="no-environment"),
    pytest.param(
        pypi_problems,
        "    timeout-minutes: 10\n    permissions:\n      contents: read\n      attestations: read\n",
        "    timeout-minutes: 10\n    environment: pypi\n"
        "    permissions:\n      contents: read\n      attestations: read\n",
        "approve before the checks",
        id="approval-before-checks",
    ),
    pytest.param(pypi_problems, "  pypi:\n    needs: pypi-verify\n", "  pypi:\n", "does not need", id="no-needs"),
    pytest.param(
        pypi_problems,
        "          skip-existing: false\n",
        "          skip-existing: true\n",
        "the upload takes",
        id="skip-existing",
    ),
    pytest.param(
        pypi_problems,
        '          password: ""\n',
        "          password: ${{ secrets.PYPI_API_TOKEN }}\n",
        "reads a secret",
        id="stored-token",
    ),
    pytest.param(
        pypi_problems,
        '          password: ""\n',
        "",
        "password is not given as the empty string",
        id="password-missing",
    ),
    pytest.param(
        pypi_problems,
        '          password: ""\n',
        "          password: pypi-token-literal\n",
        "password is not given as the empty string",
        id="password-literal",
    ),
    pytest.param(
        pypi_problems,
        "          packages-dir: pypi-dist\n",
        "          packages-dir: .\n",
        "the upload takes",
        id="uploads-the-workspace",
    ),
    pytest.param(
        pypi_problems,
        "            --deny-self-hosted-runners\n",
        "\n",
        "no `gh attestation verify",
        id="attestation-any-runner",
    ),
    pytest.param(
        pypi_problems,
        '            --source-ref "refs/tags/$RELEASE_TAG" \\\n',
        "",
        "no `gh attestation verify",
        id="attestation-any-ref",
    ),
    pytest.param(
        pypi_problems,
        '          gh release verify-asset "$RELEASE_TAG" "$assets/$wheel"\n',
        "",
        "no `gh release verify-asset",
        id="no-asset-verification",
    ),
    pytest.param(
        pypi_problems,
        "          GH_REPO: thomascburns/ssc-guardian\n        run: |\n          set -euo pipefail\n",
        "          GH_REPO: ${{ github.repository }}\n        run: |\n          set -euo pipefail\n",
        "GH_REPO",
        id="gh-repo-from-context",
    ),
    pytest.param(
        pypi_problems,
        "    steps:\n      # No checkout:",
        "    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n"
        "        with:\n          persist-credentials: false\n      # No checkout:",
        "pypi: checks out code",
        id="checkout-in-pypi",
    ),
    pytest.param(
        pypi_problems,
        '          echo "$VERIFIED_SHA256  ${files[0]}" | sha256sum -c -\n',
        "",
        "does not check pypi-dist",
        id="no-recheck-before-upload",
    ),
    pytest.param(
        pypi_problems,
        "  # Builds and PyPI uploads queue",
        "  # Builds and PyPI uploads queue",
        None,
        id="control-unchanged",
    ),
    pytest.param(
        pypi_problems,
        f"  group: {CONCURRENCY['group']}\n",
        "  group: release\n",
        "concurrency",
        id="one-queue",
    ),
]


@pytest.mark.parametrize(("check", "old", "new", "expected"), PYPI_PLANTS)
def test_pypi_job_runs_only_after_publish(
    release: Workflow,
    tmp_path: Path,
    check: Callable[[Workflow], list[str]],
    old: str,
    new: str,
    expected: str | None,
) -> None:
    """The real file passes every check; each planted copy fails the named one (the control
    substitution, which changes nothing, passes). The negative control of the AC: a PyPI job run
    by the tag push is refused."""
    assert check(release) == []
    problems = check(_planted(tmp_path, old, new))
    if expected is None:
        assert problems == []
    else:
        assert any(expected in p for p in problems), problems


def test_pypi_jobs_hold_the_only_upload_and_its_oidc_token(release: Workflow) -> None:
    jobs = _jobs(release)
    assert {n for n, j in jobs.items() if (j.get("permissions") or {}).get("id-token") == "write"} == {"attest", PYPI}
    assert set(_upload_jobs(release)) == {PYPI}
    assert [n for n, j in jobs.items() if "environment" in j] == [PYPI]
    # The three release-building jobs keep their conditions (the PyPI trigger changes none of them).
    assert _condition(jobs["build"]) == BUILD_CONDITION
    assert _condition(jobs["attest"]) == ATTEST_CONDITION
    assert _condition(jobs["release"]) == RELEASE_CONDITION
    assert release.doc["on"]["release"] == RELEASE_TRIGGER


# The verify step's own script runs under bash with a stub gh first on PATH. The stub logs each
# call, answers `release view` with $STUB_STATE, copies $STUB_ASSETS on `release download`, and
# exits with $STUB_ATTEST, $STUB_RELEASE or $STUB_ASSET for the three verifications.
STUB_GH = """#!/bin/bash
echo "$*" >>"$STUB_LOG"
case "$1 $2" in
  "release view") echo "$STUB_STATE" ;;
  "release download")
    dir=""
    while [ $# -gt 0 ]; do [ "$1" = --dir ] && dir="$2"; shift; done
    cp -R "$STUB_ASSETS"/. "$dir"/ ;;
  "attestation verify") exit "$STUB_ATTEST" ;;
  "release verify") exit "$STUB_RELEASE" ;;
  "release verify-asset") exit "$STUB_ASSET" ;;
  *) echo "unexpected gh $*" >&2; exit 99 ;;
esac
"""
GOOD_TAG = "v1.0.2-reference"
GOOD_WHEEL = "ssc_guardian-1.0.2-py3-none-any.whl"


def _pypi_step(release: Workflow, job: str, name: str) -> str:
    _index, step = _named_step(_jobs(release)[job], name)
    assert isinstance(step.get("run"), str), f"{job} has no step {name!r}"
    return str(step["run"])


def _run_verify(
    script: str, tmp_path: Path, *, tag: str = GOOD_TAG, assets: dict[str, bytes] | None = None, **stub: str
) -> tuple[subprocess.CompletedProcess[str], Path]:
    """Run the verify step in a fresh folder; return the result and the folder."""
    work = tmp_path / f"run-{len(list(tmp_path.iterdir()))}"
    for folder in ("bin", "assets", "temp", "workspace"):
        (work / folder).mkdir(parents=True)
    gh = work / "bin" / "gh"
    gh.write_text(STUB_GH, encoding="utf-8")
    gh.chmod(0o755)
    if assets is None:
        wheel = b"the attested wheel"
        assets = {
            GOOD_WHEEL: wheel,
            f"{GOOD_WHEEL}.sha256": f"{hashlib.sha256(wheel).hexdigest()}  {GOOD_WHEEL}\n".encode(),
        }
    for name, data in assets.items():
        (work / "assets" / name).write_bytes(data)
    env = {
        "PATH": f"{work / 'bin'}{os.pathsep}{os.environ.get('PATH', '/usr/bin:/bin')}",
        "RELEASE_TAG": tag,
        "RUNNER_TEMP": str(work / "temp"),
        "GITHUB_OUTPUT": str(work / "output"),
        "STUB_LOG": str(work / "gh.log"),
        "STUB_ASSETS": str(work / "assets"),
        "STUB_STATE": "false false",
        "STUB_ATTEST": "0",
        "STUB_RELEASE": "0",
        "STUB_ASSET": "0",
        **stub,
    }
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        cwd=work / "workspace",
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return result, work


def _gh_calls(work: Path) -> list[str]:
    log = work / "gh.log"
    return log.read_text(encoding="utf-8").splitlines() if log.exists() else []


def test_verify_step_passes_the_attested_wheel_on(release: Workflow, tmp_path: Path) -> None:
    script = _pypi_step(release, PYPI_VERIFY, VERIFY_STEP)
    result, work = _run_verify(script, tmp_path)
    assert result.returncode == 0, result.stderr
    digest = hashlib.sha256(b"the attested wheel").hexdigest()
    assert (work / "output").read_text(encoding="utf-8") == f"sha256={digest}\n"
    assert sorted(p.name for p in (work / "workspace" / "pypi-dist").iterdir()) == [GOOD_WHEEL]
    calls = _gh_calls(work)
    assert calls[0] == f"release view {GOOD_TAG} --json isDraft,isPrerelease --jq " + '"\\(.isDraft) \\(.isPrerelease)"'
    assert (
        f"attestation verify {work}/temp/assets/{GOOD_WHEEL} --repo thomascburns/ssc-guardian"
        " --signer-workflow thomascburns/ssc-guardian/.github/workflows/release.yml"
        f" --source-ref refs/tags/{GOOD_TAG} --deny-self-hosted-runners"
    ) in calls
    assert f"release verify {GOOD_TAG}" in calls
    assert f"release verify-asset {GOOD_TAG} {work}/temp/assets/{GOOD_WHEEL}" in calls


def _wheel_and_hash(name: str, data: bytes = b"w", digest: str | None = None) -> dict[str, bytes]:
    return {name: data, f"{name}.sha256": f"{digest or hashlib.sha256(data).hexdigest()}  {name}\n".encode()}


@pytest.mark.parametrize(
    ("kwargs", "calls_gh"),
    [
        pytest.param({"STUB_STATE": "true false"}, True, id="draft"),
        pytest.param({"STUB_STATE": "false true"}, True, id="pre-release"),
        pytest.param({"tag": "v1.0.2-rc1-reference"}, False, id="rehearsal-tag"),
        pytest.param({"tag": "--repo=someone/else"}, False, id="tag-like-a-flag"),
        pytest.param({"tag": "v1.0.2-reference; echo injected"}, False, id="shell-text"),
        pytest.param({"assets": {}}, True, id="no-wheel"),
        pytest.param(
            {"assets": {**_wheel_and_hash(GOOD_WHEEL), **_wheel_and_hash("ssc_guardian-1.0.1-py3-none-any.whl")}},
            True,
            id="two-wheels",
        ),
        pytest.param({"assets": _wheel_and_hash("ssc_guardian-1.0.1-py3-none-any.whl")}, True, id="version-differs"),
        pytest.param({"assets": _wheel_and_hash(GOOD_WHEEL, digest="0" * 64)}, True, id="sha256-mismatch"),
        pytest.param({"assets": {GOOD_WHEEL: b"w"}}, True, id="sha256-missing"),
        pytest.param({"STUB_ATTEST": "1"}, True, id="attestation-fails"),
        pytest.param({"STUB_RELEASE": "1"}, True, id="release-verify-fails"),
        pytest.param({"STUB_ASSET": "1"}, True, id="asset-verify-fails"),
    ],
)
def test_verify_step_refuses_before_any_upload(
    release: Workflow, tmp_path: Path, kwargs: dict[str, Any], calls_gh: bool
) -> None:
    script = _pypi_step(release, PYPI_VERIFY, VERIFY_STEP)
    result, work = _run_verify(script, tmp_path, **kwargs)
    assert result.returncode != 0, result.stdout
    assert not (work / "workspace" / "pypi-dist").exists()
    assert not (work / "output").exists()
    assert bool(_gh_calls(work)) is calls_gh, _gh_calls(work)
    # gh's own failures and a missing SHA-256 file stop the script through -e; the rest say why.
    if not kwargs.keys() & {"STUB_ATTEST", "STUB_RELEASE", "STUB_ASSET"} and kwargs.get("assets") != {GOOD_WHEEL: b"w"}:
        assert "Refusing" in result.stderr, result.stderr


def test_verify_step_names_a_wheel_of_another_version(release: Workflow, tmp_path: Path) -> None:
    script = _pypi_step(release, PYPI_VERIFY, VERIFY_STEP)
    result, _work = _run_verify(script, tmp_path, assets=_wheel_and_hash("ssc_guardian-1.0.1-py3-none-any.whl"))
    assert result.returncode != 0
    assert f"expected exactly one wheel, {GOOD_WHEEL}, but found 1" in result.stderr


# Negative controls: with one refusal taken out, the case it guards passes, so the test above
# would catch its removal. The version check has no such control: without it, a wheel of another
# version still fails, since the SHA-256 step reads the tag's own wheel, which is not there.
DRAFT_CHECK = (
    '          if [ "$state" != "false false" ]; then\n'
    '            echo "Refusing $RELEASE_TAG: the release is a draft or a pre-release'
    ' (isDraft isPrerelease: $state)." >&2\n'
    "            exit 1\n"
    "          fi\n"
)
SHA_CHECK = (
    '          if [[ ! "$attached" =~ ^[0-9a-f]{64}$ ]] || [ "$attached" != "$actual" ]; then\n'
    '            echo "Refusing $RELEASE_TAG: $wheel\'s SHA-256 $actual differs from the attached $wheel.sha256." >&2\n'
    "            exit 1\n"
    "          fi\n"
)
ATTEST_CALL = (
    '          gh attestation verify "$assets/$wheel" --repo thomascburns/ssc-guardian \\\n'
    "            --signer-workflow thomascburns/ssc-guardian/.github/workflows/release.yml \\\n"
    '            --source-ref "refs/tags/$RELEASE_TAG" \\\n'
    "            --deny-self-hosted-runners\n"
)


@pytest.mark.parametrize(
    ("old", "new", "kwargs"),
    [
        pytest.param(DRAFT_CHECK, "", {"STUB_STATE": "true false"}, id="without-draft-check"),
        pytest.param(
            SHA_CHECK, "", {"assets": _wheel_and_hash(GOOD_WHEEL, digest="0" * 64)}, id="without-sha256-check"
        ),
        pytest.param(ATTEST_CALL, "", {"STUB_ATTEST": "1"}, id="without-attestation-check"),
    ],
)
def test_planted_verify_step_without_a_refusal_lets_its_case_through(
    tmp_path: Path, old: str, new: str, kwargs: dict[str, Any]
) -> None:
    planted = _planted(tmp_path, old, new)
    result, _work = _run_verify(_pypi_step(planted, PYPI_VERIFY, VERIFY_STEP), tmp_path, **kwargs)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    ("files", "sha256", "passes"),
    [
        pytest.param({GOOD_WHEEL: b"w"}, hashlib.sha256(b"w").hexdigest(), True, id="verified-wheel"),
        pytest.param({GOOD_WHEEL: b"changed"}, hashlib.sha256(b"w").hexdigest(), False, id="changed-in-transit"),
        pytest.param({GOOD_WHEEL: b"w"}, "", False, id="no-verified-sha256"),
        pytest.param(
            {GOOD_WHEEL: b"w", "extra.tar.gz": b"x"}, hashlib.sha256(b"w").hexdigest(), False, id="extra-file"
        ),
        pytest.param({GOOD_WHEEL: b"w", ".hidden": b"x"}, hashlib.sha256(b"w").hexdigest(), False, id="hidden-file"),
        pytest.param({}, hashlib.sha256(b"w").hexdigest(), False, id="empty"),
        pytest.param({"other-1.0-py3-none-any.whl": b"w"}, hashlib.sha256(b"w").hexdigest(), False, id="other-wheel"),
    ],
)
def test_upload_job_rechecks_the_verified_wheel(
    release: Workflow, tmp_path: Path, files: dict[str, bytes], sha256: str, passes: bool
) -> None:
    dist = tmp_path / "pypi-dist"
    dist.mkdir()
    for name, data in files.items():
        (dist / name).write_bytes(data)
    result = _run_step(_pypi_step(release, PYPI, PYPI_CHECK_STEP), tmp_path, dist, {"VERIFIED_SHA256": sha256})
    assert (result.returncode == 0) is passes, result.stdout + result.stderr


def test_pypi_checks_are_idempotent(release: Workflow, tmp_path: Path) -> None:
    script = _pypi_step(release, PYPI_VERIFY, VERIFY_STEP)
    first, _ = _run_verify(script, tmp_path)
    again, _ = _run_verify(script, tmp_path)
    assert first.returncode == again.returncode == 0
    assert (
        pypi_problems(release) == pypi_problems(read_workflow(RELEASE.read_text(encoding="utf-8"), str(RELEASE))) == []
    )
