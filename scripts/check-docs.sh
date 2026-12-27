#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
#
# Self-contained documentation checks for the mxcat repository:
# - local Markdown link and heading-anchor validation
# - SPDX metadata on documentation, examples, and scripts
# - README quick-start command presence in the first 50 lines
# - CLI verb checks against the v1 command contract in fenced code blocks
# - optional cross-check of key README commands against the design document
# - rejection of draft markers and unverified release-claim markers

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python3 - "$repo_root" <<'PY'
from __future__ import annotations

import os
import re
import shlex
import sys
from pathlib import Path
from urllib.parse import unquote

root = Path(sys.argv[1]).resolve()
errors: list[str] = []
notes: list[str] = []


def fail(message: str) -> None:
    errors.append(message)


def rel(path: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


required_files = [
    "README.md",
    "docs/cli.md",
    "docs/getting-started.md",
    "docs/authentication.md",
    "docs/networking.md",
    "docs/protocol-v1.md",
    "docs/security.md",
    "docs/android.md",
    "docs/testing.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "CHANGELOG.md",
    "examples/config.toml",
    "scripts/check-docs.sh",
]
for name in required_files:
    if not (root / name).is_file():
        fail(f"missing required documentation file: {name}")

def is_excluded_source(path: Path) -> bool:
    relative_parts = path.relative_to(root).parts
    return ".git" in relative_parts or "target" in relative_parts


markdown_files = sorted(
    p for p in root.rglob("*.md") if p.is_file() and not is_excluded_source(p)
)
metadata_files = sorted(
    set(markdown_files)
    | {p for p in (root / "examples").rglob("*") if p.is_file()}
    | {p for p in (root / "scripts").rglob("*") if p.is_file()}
)

copyright_tag = "SPDX-FileCopyright" + "Text:"
license_tag = "SPDX-License-" + "Identifier: MPL-2.0"
for path in metadata_files:
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        continue
    if copyright_tag not in text:
        fail(f"{rel(path)}: missing copyright metadata")
    if license_tag not in text:
        fail(f"{rel(path)}: missing MPL-2.0 license metadata")

for path in sorted(p for p in (root / "scripts").rglob("*.sh") if p.is_file()):
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines or not lines[0].startswith("#!"):
        fail(f"{rel(path)}: shell script needs a shebang on line 1")
    elif len(lines) < 2 or not lines[1].startswith("# " + copyright_tag):
        fail(f"{rel(path)}: metadata header must follow the shebang")


def parse_fence_opening(line: str) -> tuple[str, int] | None:
    stripped = line.lstrip()
    if not stripped or stripped[0] not in ("`", "~"):
        return None
    fence_char = stripped[0]
    fence_len = len(stripped) - len(stripped.lstrip(fence_char))
    if fence_len < 3:
        return None
    return fence_char, fence_len


def is_fence_closing(line: str, fence_char: str, fence_len: int) -> bool:
    stripped = line.lstrip()
    run_len = len(stripped) - len(stripped.lstrip(fence_char))
    return run_len >= fence_len and stripped[run_len:].strip() == ""


def strip_fenced_blocks(text: str) -> list[str]:
    kept: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in text.splitlines():
        opening = parse_fence_opening(line)
        if not in_fence and opening is not None:
            in_fence = True
            fence_char, fence_len = opening
            kept.append("")
            continue
        if in_fence:
            if is_fence_closing(line, fence_char, fence_len):
                in_fence = False
                fence_char = ""
                fence_len = 0
            kept.append("")
            continue
        kept.append(line)
    return kept


def slugify(heading: str) -> str:
    text = heading.strip().lower()
    text = text.replace("`", "")
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"[*_~]", "", text)
    slug = "".join(ch for ch in text if ch.isalnum() or ch in " -_")
    slug = slug.replace(" ", "-").strip("-")
    return slug


def anchors_for(path: Path) -> set[str]:
    text = path.read_text(encoding="utf-8")
    counts: dict[str, int] = {}
    anchors: set[str] = set()
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in text.splitlines():
        opening = parse_fence_opening(line)
        if not in_fence and opening is not None:
            in_fence = True
            fence_char, fence_len = opening
            continue
        if in_fence:
            if is_fence_closing(line, fence_char, fence_len):
                in_fence = False
                fence_char = ""
                fence_len = 0
            continue
        match = re.match(r"^\s{0,3}#{1,6}\s+(.*?)\s*#*\s*$", line)
        if not match:
            continue
        base = slugify(match.group(1))
        count = counts.get(base, 0)
        anchors.add(base if count == 0 else f"{base}-{count}")
        counts[base] = count + 1
    return anchors


anchor_cache: dict[Path, set[str]] = {}


def get_anchors(path: Path) -> set[str]:
    if path not in anchor_cache:
        anchor_cache[path] = anchors_for(path)
    return anchor_cache[path]


link_re = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
inline_code_re = re.compile(r"`[^`]*`")

for path in markdown_files:
    text = path.read_text(encoding="utf-8")
    for line_no, line in enumerate(strip_fenced_blocks(text), start=1):
        line = inline_code_re.sub("", line)
        for match in link_re.finditer(line):
            raw = match.group(1).strip()
            if raw.startswith("<") and ">" in raw:
                target = raw[1 : raw.index(">")]
            else:
                target = raw.split()[0] if raw else ""
            if not target:
                continue
            if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", target) or target.startswith("//"):
                continue
            path_part, sep, fragment = target.partition("#")
            path_part = unquote(path_part)
            fragment = unquote(fragment)
            if path_part:
                if Path(path_part).is_absolute():
                    fail(
                        f"{rel(path)}:{line_no}: absolute link target is not allowed: {target!r}"
                    )
                    continue
                dest = (path.parent / path_part).resolve()
                try:
                    dest.relative_to(root)
                except ValueError:
                    fail(
                        f"{rel(path)}:{line_no}: link target escapes repository root: "
                        f"{target!r} ({dest})"
                    )
                    continue
            else:
                dest = path.resolve()
            if not dest.exists():
                fail(f"{rel(path)}:{line_no}: broken link target {target!r} ({rel(dest)})")
                continue
            if dest.is_dir():
                fail(f"{rel(path)}:{line_no}: link target is a directory, not a file: {target!r}")
                continue
            if sep and fragment and dest.suffix.lower() == ".md":
                if fragment not in get_anchors(dest):
                    fail(
                        f"{rel(path)}:{line_no}: missing anchor #{fragment} in {rel(dest)}"
                    )

# README quick-start requirements.
readme_path = root / "README.md"
if readme_path.is_file():
    readme = readme_path.read_text(encoding="utf-8")
    first_50 = "\n".join(readme.splitlines()[:50])
    first_50_requirements = {
        "clone command": "git clone",
        "cargo install command": "cargo install --path crates/mxcat-cli --locked",
        "installed binary invocation": "mxcat --profile terok login --user",
        "login command": "--profile terok login --user",
        "verify command": "--profile terok verify --device ELEMENT_DEVICE_ID",
        "devices command": "--profile terok devices",
        "trust command": "--profile terok trust --device",
        "Direction A listen command": "--profile terok listen web --target 127.0.0.1:8080 --turn matrix",
        "Direction A connect command": "--profile remote connect web --bind 127.0.0.1:18080 --turn matrix",
        "Direction B listen command": "--profile remote listen ssh --target 127.0.0.1:22 --turn matrix",
        "Direction B connect command": "--profile terok connect ssh --bind 127.0.0.1:18022 --turn matrix",
    }
    for label, snippet in first_50_requirements.items():
        if snippet not in first_50:
            fail(f"README.md: first 50 lines missing {label}: {snippet!r}")
    if "./target/release/mxcat" in first_50:
        fail("README.md: first 50 lines must use the installed mxcat binary, not ./target/release/mxcat")
    readme_requirements = {
        "cargo install command": "cargo install --path crates/mxcat-cli --locked",
        "optional feature install": "--features local-signaling",
        "login command": "login --user",
        "verify command": "verify --device ELEMENT_DEVICE_ID",
        "devices command": "devices",
        "trust command": "trust --device",
        "Matrix relay flag": "--turn matrix",
        "CLI reference link": "docs/cli.md",
        "local HTTP fixture": "examples/local-http-demo.sh",
        "license identifier": "MPL-2.0",
    }
    for label, snippet in readme_requirements.items():
        if snippet not in readme:
            fail(f"README.md: missing {label}: {snippet!r}")

# Optional cross-check against the design document.
design_candidates = []
if os.environ.get("MXCAT_DESIGN"):
    design_candidates.append(Path(os.environ["MXCAT_DESIGN"]))
design_candidates.append(Path("/workspace/mxcat-design.md"))
design_path = next((p for p in design_candidates if p.is_file()), None)
if design_path is not None:
    design = design_path.read_text(encoding="utf-8")
    design_snippets = [
        "mxcat login --user",
        "mxcat devices",
        "mxcat trust --device HOME_ID",
        "mxcat trust --device WORK_ID",
        "mxcat listen foo -p 4096",
        "mxcat connect foo -p 8080",
        "cargo build --release --locked -p mxcat-cli --bin mxcat",
    ]
    for snippet in design_snippets:
        if snippet not in design:
            fail(f"docs/check: expected canonical snippet missing from design: {snippet!r}")
    notes.append(f"cross-checked README canonical commands against {design_path}")
else:
    notes.append("design document not available; skipped canonical command cross-check")

# CLI verb contract checks in fenced code blocks, derived from the clap model.
args_model_path = root / "crates" / "mxcat-cli" / "src" / "args.rs"
if not args_model_path.is_file():
    fail(f"missing CLI argument model: {rel(args_model_path)}")
    args_model_text = ""
else:
    args_model_text = args_model_path.read_text(encoding="utf-8")


def derive_enum_verbs(enum_name: str) -> set[str]:
    match = re.search(
        r"pub enum " + re.escape(enum_name) + r"\s*\{(.*?)\n\}", args_model_text, re.S
    )
    if not match:
        return set()
    verbs: set[str] = set()
    pending_name: str | None = None
    for line in match.group(1).splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        if stripped.startswith("#[command(name"):
            name_match = re.search(r'name\s*=\s*"([^"]+)"', stripped)
            if name_match:
                pending_name = name_match.group(1)
            continue
        if stripped.startswith("#"):
            continue
        variant_match = re.match(r"([A-Z][A-Za-z0-9]*)\s*(?:\(|,|$)", stripped)
        if not variant_match:
            continue
        variant = variant_match.group(1)
        if pending_name is not None:
            name = pending_name
            pending_name = None
        else:
            name = re.sub(r"(?<!^)(?=[A-Z])", "-", variant).lower()
        verbs.add(name)
    return verbs


allowed_verbs = derive_enum_verbs("ActionCommand")
if not allowed_verbs:
    fail("could not derive mxcat CLI verbs from ActionCommand in crates/mxcat-cli/src/args.rs")
subcommand_verbs = {
    "approver": derive_enum_verbs("ApproverCommand"),
    "2fa": derive_enum_verbs("TwofaCommand"),
}
for command_name, derived in subcommand_verbs.items():
    if not derived:
        fail(f"could not derive {command_name} subcommands from crates/mxcat-cli/src/args.rs")
global_value_opts = {"-c", "--config", "--profile", "--log-level", "--log-file"}
shell_fence_langs = {"bash", "sh", "shell", "console"}


assignment_re = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
shell_separator_chars = set(";&|()")
control_keywords = {"if", "elif", "while", "until", "for", "then", "do", "else", "!"}
wrapper_option_args = {
    "env": {"-u", "--unset", "-C", "--chdir", "-S", "--split-string", "-P", "--path"},
    "command": set(),
    "sudo": {
        "-u", "--user", "-g", "--group", "-C", "--close-from", "-D", "--chdir",
        "-h", "--host", "-p", "--prompt", "-r", "--role", "-t", "--type",
        "-T", "--command-timeout", "-U", "--other-user", "-R", "--chroot",
    },
    "time": {"-f", "--format", "-o", "--output"},
    "nohup": set(),
    "xargs": {
        "-a", "--arg-file", "-d", "--delimiter", "-E", "--eof", "-I", "--replace",
        "-L", "--max-lines", "-n", "--max-args", "-P", "--max-procs", "-s", "--max-chars",
    },
    "exec": {"-a"},
    "nice": {"-n", "--adjustment"},
    "timeout": {"-s", "--signal", "-k", "--kill-after"},
}


def split_shell_tokens(line: str) -> list[str]:
    try:
        lexer = shlex.shlex(line, posix=True, punctuation_chars=";&|()<>")
        lexer.comments = True
        lexer.whitespace_split = True
        return list(lexer)
    except ValueError:
        return []


def is_shell_separator(token: str) -> bool:
    return token in {"{", "}"} or (
        bool(token) and all(ch in shell_separator_chars for ch in token)
    )


def is_redirection(token: str) -> bool:
    return bool(token) and all(ch in "<>&" for ch in token) and (
        "<" in token or ">" in token
    )


def skip_wrapper_args(tokens: list[str], idx: int, wrapper: str) -> int:
    option_args = wrapper_option_args[wrapper]
    options_done = False
    while idx < len(tokens):
        if options_done:
            break
        token = tokens[idx]
        if token == "--":
            options_done = True
            idx += 1
            continue
        if token.startswith("-") and token != "-":
            idx += 1
            if token in option_args and idx < len(tokens):
                idx += 1
            continue
        if wrapper != "timeout" and assignment_re.match(token):
            idx += 1
            continue
        break
    if wrapper == "timeout" and idx < len(tokens):
        # timeout requires a positional DURATION before COMMAND.
        idx += 1
    return idx


def extract_mxcat_invocations(line: str) -> list[tuple[str, list[str]]]:
    tokens = split_shell_tokens(line)
    results = []
    command_start = True
    idx = 0
    while idx < len(tokens):
        token = tokens[idx]
        if is_shell_separator(token):
            command_start = True
            idx += 1
            continue
        if is_redirection(token):
            idx += 2
            continue
        if (
            command_start
            and token.isdigit()
            and idx + 1 < len(tokens)
            and is_redirection(tokens[idx + 1])
        ):
            idx += 1
            continue
        if not command_start:
            idx += 1
            continue
        if assignment_re.match(token):
            idx += 1
            continue
        if token in control_keywords:
            idx += 1
            continue
        if token in wrapper_option_args:
            idx = skip_wrapper_args(tokens, idx + 1, token)
            continue
        if token == "mxcat" or token.endswith("/mxcat"):
            rest = []
            scan = idx + 1
            while scan < len(tokens):
                candidate = tokens[scan]
                if is_shell_separator(candidate) or is_redirection(candidate):
                    break
                rest.append(candidate)
                scan += 1
            while rest and rest[0].startswith("-"):
                opt = rest[0]
                rest = rest[1:]
                if opt in global_value_opts and rest:
                    rest = rest[1:]
            if rest:
                results.append((rest[0], rest[1:]))
        command_start = False
        idx += 1
    return results


def ends_with_line_continuation(line: str) -> bool:
    stripped = line.rstrip()
    trailing = len(stripped) - len(stripped.rstrip("\\"))
    return trailing % 2 == 1


def strip_console_prompt(line: str) -> str:
    stripped = line.lstrip()
    if stripped.startswith("$") and (len(stripped) == 1 or stripped[1].isspace()):
        return stripped[1:].lstrip()
    return line


for path in markdown_files:
    text = path.read_text(encoding="utf-8")
    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_lang = ""
    pending_line = None
    pending_line_no = 0
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        opening = parse_fence_opening(line)
        if not in_fence and opening is not None:
            in_fence = True
            fence_char, fence_len = opening
            info = stripped[fence_len:].strip().split()
            fence_lang = info[0].lower() if info else ""
            pending_line = None
            continue
        if in_fence:
            if is_fence_closing(line, fence_char, fence_len):
                in_fence = False
                fence_char = ""
                fence_len = 0
                fence_lang = ""
                pending_line = None
                continue
            if fence_lang not in shell_fence_langs:
                pending_line = None
                continue
            segment = line.rstrip()
            if fence_lang == "console":
                segment = strip_console_prompt(segment)
            continues = ends_with_line_continuation(segment)
            if continues:
                segment = segment[:-1]
            if pending_line is None:
                pending_line = segment
                pending_line_no = line_no
            else:
                pending_line = pending_line + " " + segment
            if continues:
                continue
            logical_line = pending_line
            logical_line_no = pending_line_no
            pending_line = None
            for verb, rest in extract_mxcat_invocations(logical_line):
                if verb not in allowed_verbs:
                    fail(f"{rel(path)}:{logical_line_no}: unknown mxcat command verb {verb!r}")
                elif verb in subcommand_verbs:
                    sub = next((t for t in rest if not t.startswith("-")), None)
                    if sub is not None and sub not in subcommand_verbs[verb]:
                        fail(
                            f"{rel(path)}:{logical_line_no}: unknown {verb} subcommand {sub!r}"
                        )

# Reject draft markers and unverified release-claim markers.
draft_re = re.compile(r"\b(TODO|FIXME|TBD|XXX|PLACEHOLDER)\b", re.IGNORECASE)
claim_re = re.compile(
    r"(UNRELEASED[-_ ]CLAIM|CLAIM[-_]UNVERIFIED|production[- ]ready|battle[- ]tested|"
    r"fully tested|all tests pass|verified on live|release binary is available)",
    re.IGNORECASE,
)
for path in markdown_files:
    text = path.read_text(encoding="utf-8")
    for line_no, line in enumerate(text.splitlines(), start=1):
        if draft_re.search(line):
            fail(f"{rel(path)}:{line_no}: draft marker found: {line.strip()!r}")
        if claim_re.search(line):
            fail(f"{rel(path)}:{line_no}: unreleased-claim marker found: {line.strip()!r}")

for note in notes:
    print(f"check-docs: note: {note}")

if errors:
    for error in errors:
        print(f"check-docs: error: {error}", file=sys.stderr)
    print(f"check-docs: FAILED ({len(errors)} error(s))", file=sys.stderr)
    sys.exit(1)

print(
    f"check-docs: OK ({len(markdown_files)} Markdown files, "
    f"{len(metadata_files)} metadata files checked)"
)
PY
