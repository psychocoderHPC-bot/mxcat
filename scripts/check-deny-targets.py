#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Assert deny.toml graph targets cover every CI cross-compilation target.

Extracts cargo `--target` invocations and workflow `targets:` declarations from
the CI workflow and checks that deny.toml [graph].targets includes each triple.
Comments are ignored. Quoted values are accepted; variable, malformed, or
missing target declarations fail closed.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent

TARGET_FLAG_RE = re.compile(r"(?<![\w-])--target(?=[=\s]|$)")
TARGET_VALUE_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
TARGETS_KEY_RE = re.compile(r"^(?P<indent>[ \t]*)targets\s*:\s*(?P<value>.*)$")


def strip_yaml_comment(line: str) -> str:
    quote = ""
    escaped = False
    for index, char in enumerate(line):
        if quote == '"':
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quote = ""
            continue
        if quote == "'":
            if char == "'":
                quote = ""
            continue
        if char in "\"'":
            quote = char
        elif char == "#" and (index == 0 or line[index - 1] in " \t;&|()"):
            return line[:index]
    return line


def logical_lines(text: str) -> list[tuple[int, str]]:
    lines: list[tuple[int, str]] = []
    buffer = ""
    start = 1
    for number, raw in enumerate(text.splitlines(), 1):
        line = strip_yaml_comment(raw)
        if buffer:
            buffer = buffer.rstrip() + " " + line.lstrip()
        else:
            start = number
            buffer = line
        stripped = buffer.rstrip()
        if stripped.endswith("\\"):
            buffer = stripped[:-1]
            continue
        lines.append((start, buffer))
        buffer = ""
    if buffer:
        lines.append((start, buffer))
    return lines


def strip_quotes(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def split_commas(value: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    quote = ""
    escaped = False
    for char in value:
        if quote == '"':
            current.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quote = ""
            continue
        if quote == "'":
            current.append(char)
            if char == "'":
                quote = ""
            continue
        if char in "\"'":
            quote = char
            current.append(char)
        elif char == ",":
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    parts.append("".join(current))
    return parts


def parse_inline_values(value: str) -> list[str] | None:
    value = value.strip()
    if value.startswith("["):
        if not value.endswith("]"):
            return None
        value = value[1:-1].strip()
        if not value:
            return []
    return [strip_quotes(part.strip()) for part in split_commas(value)]


def read_shell_word(text: str, index: int) -> tuple[str, bool]:
    if text.startswith("${{", index):
        end = text.find("}}", index + 3)
        if end != -1:
            return text[index : end + 2], True
    if text[index] in "'\"":
        quote = text[index]
        index += 1
        chars: list[str] = []
        escaped = False
        while index < len(text):
            char = text[index]
            if quote == '"' and escaped:
                chars.append(char)
                escaped = False
            elif quote == '"' and char == "\\":
                escaped = True
            elif char == quote:
                return "".join(chars), True
            else:
                chars.append(char)
            index += 1
        return "".join(chars), False
    end = index
    while end < len(text) and text[end] not in " \t;|&()":
        end += 1
    return text[index:end], True


def classify_target(
    raw: str,
    discovered: set[str],
    unresolved: set[str],
) -> None:
    value = strip_quotes(raw.strip())
    if not value:
        unresolved.add("<missing>")
        return
    if value.startswith("-") or not TARGET_VALUE_RE.fullmatch(value):
        unresolved.add(value)
        return
    discovered.add(value)


def analyze_ci(ci_path: Path) -> tuple[list[str], list[str]]:
    text = ci_path.read_text(encoding="utf-8")
    discovered: set[str] = set()
    unresolved: set[str] = set()

    for _, line in logical_lines(text):
        for match in TARGET_FLAG_RE.finditer(line):
            index = match.end()
            if index < len(line) and line[index] == "=":
                index += 1
            while index < len(line) and line[index] in " \t":
                index += 1
            if index >= len(line) or line[index] in ";|&)":
                unresolved.add("<missing>")
                continue
            raw, closed = read_shell_word(line, index)
            if not closed:
                unresolved.add(raw.strip() or "<missing>")
                continue
            classify_target(raw, discovered, unresolved)

    comment_free = [strip_yaml_comment(line) for line in text.splitlines()]
    index = 0
    while index < len(comment_free):
        line = comment_free[index]
        match = TARGETS_KEY_RE.match(line)
        if not match:
            index += 1
            continue
        base_indent = len(match.group("indent"))
        value = match.group("value").strip()
        if value.startswith(("|", ">")):
            unresolved.add(value)
            index += 1
            continue
        if value:
            parsed = parse_inline_values(value)
            if parsed is None:
                unresolved.add(value)
            else:
                for item in parsed:
                    classify_target(item, discovered, unresolved)
            index += 1
            continue
        next_index = index + 1
        while next_index < len(comment_free):
            item_line = comment_free[next_index]
            if not item_line.strip():
                next_index += 1
                continue
            indent = len(item_line) - len(item_line.lstrip(" \t"))
            stripped = item_line.lstrip(" \t")
            if indent < base_indent or (
                indent == base_indent and not stripped.startswith("-")
            ):
                break
            if not stripped.startswith("-"):
                break
            item = stripped[1:].strip()
            if item:
                classify_target(item, discovered, unresolved)
            else:
                unresolved.add("<missing>")
            next_index += 1
        index = next_index

    return sorted(discovered), sorted(unresolved)


def ci_targets(ci_path: Path) -> list[str]:
    discovered, _ = analyze_ci(ci_path)
    return discovered


def deny_targets(deny_path: Path) -> tuple[list[str], bool]:
    data = tomllib.loads(deny_path.read_text(encoding="utf-8"))
    graph = data.get("graph", {})
    targets = [str(item) for item in graph.get("targets", [])]
    all_features = bool(graph.get("all-features", False))
    return targets, all_features


def evaluate(ci_path: Path, deny_path: Path) -> dict:
    discovered, unresolved = analyze_ci(ci_path)
    configured, all_features = deny_targets(deny_path)
    missing = sorted(set(discovered) - set(configured))
    errors: list[str] = []
    if not discovered:
        errors.append("no CI target declarations found")
    if unresolved:
        errors.append(
            "unresolved CI target declarations: " + ", ".join(unresolved)
        )
    if not all_features:
        errors.append("deny.toml [graph].all-features is not true")
    ok = not missing and all_features and bool(discovered) and not unresolved
    return {
        "schema": 1,
        "status": "PASS" if ok else "FAIL",
        "ci_targets": discovered,
        "unresolved_targets": unresolved,
        "deny_targets": configured,
        "missing_deny_targets": missing,
        "all_features": all_features,
        "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ci", default=str(REPO / ".github" / "workflows" / "ci.yml"))
    parser.add_argument("--deny", default=str(REPO / "deny.toml"))
    parser.add_argument("--out", help="write JSON result")
    args = parser.parse_args()

    result = evaluate(Path(args.ci), Path(args.deny))
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        message = (
            f"deny-targets: {result['status']} ci={result['ci_targets']} "
            f"missing={result['missing_deny_targets']}"
        )
        if result["unresolved_targets"]:
            message += f" unresolved={result['unresolved_targets']}"
        print(message)
    else:
        sys.stdout.write(text)
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
