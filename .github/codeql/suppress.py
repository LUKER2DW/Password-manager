"""Leaves out of CodeQL's results the alerts reviewed in the code itself.

An alert is reviewed when the line right above it (or above the call it is an argument of) is
a comment naming its rule and saying why it is no problem there, the way CodeQL's own
suppression comments read in the languages that have them:

    // codeql[rust/cleartext-logging] The command's purpose: the password the person asked for.
    println!("{}", password.as_str());

Several rules may be named, separated by commas. A comment without a reason (at least three
words after the brackets) leaves the alert in, so every exception says why it is one, in a
commit someone can read. CodeQL has no such comments for Rust yet, so this reads them for
every language the workflow analyses.

One more thing is left out: an alert inside a Rust file's top-level `#[cfg(test)]` module.
Test code is never analysed (the extractor runs with cfg `test` off), but a file the Linux
runner doesn't compile, such as a Windows-only module, is read without any cfg, its tests
included. Nothing else is left out: an alert in a file this can't read, or with no comment
above it outside a test module, stays.

Usage: suppress.py <folder of .sarif files> [<source root>]
"""

import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlparse

COMMENT = re.compile(
    r"^\s*(?://|#|/\*|\*(?=\s)|--)\s*codeql\[([^\]]+)\]\s*[:\-–—]?\s*(.*)$"
)
MIN_REASON_WORDS = 3
# A comment line: `//`, `#` (not a Rust attribute), or a block comment's `*` followed by a
# space, `/` or nothing (not a dereference such as `*total += 1;`).
PLAIN_COMMENT = re.compile(r"^\s*(?://|#(?!!?\[)|\*(?:\s|/|$))")
# What may stand between a comment and the code it is about: a Java annotation (`@Override`)
# or a Rust attribute (`#[allow(...)]`), alone on its line.
ATTRIBUTE = re.compile(r"^\s*(?:@[A-Za-z_][\w.]*(?:\(.*\))?|#!?\[.*\])\s*$")
TEST_CFG = re.compile(r"^#\[cfg\((?:all\()?test\b")
TOP_MODULE = re.compile(r"^(?:pub(?:\([\w:]+\))? )?mod \w+ \{\s*$")


def test_modules(lines: list[str]) -> list[tuple[int, int]]:
    """The 1-based line spans of a Rust file's top-level `#[cfg(test)] mod … { … }` blocks:
    from the attribute to the `}` that closes the module at the start of a line."""
    spans = []
    index = 0
    while index < len(lines):
        if TEST_CFG.match(lines[index]):
            start = index
            index += 1
            while index < len(lines) and (
                not lines[index].strip() or lines[index].startswith("#[")
            ):
                index += 1
            if index < len(lines) and TOP_MODULE.match(lines[index]):
                end = index + 1
                while end < len(lines) and lines[end].rstrip() != "}":
                    end += 1
                if end < len(lines):
                    spans.append((start + 1, end + 1))
                    index = end
        index += 1
    return spans


def source_path(root: Path, result: dict) -> Path | None:
    try:
        location = result["locations"][0]["physicalLocation"]
        uri = location["artifactLocation"]["uri"]
    except (KeyError, IndexError, TypeError):
        return None
    parsed = urlparse(uri)
    path = unquote(parsed.path if parsed.scheme == "file" else uri)
    candidate = Path(path) if parsed.scheme == "file" else root / path
    try:
        candidate = candidate.resolve()
        candidate.relative_to(root)
    except (OSError, ValueError):
        return None
    return candidate if candidate.is_file() else None


def start_line(result: dict) -> int | None:
    try:
        return int(result["locations"][0]["physicalLocation"]["region"]["startLine"])
    except (KeyError, IndexError, TypeError, ValueError):
        return None


def comment_above(lines: list[str], line: int) -> re.Match | None:
    """The review comment above `line` (1-based): on the line right above it, or right above
    the statement it is part of. CodeQL points a multi-line call's alert at an argument, so
    the lines above it that open the call (ending in an open bracket or a comma) are passed
    over, and so are a Java annotation or a Rust attribute between the comment and the code; a
    blank line or one that ends a statement or a block stops the search."""
    index = line - 2
    for _ in range(8):
        if index < 0 or index >= len(lines):
            return None
        text = lines[index]
        found = COMMENT.match(text)
        if found:
            return found
        # A review comment may run over several lines: its later lines are plain comments.
        if PLAIN_COMMENT.match(text) or ATTRIBUTE.match(text):
            index -= 1
            continue
        if not text.rstrip().endswith(("(", "[", ",")):
            return None
        index -= 1
    return None


def reviewed(lines: list[str], line: int, rule: str) -> tuple[bool, str]:
    """Whether the comment above `line` (1-based) reviews `rule`, and its reason."""
    found = comment_above(lines, line)
    if not found:
        return False, ""
    rules = {name.strip() for name in found.group(1).split(",")}
    reason = found.group(2).strip().rstrip("*/").strip()
    if rule not in rules:
        return False, ""
    if len(reason.split()) < MIN_REASON_WORDS:
        return False, f"{rule}: a reason is missing"
    return True, reason


def main() -> int:
    if len(sys.argv) not in (2, 3):
        print(__doc__, file=sys.stderr)
        return 2
    folder = Path(sys.argv[1])
    root = Path(sys.argv[2] if len(sys.argv) == 3 else os.getcwd()).resolve()
    cache: dict[Path, list[str]] = {}
    tests: dict[Path, list[tuple[int, int]]] = {}
    left_out: list[tuple[str, str, int, str]] = []
    kept_in: list[tuple[str, int, str]] = []

    for sarif in sorted(folder.glob("*.sarif")):
        data = json.loads(sarif.read_text(encoding="utf-8"))
        for run in data.get("runs", []):
            results = run.get("results", [])
            keep = []
            for result in results:
                rule = result.get("ruleId") or result.get("rule", {}).get("id", "")
                path = source_path(root, result)
                line = start_line(result)
                if path is None or line is None or not rule:
                    keep.append(result)
                    continue
                if path not in cache:
                    cache[path] = path.read_text(encoding="utf-8", errors="replace").splitlines()
                shown = path.relative_to(root).as_posix()
                if path.suffix == ".rs":
                    if path not in tests:
                        tests[path] = test_modules(cache[path])
                    if any(first <= line <= last for first, last in tests[path]):
                        left_out.append((rule, shown, line, "Test code (a #[cfg(test)] module)."))
                        continue
                ok, reason = reviewed(cache[path], line, rule)
                if ok:
                    left_out.append((rule, shown, line, reason))
                else:
                    keep.append(result)
                    if reason:
                        kept_in.append((shown, line, reason))
            run["results"] = keep
        sarif.write_text(json.dumps(data), encoding="utf-8")

    report = ["### CodeQL alerts reviewed in the code", ""]
    if left_out:
        report += ["| Rule | Place | Reason |", "|---|---|---|"]
        report += [f"| `{r}` | `{p}:{n}` | {why} |" for r, p, n, why in left_out]
    else:
        report.append("None.")
    if kept_in:
        report += ["", "Comments that leave their alert in (no reason given):", ""]
        report += [f"- `{p}:{n}`: {why}" for p, n, why in kept_in]
    text = "\n".join(report) + "\n"
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as out:
            out.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
