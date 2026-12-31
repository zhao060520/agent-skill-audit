"""Command line interface: scan a skill folder and report risky patterns."""

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .rules import COMPILED, SEVERITY_ORDER

TEXT_SUFFIXES = {
    ".md", ".txt", ".py", ".sh", ".bash", ".zsh", ".js", ".ts",
    ".json", ".yaml", ".yml", ".toml", ".ps1", ".bat", ".cmd",
}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}
MAX_FILE_BYTES = 1_000_000


def iter_text_files(root):
    root = Path(root)
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() in TEXT_SUFFIXES:
            yield path


def scan(root):
    findings = []
    for path in iter_text_files(root):
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for lineno, line in enumerate(lines, start=1):
            for rule_id, severity, pattern, message in COMPILED:
                if pattern.search(line):
                    findings.append(
                        {
                            "rule": rule_id,
                            "severity": severity,
                            "file": str(path),
                            "line": lineno,
                            "snippet": line.strip()[:160],
                            "message": message,
                        }
                    )
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["file"], f["line"]))
    return findings


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="agent-skill-audit",
        description="Scan an agent skill folder for risky patterns before installing it.",
    )
    parser.add_argument("path", help="Skill folder (or single file) to scan")
    parser.add_argument("--json", action="store_true", help="Output findings as JSON")
    parser.add_argument(
        "--fail-on",
        choices=["low", "medium", "high"],
        default=None,
        help="Exit with code 1 if any finding is at or above this severity",
    )
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)

    if not Path(args.path).exists():
        parser.error(f"path does not exist: {args.path}")

    findings = scan(args.path)

    if args.json:
        print(json.dumps(findings, ensure_ascii=False, indent=2))
    elif not findings:
        print("No risky patterns found. Still read the skill yourself before trusting it.")
    else:
        for f in findings:
            print(f"[{f['severity'].upper()}] {f['rule']}  {f['file']}:{f['line']}")
            print(f"    {f['message']}")
            print(f"    > {f['snippet']}")
        counts = {}
        for f in findings:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        summary = ", ".join(f"{counts[s]} {s}" for s in ("high", "medium", "low") if s in counts)
        print(f"\n{len(findings)} finding(s): {summary}")

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f["severity"]] >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
