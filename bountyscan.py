#!/usr/bin/env python3
"""BountyScan: a small, dependency-free static scanner for common
smart-contract and JavaScript risk patterns.

It is a triage aid for bug bounty hunters, not a proof of safety.
Every finding needs human review and an empirical test before it is
reported.
"""
import argparse
import json
import os
import re
import sys

RULES = [
    {
        "id": "BS001",
        "name": "tx.origin authentication",
        "severity": "high",
        "pattern": r"\btx\.origin\b",
        "advice": "tx.origin can be spoofed through a phishing contract. Use msg.sender for authentication.",
    },
    {
        "id": "BS002",
        "name": "delegatecall to untrusted target",
        "severity": "high",
        "pattern": r"\.delegatecall\s*\(",
        "advice": "delegatecall runs foreign code in your storage context. Pin the target and review storage layout.",
    },
    {
        "id": "BS003",
        "name": "selfdestruct present",
        "severity": "medium",
        "pattern": r"\bselfdestruct\s*\(",
        "advice": "selfdestruct can permanently remove code and force-send ETH. Check who can reach it.",
    },
    {
        "id": "BS004",
        "name": "unchecked low-level call",
        "severity": "high",
        "pattern": r"^\s*[^=\n]*\.(call|send)\s*(\{|;|\()",
        "advice": "The return value of call/send is not captured. A failed transfer can pass silently.",
    },
    {
        "id": "BS005",
        "name": "external call before state update (reentrancy hint)",
        "severity": "medium",
        "pattern": r"\.call\s*\{[^}]*value\s*:",
        "advice": "Value is sent with call. Verify state is updated before the call (checks-effects-interactions) or a reentrancy guard is used.",
    },
    {
        "id": "BS006",
        "name": "hardcoded private key pattern",
        "severity": "critical",
        "pattern": r"(?i)(private[_-]?key|secret[_-]?key)\s*[:=]\s*[\"'][0-9a-fx]{32,}[\"']",
        "advice": "A key-like literal is hardcoded. Move secrets to a vault or environment variable and rotate the exposed key.",
    },
    {
        "id": "BS007",
        "name": "block.timestamp used for randomness or deadlines",
        "severity": "low",
        "pattern": r"\bblock\.timestamp\b",
        "advice": "Miners can nudge block.timestamp. Do not use it as a randomness source.",
    },
    {
        "id": "BS008",
        "name": "eval with dynamic input",
        "severity": "high",
        "pattern": r"\beval\s*\(",
        "advice": "eval executes arbitrary code. Replace it with a parser or a fixed dispatch table.",
    },
]

SOURCE_EXTENSIONS = {".sol", ".js", ".ts", ".mjs", ".cjs"}


def scan_text(text, path="<stdin>"):
    findings = []
    lines = text.splitlines()
    for rule in RULES:
        regex = re.compile(rule["pattern"])
        for number, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue
            if regex.search(line):
                findings.append(
                    {
                        "rule": rule["id"],
                        "name": rule["name"],
                        "severity": rule["severity"],
                        "file": path,
                        "line": number,
                        "code": stripped[:120],
                        "advice": rule["advice"],
                    }
                )
    findings.sort(key=lambda f: (f["file"], f["line"], f["rule"]))
    return findings


def scan_path(path):
    findings = []
    if os.path.isdir(path):
        for root, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if d not in {"node_modules", ".git", "__pycache__"}]
            for name in sorted(files):
                if os.path.splitext(name)[1] in SOURCE_EXTENSIONS:
                    findings.extend(scan_path(os.path.join(root, name)))
        return findings
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return scan_text(handle.read(), path)


def format_text(findings):
    if not findings:
        return "No findings. This is a triage aid, not a proof of safety."
    out = []
    for f in findings:
        out.append(
            f"[{f['severity'].upper()}] {f['rule']} {f['name']} "
            f"({f['file']}:{f['line']})\n    {f['code']}\n    {f['advice']}"
        )
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    summary = ", ".join(f"{k}: {counts[k]}" for k in ("critical", "high", "medium", "low") if k in counts)
    out.append(f"\n{len(findings)} finding(s): {summary}")
    out.append("Review each finding by hand and prove it with a test before reporting.")
    return "\n".join(out)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="bountyscan",
        description="Scan Solidity and JavaScript files for common risk patterns.",
    )
    parser.add_argument("paths", nargs="+", help="Files or directories to scan")
    parser.add_argument("--json", action="store_true", help="Print findings as JSON")
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Exit with code 1 when a finding at or above this severity exists",
    )
    args = parser.parse_args(argv)

    findings = []
    for path in args.paths:
        if not os.path.exists(path):
            print(f"error: no such path: {path}", file=sys.stderr)
            return 2
        findings.extend(scan_path(path))

    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        print(format_text(findings))

    if args.fail_on:
        order = {"critical": 3, "high": 2, "medium": 1, "low": 0}
        threshold = order[args.fail_on]
        if any(order[f["severity"]] >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
