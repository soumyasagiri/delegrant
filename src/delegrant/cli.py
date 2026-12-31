# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/delegrant
"""Command line: scan, accept, demo."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

from . import __version__
from .check import RULES, accept, as_dict, load_people, scan


def text_report(agents, findings) -> str:
    if not agents and not findings:
        return "No AI agents found in this repository."
    lines = []
    for f in findings:
        lines += [f"{f.level.upper():7} {f.rule}  {f.agent}", f"        {f.message}", f"        Fix: {f.fix}", ""]
    bad = {f.agent for f in findings}
    errors = sum(f.level == "error" for f in findings)
    lines.append(f"Agents checked: {len(agents)}. Clear: {sum(a.id not in bad for a in agents)}. "
                 f"Errors: {errors}. Warnings: {len(findings) - errors}.")
    return "\n".join(lines)


def _cell(value: str) -> str:
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;").replace("\n", " ").replace("\r", " ")


def markdown_report(agents, findings) -> str:
    lines = ["## Delegrant: AI agent ownership", "", f"Agents checked: {len(agents)}. Findings: {len(findings)}.", ""]
    if findings:
        lines += ["| Level | Agent | Problem |", "|---|---|---|"]
        lines += [f"| {f.level} | {_cell(f.agent)} | {_cell(f.message)} |" for f in findings]
    return "\n".join(lines) + "\n"


def sarif_report(findings) -> dict:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Delegrant", "version": __version__,
                "informationUri": "https://github.com/soumyasagiri/delegrant",
                "rules": [{"id": k, "name": n, "shortDescription": {"text": d},
                           "defaultConfiguration": {"level": lv}} for k, (n, lv, d) in RULES.items()]}},
            "results": [{
                "ruleId": f.rule, "level": f.level,
                "message": {"text": f"{f.agent}: {f.message} Fix: {f.fix}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f.path}, "region": {"startLine": 1}}}],
                "partialFingerprints": {"delegrant/v1": f"{f.rule}:{f.agent}"}} for f in findings]}]}


def _escape(value: str, prop: bool = False) -> str:
    value = value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return value.replace(":", "%3A").replace(",", "%2C") if prop else value


def github_report(findings) -> str:
    return "\n".join(f"::{f.level} file={_escape(f.path, True)},title={f.rule}::"
                     f"{_escape(f'{f.agent}: {f.message}')}" for f in findings)


def cmd_scan(args) -> int:
    root = Path(args.path)
    if not root.is_dir():
        raise ValueError(f"{root} is not a folder")
    people = load_people(Path(args.people)) if args.people else None
    agents, findings = scan(root, people, args.inactive_days, args.base)
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(sarif_report(findings), indent=2), encoding="utf-8")
    if args.format == "json":
        print(json.dumps(as_dict(agents, findings), indent=2))
    elif args.format == "github":
        if findings:
            print(github_report(findings))
        print(text_report(agents, findings).replace("\n::", "\n ::"))
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as handle:
                handle.write(markdown_report(agents, findings))
    else:
        print(text_report(agents, findings))
    failing = {"error": ("error",), "warning": ("error", "warning"), "never": ()}[args.fail_on]
    return int(any(f.level in failing for f in findings))


def cmd_accept(args) -> int:
    root = Path(args.path)
    today = dt.date.today().isoformat()
    for agent in accept(root, args.agents, args.owner, today):
        print(f"{args.owner} accepted {agent.id}, which can:")
        print("\n".join(f"  - {p}" for p in agent.powers) or "  (no declared powers)")
    print("Commit .delegrant.yml so the pipeline can check it.")
    return 0


DEMO_MCP = {"mcpServers": {
    "payments": {"command": "npx", "args": ["-y", "pay-suppliers-mcp"], "env": {"BANK_TOKEN": "x"}},
    "tickets": {"url": "https://tickets.example.com/mcp"}}}


def cmd_demo(_args) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        config = root / ".mcp.json"
        config.write_text(json.dumps(DEMO_MCP), encoding="utf-8")
        people = {"maya": ("maya", "active"), "sam": ("sam", "active")}
        accept(root, [".mcp.json#payments"], "maya", "2026-01-15")
        accept(root, [".mcp.json#tickets"], "sam", "2026-01-15")

        def show(title: str) -> None:
            print(f"\n=== {title}\n")
            print(text_report(*scan(root, people, 0)))

        show("1. Maya owns the payments agent. Sam owns tickets.")
        people["maya"] = ("maya", "left")
        show("2. Maya leaves the company. Her agent can still pay suppliers.")
        record = root / ".delegrant.yml"
        record.write_text(record.read_text(encoding="utf-8").replace("owner: maya", "owner: sam"), encoding="utf-8")
        show("3. Someone just types Sam's name over Maya's. Sam never agreed.")
        accept(root, [".mcp.json#payments"], "sam", "2026-02-01")
        show("4. Sam reviews its powers and accepts.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="delegrant", description="Find AI agents whose owner has left.")
    parser.add_argument("--version", action="version", version=f"delegrant {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("scan", help="check every AI agent in a repository")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("--people", help="CSV with person,status (active or left) and optional aliases")
    p.add_argument("--inactive-days", type=int, default=90, help="0 turns the check off (default 90)")
    p.add_argument("--base", help="branch a pull request merges into; flags changed acceptances")
    p.add_argument("--format", choices=("text", "json", "github"), default="text")
    p.add_argument("--sarif", help="also write a SARIF file here")
    p.add_argument("--fail-on", choices=("error", "warning", "never"), default="error")
    p.set_defaults(run=cmd_scan)
    p = sub.add_parser("accept", help="record that an owner accepts an agent and its current powers")
    p.add_argument("agents", nargs="+", metavar="AGENT",
                   help="agent name from `delegrant scan`, or a file to accept every agent in it")
    p.add_argument("--owner", required=True, help="GitHub handle, email or name")
    p.add_argument("--path", default=".")
    p.set_defaults(run=cmd_accept)
    p = sub.add_parser("demo", help="show a 10-second example")
    p.set_defaults(run=cmd_demo)
    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except (ValueError, OSError, yaml.YAMLError, subprocess.SubprocessError) as exc:
        print(f"delegrant: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
