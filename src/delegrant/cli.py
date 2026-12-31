# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/delegrant
"""Command line: scan, accept, decline, status, handover, forget, k8s, demo."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

from . import __version__
from .check import RULES, accept, as_dict, currently_accepted, decline, forget, gone, load_people, load_record, norm, same_person, scan
from .handover import accept_groups, decline_groups, keys_report, plan, report
from .k8s import PREFIX, UNSET, check_running, policy_yaml
from .status import OPEN, status, status_text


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
    for agent in accept(root, args.agents, args.owner, today, args.until, args.without, args.reason or ""):
        print(f"{args.owner} accepted {agent.id}{f' until {args.until}' if args.until else ''}, which can:")
        print("\n".join(f"  - {p}{'   (refused: remove it from the agent)' if p in args.without else ''}"
                        for p in agent.powers) or "  (no declared powers)")
    print("Commit .delegrant.yml so the pipeline can check it.")
    return 0


def outcome(done: list[tuple[str, str]]) -> str:
    """What a refusal leads to, for these agents."""
    owners = sorted({owner for _, owner in done if owner})
    lines = ["", "What happens once .delegrant.yml is committed:"]
    if owners:
        lines.append(f"  Still on record as owner: {', '.join(owners)}. Nothing below applies while they are in charge.")
    lines.append("  Pipeline     the check fails, so changes do not merge where the check is required")
    if any(agent_id.startswith(PREFIX) for agent_id, _ in done):
        lines.append("  Kubernetes   new starts are refused after the next policy refresh")
    lines += ["  Running now  it keeps running until someone stops it",
              "Next: name someone else, use a deputy with --until, or shut the agent down and delete its keys."]
    return "\n".join(lines)


def cmd_decline(args) -> int:
    today = dt.date.today().isoformat()
    people = load_people(Path(args.people)) if args.people else None
    done = decline(Path(args.path), args.agents, args.owner, args.reason, today, people)
    for agent_id, owner in done:
        print(f"{args.owner} declined {agent_id}. " + (
            f"{owner} is still on record as its owner." if owner else "It has no owner, so the check fails until it has one."))
    print(outcome(done))
    return 0


def cmd_status(args) -> int:
    people = load_people(Path(args.people)) if args.people else None
    rows = status(Path(args.path), people, dt.date.today().isoformat(), args.claim_days)
    print(json.dumps(rows, indent=2) if args.format == "json" else
          status_text(rows, 10**9 if args.all else 20, args.format == "markdown"))
    return int(args.check and any(r["state"] in OPEN for r in rows))


def cmd_forget(args) -> int:
    for line in forget(Path(args.path), args.agents):
        print(f"This also removed a refusal. If the agent was only renamed, tell its next owner. {line}")
    print(f"Removed {len(args.agents)} from .delegrant.yml. Commit that file.")
    return 0


def cmd_handover(args) -> int:
    root = Path(args.path)
    people = load_people(Path(args.people)) if args.people else None
    groups = plan(root, args.leaver, people)
    if args.keys and groups:
        print(keys_report(groups, args.leaver))
        return 0
    if args.accept and args.decline:
        raise ValueError("give --accept or --decline, not both at once")
    if args.decline:
        if not args.to:
            raise ValueError("--decline needs --to, the person who was asked")
        done = decline_groups(root, groups, args.decline, args.to, args.reason or "", dt.date.today().isoformat(), people)
        print(f"{args.to} declined {len(done)} agents.")
        print(outcome(done))
        return 0
    if not args.accept:
        print(report(groups, args.leaver, 10**9 if args.all else 5, load_record(root)))
        if not groups:
            return 1
        left = gone((people or {}).get(norm(args.leaver)), dt.date.today().isoformat())
        print("\nThe check blocks all of these until someone accepts them." if left else
              f"\nNOT BLOCKED YET: list {args.leaver} as left in your people file and give it with --people.")
        if groups:
            print(f"\nTo accept some: delegrant handover {args.leaver} --to NAME --accept ID [ID ...]")
            print("To refuse some, add --decline ID --reason TEXT instead of --accept.")
            print("For work that cannot wait, a deputy can accept it for a few days with --until YYYY-MM-DD.")
        return 0
    if not args.to:
        raise ValueError("--accept needs --to, the person taking over")
    if norm(args.to) in same_person(args.leaver, people) or ((people or {}).get(norm(args.to)) or ("", ""))[1] == "left":
        raise ValueError(f"{args.to} is leaving or has left, so they cannot take over")
    done = accept_groups(root, groups, args.accept, args.to, dt.date.today().isoformat(), args.until,
                         args.without, args.reason or "")
    left = sum(len(g.agents) for g in groups) - len(done)
    print(f"{args.to} accepted {len(done)} agents{f' until {args.until}' if args.until else ''}. "
          f"{left} still have no current owner.")
    for power in args.without:
        print(f"Refused: {power}. The check fails for the agents that have it until it is removed.")
    print("Commit .delegrant.yml so the pipeline and the cluster can check it.")
    return 0


def cmd_k8s(args) -> int:
    people = load_people(Path(args.people)) if args.people else None
    accepted: dict[str, list[str]] = {}
    for path in args.path or ["."]:
        for agent_id, powers in currently_accepted(Path(path), people, strict=args.strict, exact=args.what == "policy",
                                                 export=args.export_command).items():
            written = agent_id
            if agent_id.startswith(UNSET):
                if not args.namespace:
                    print(f"delegrant: skipped {agent_id}: its file names no namespace. Add --namespace NAME.",
                          file=sys.stderr)
                    continue
                agent_id = f"{PREFIX}{args.namespace}/{agent_id[len(UNSET):]}"
            if any(p.startswith("hidden ") for p in powers):
                print(f"delegrant: left out {agent_id}, so its new pods will be refused: its command or storage seems to "
                      "hold a secret, which would be copied into the policy. Move it to a Kubernetes Secret, or use "
                      f"--export-command {shlex.quote(written)} if it is not a secret.", file=sys.stderr)
                continue
            if agent_id in accepted:
                raise ValueError(f"{agent_id} is accepted in more than one repository; keep it in one")
            accepted[agent_id] = powers
    if args.what == "policy":
        fresh = ""
        if args.refresh_hours:
            end = dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=args.refresh_hours)
            fresh = end.strftime("%Y-%m-%dT%H:%M:%SZ")
        print(policy_yaml(accepted, "Warn" if args.warn_only else "Deny", fresh,
                          args.allow_image, args.not_agent), end="")
        return 0
    problems = check_running(sys.stdin.read(), accepted, args.allow_image, args.not_agent)
    for name, why in problems:
        print(f"ERROR   {name}\n        {why}")
    print(f"Running pods with no current acceptance: {len(problems)}.")
    return int(bool(problems))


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

        jobs = [("invoice-reader", "Read, Grep"), ("ticket-writer", "Read, Write"), ("supplier-payments", "Read, pay_invoice"),
                ("report-mailer", "Read, send_email"), ("build-helper", "Read, Bash")]
        folder = root / ".claude" / "agents"
        folder.mkdir(parents=True)
        for i in range(200):
            name, tools = jobs[i % len(jobs)]
            (folder / f"{name}-{i // len(jobs) + 1}.md").write_text(f"---\nname: {name}\ntools: {tools}\n---\n",
                                                                    encoding="utf-8")
        accept(root, [a.id for a in scan(root, None, 0)[0] if a.path.startswith(".claude")], "maya", "2026-01-15")
        groups = plan(root, "maya")
        print(f"\n=== 5. Maya also left {sum(len(g.agents) for g in groups)} helpers. Sam gets {len(groups)} decisions.\n")
        for g in groups:
            print(f"  [{g.id}] {len(g.agents):>3} agents that can: {'; '.join(g.risks) or 'only read'}")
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
    p.add_argument("--until", metavar="YYYY-MM-DD", help="make the acceptance temporary")
    p.add_argument("--without", action="append", default=[], metavar="POWER",
                   help="refuse this power and accept the rest; repeat for several")
    p.add_argument("--reason", help="why; needed with --without")
    p.set_defaults(run=cmd_accept)
    p = sub.add_parser("decline", help="record that someone was asked to take an agent and said no")
    p.add_argument("agents", nargs="+", metavar="AGENT")
    p.add_argument("--owner", required=True, help="the person who declines")
    p.add_argument("--reason", required=True)
    p.add_argument("--people", help="CSV, so that other names of the same person are recognised")
    p.add_argument("--path", default=".")
    p.set_defaults(run=cmd_decline)
    p = sub.add_parser("status", help="what is accepted, refused, and still waiting for a decision")
    p.add_argument("--people", help="CSV with person,status and optional aliases,since")
    p.add_argument("--claim-days", type=int, default=14, metavar="N",
                   help="after N days without an owner, advise shutting the agent down (default 14)")
    p.add_argument("--format", choices=("text", "markdown", "json"), default="text")
    p.add_argument("--check", action="store_true", help="exit with 1 if something needs a decision")
    p.add_argument("--all", action="store_true", help="list every agent")
    p.add_argument("--path", default=".")
    p.set_defaults(run=cmd_status)
    p = sub.add_parser("forget", help="remove the record of an agent that no longer exists")
    p.add_argument("agents", nargs="+")
    p.add_argument("--path", default=".")
    p.set_defaults(run=cmd_forget)
    p = sub.add_parser("handover", help="someone is leaving: turn their agents into a few decisions")
    p.add_argument("leaver", help="GitHub handle, email or name of the person leaving")
    p.add_argument("--to", help="the person taking over")
    p.add_argument("--accept", nargs="+", metavar="ID", help="decisions to accept, from the list this command prints")
    p.add_argument("--decline", nargs="+", metavar="ID", help="decisions that the person in --to refuses")
    p.add_argument("--reason", help="why; needed when refusing")
    p.add_argument("--without", action="append", default=[], metavar="POWER",
                   help="with --accept: refuse this power and accept the rest")
    p.add_argument("--until", metavar="YYYY-MM-DD", help="make the acceptance temporary")
    p.add_argument("--people", help="CSV with person,status and optional aliases")
    p.add_argument("--keys", action="store_true", help="list the long-lived keys to replace, each one once")
    p.add_argument("--all", action="store_true", help="list every agent")
    p.add_argument("--path", default=".")
    p.set_defaults(run=cmd_handover)
    p = sub.add_parser("k8s", help="Kubernetes: write the cluster policy, or check running pods")
    p.add_argument("what", choices=("policy", "check"),
                   help="policy prints YAML for kubectl apply; check reads `kubectl get pods -A -o json`")
    p.add_argument("--people", help="CSV with person,status and optional aliases")
    p.add_argument("--warn-only", action="store_true", help="policy: warn instead of blocking")
    p.add_argument("--strict", action="store_true",
                   help="count an acceptance only if its owner is the author of the commit that recorded it")
    p.add_argument("--namespace", help="where files that name no namespace are deployed")
    p.add_argument("--allow-image", action="append", default=[], metavar="IMAGE",
                   help="a shared helper image your platform adds to pods, such as a proxy; repeat for several")
    p.add_argument("--not-agent", action="append", default=[], metavar="NAMESPACE/ACCOUNT",
                   help="an ordinary workload in an enforced namespace; repeat for several")
    p.add_argument("--export-command", action="append", default=[], metavar="AGENT",
                   help="policy: include this agent although its command looks as if it holds a secret")
    p.add_argument("--refresh-hours", type=int, default=0, metavar="N",
                   help="policy: refuse new agents if this policy is not refreshed within N hours")
    p.add_argument("--path", action="append", help="a repository checkout; repeat for several (default: here)")
    p.set_defaults(run=cmd_k8s)
    p = sub.add_parser("demo", help="show a 10-second example")
    p.set_defaults(run=cmd_demo)
    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except (ValueError, OSError, TypeError, AttributeError, KeyError, yaml.YAMLError, subprocess.SubprocessError) as exc:
        print(f"delegrant: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
