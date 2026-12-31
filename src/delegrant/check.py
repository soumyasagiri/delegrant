# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/delegrant
"""Ownership rules: who owns each agent, and did they accept what it can do now?"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import json
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

import yaml

from .discover import Agent, discover

RECORD = ".delegrant.yml"
RULES = {
    "DG001": ("owner-left", "error", "The agent still works, but its owner has left"),
    "DG002": ("no-owner", "warning", "Nobody has accepted this agent"),
    "DG003": ("powers-changed", "error", "The agent's powers changed after the owner accepted them"),
    "DG004": ("owner-not-accepted", "error", "The owner was changed, but the new owner never accepted"),
    "DG005": ("owner-inactive", "warning", "The owner has not committed here recently"),
    "DG006": ("record-changed", "warning", "This pull request changes who accepted an agent"),
    "DG007": ("unreadable", "warning", "An agent file could not be read, so it was not checked"),
}


@dataclass
class Finding:
    rule: str
    level: str
    agent: str
    path: str
    message: str
    fix: str


def fingerprint(agent_id: str, owner: str, accepted_on: str, powers: list[str]) -> str:
    """Bind the owner, the date and the powers, so none can change alone."""
    body = json.dumps([agent_id, norm(owner), accepted_on, sorted(powers)], separators=(",", ":"))
    return "sha256:" + hashlib.sha256(body.encode()).hexdigest()


def norm(person: str) -> str:
    return str(person).strip().lstrip("@").casefold()


def load_record_text(text: str) -> dict:
    data = yaml.safe_load(text) or {}
    agents = data.get("agents") if isinstance(data, dict) else None
    if agents is None:
        agents = {}
    if not isinstance(agents, dict) or not all(isinstance(v, dict) for v in agents.values()):
        raise ValueError(f"{RECORD} must have an 'agents' mapping")
    return agents


def load_record(root: Path) -> dict:
    path = root / RECORD
    return load_record_text(path.read_text(encoding="utf-8")) if path.exists() else {}


def save_record(root: Path, agents: dict) -> None:
    text = ("# Who accepted each AI agent, and the powers they accepted.\n"
            "# Change this with `delegrant accept`, not by hand. Protect it with CODEOWNERS.\n")
    text += yaml.safe_dump({"version": 1, "agents": dict(sorted(agents.items()))},
                           sort_keys=False, allow_unicode=True, width=1000)
    (root / RECORD).write_text(text, encoding="utf-8")


def load_people(path: Path) -> dict[str, tuple[str, str]]:
    """CSV with person,status and an optional space-separated aliases column."""
    people = {}
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or not {"person", "status"} <= set(reader.fieldnames):
            raise ValueError(f"{path} needs a header row with person,status")
        for row in reader:
            status = (row.get("status") or "").strip().casefold()
            if status not in ("active", "left"):
                raise ValueError(f"{path} line {reader.line_num}: status must be active or left")
            person = (row.get("person") or "").strip()
            for name in [person, *(row.get("aliases") or "").split()]:
                people[norm(name)] = (person, status)
    return people


def _git(root: Path, *args: str) -> str | None:
    try:
        return subprocess.run(["git", "-C", str(root), *args], capture_output=True,
                              check=True).stdout.decode("utf-8", "replace")
    except (OSError, subprocess.CalledProcessError):
        return None


def last_seen(root: Path) -> dict[str, int] | None:
    """Newest commit time per author name, email and GitHub handle. None if history is partial."""
    if (_git(root, "rev-parse", "--is-shallow-repository") or "true").strip() != "false":
        return None
    seen: dict[str, int] = {}
    for line in (_git(root, "log", "--format=%at%x00%ae%x00%an") or "").splitlines():
        when, email, name = line.split("\0")
        keys = {norm(email), norm(name)}
        if email.endswith("@users.noreply.github.com"):
            keys.add(norm(email.split("@")[0].split("+")[-1]))
        for key in keys:
            seen[key] = max(seen.get(key, 0), int(when))
    return seen


def last_changed_by(root: Path, path: str) -> tuple[str, str] | None:
    """Name and email of the last person, not bot, to change a file."""
    for line in (_git(root, "log", "-20", "--format=%an%x00%ae", "--", path) or "").splitlines():
        name, email = line.split("\0")
        if "[bot]" not in name + email and email not in ("noreply@github.com", "actions@github.com"):
            return name, email
    return None


def scan(root: Path, people: dict | None = None, inactive_days: int = 90,
         base: str | None = None, now: float | None = None) -> tuple[list[Agent], list[Finding]]:
    agents, unreadable = discover(root)
    record = load_record(root)
    seen = last_seen(root) if inactive_days else None
    now = now if now is not None else dt.datetime.now(dt.timezone.utc).timestamp()
    findings: list[Finding] = []

    def add(rule: str, agent: str, path: str, message: str, fix: str) -> None:
        findings.append(Finding(rule, RULES[rule][1], agent, path, message, fix))

    for agent in agents:
        accept = f"delegrant accept '{agent.id}' --owner NAME"
        entry = record.get(agent.id)
        if not entry or not entry.get("owner"):
            who, email = last_changed_by(root, agent.path) or (None, "")
            hint = f" Last changed by {who}." if who else ""
            left = (people or {}).get(norm(email)) or (people or {}).get(norm(who or ""))
            if left and left[1] == "left":
                add("DG001", agent.id, agent.path,
                    f"No owner on record, and {who}, who last changed it, has left.", accept)
            else:
                add("DG002", agent.id, agent.path, f"Nobody has accepted this agent.{hint}", accept)
            continue

        owner = str(entry["owner"])
        accepted = [str(p) for p in entry.get("powers") or []]
        on = str(entry.get("accepted_on", ""))
        status = (people or {}).get(norm(owner))
        if status and status[1] == "left":
            add("DG001", agent.id, agent.path, f"{owner} owns this agent and has left.", accept)
        if entry.get("fingerprint") != fingerprint(agent.id, owner, on, accepted):
            add("DG004", agent.id, agent.path,
                f"The record names {owner}, but it was edited without an acceptance.", accept)
        elif sorted(accepted) != agent.powers:
            gained = sorted(set(agent.powers) - set(accepted))
            lost = sorted(set(accepted) - set(agent.powers))
            change = "; ".join(filter(None, [
                "added: " + ", ".join(gained) if gained else "",
                "removed: " + ", ".join(lost) if lost else ""]))
            add("DG003", agent.id, agent.path, f"Changed since {owner} accepted it ({change}).", accept)
        if seen is not None and not status:
            when = seen.get(norm(owner))
            if when is not None and now - when > inactive_days * 86400:
                days = int((now - when) // 86400)
                add("DG005", agent.id, agent.path,
                    f"{owner} last committed here {days} days ago. Are they still responsible?", accept)

    if base:
        merge_base = (_git(root, "merge-base", base, "HEAD") or "").strip()
        if not merge_base:
            raise ValueError(f"cannot compare with {base}; check out full history (fetch-depth: 0)")
        old_text = _git(root, "show", f"{merge_base}:{RECORD}")
        old = load_record_text(old_text) if old_text else {}
        for key in sorted(set(old) | set(record)):
            if old.get(key) != record.get(key):
                owner = (record.get(key) or {}).get("owner", "nobody")
                add("DG006", key, RECORD, f"This pull request changes the acceptance (owner now: {owner}).",
                    f"Ask {owner} to review this pull request.")
    for path, reason in unreadable:
        add("DG007", path, path, f"Could not be read ({reason}).", "Fix the file's syntax.")
    order = {"error": 0, "warning": 1}
    findings.sort(key=lambda f: (order[f.level], f.path, f.agent, f.rule))
    return agents, findings


def accept(root: Path, ids: list[str], owner: str, today: str) -> list[Agent]:
    agents, _ = discover(root)
    by_id = {a.id: a for a in agents}
    if not owner.strip():
        raise ValueError("--owner cannot be empty")
    # A file path stands for every agent defined in that file.
    ids = [x for i in ids for x in ([i] if i in by_id else [a.id for a in agents if a.path == i] or [i])]
    missing = [i for i in ids if i not in by_id]
    if missing:
        raise ValueError(f"no such agent: {', '.join(missing)}. Run `delegrant scan` for the names.")
    record = load_record(root)
    for agent_id in ids:
        powers = by_id[agent_id].powers
        record[agent_id] = {"owner": owner, "accepted_on": today, "powers": powers,
                            "fingerprint": fingerprint(agent_id, owner, today, powers)}
    save_record(root, record)
    return [by_id[i] for i in ids]


def as_dict(agents: list[Agent], findings: list[Finding]) -> dict:
    return {"agents": [asdict(a) for a in agents], "findings": [asdict(f) for f in findings]}
