# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/delegrant
"""Ownership rules: who owns each agent, and did they accept what it can do now?"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import json
import re
import secrets
import shlex
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

import yaml

from .discover import Agent, clean, discover, seal

RECORD = ".delegrant.yml"
RULES = {
    "DG001": ("owner-left", "error", "The agent still works, but its owner has left"),
    "DG002": ("no-owner", "warning", "Nobody has accepted this agent"),
    "DG003": ("powers-changed", "error", "The agent's powers changed after the owner accepted them"),
    "DG004": ("owner-not-accepted", "error", "The owner was changed, but the new owner never accepted"),
    "DG005": ("owner-inactive", "warning", "The owner has not committed here recently"),
    "DG006": ("record-changed", "warning", "This pull request changes who accepted an agent"),
    "DG007": ("unreadable", "warning", "An agent file could not be read, so it was not checked"),
    "DG008": ("expired", "error", "A temporary acceptance has run out"),
    "DG010": ("not-found", "error", "An accepted agent can no longer be found"),
    "DG011": ("declined", "error", "Someone was asked to take over and refused, and nobody else has accepted"),
    "DG009": ("accepted-by-other", "warning", "Someone other than the owner recorded the acceptance"),
}


@dataclass
class Finding:
    rule: str
    level: str
    agent: str
    path: str
    message: str
    fix: str


def fingerprint(agent_id: str, owner: str, accepted_on: str, powers: list[str], until: str = "",
                renewed: str = "") -> str:
    """Bind the owner, the dates and the powers, so none can change alone."""
    fields = [agent_id, norm(owner), accepted_on, sorted(powers)] + ([until] if until or renewed else []) + ([renewed] if renewed else [])
    body = json.dumps(fields, separators=(",", ":"))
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
    for name, entry in agents.items():
        if not isinstance(name, str):
            raise ValueError(f"{RECORD}: the agent name {name} must be text")
        lists = [entry.get(k) or [] for k in ("powers", "refused", "declined")]
        if not all(isinstance(x, list) for x in lists) or not all(isinstance(d, dict) for d in lists[2]):
            raise ValueError(f"{RECORD}: the entry for {clean(str(name))} is malformed")
        if entry.get("until") and not is_date(str(entry["until"])):
            raise ValueError(f"{RECORD}: until must be a date in the entry for {clean(str(name))}")
    return agents


def is_date(text: str) -> bool:
    try:
        return bool(re.fullmatch(r"\d{4}-\d\d-\d\d", text)) and bool(dt.date.fromisoformat(text))
    except ValueError:
        return False


def load_record(root: Path) -> dict:
    path = root / RECORD
    return load_record_text(path.read_text(encoding="utf-8")) if path.exists() else {}


def save_record(root: Path, agents: dict) -> None:
    text = ("# Who accepted each AI agent, and the powers they accepted.\n"
            "# Change this with `delegrant accept`, not by hand. Protect it with CODEOWNERS.\n")
    text += yaml.safe_dump({"version": 1, "agents": dict(sorted(agents.items()))},
                           sort_keys=False, allow_unicode=True, width=1000)
    (root / RECORD).write_text(text, encoding="utf-8")


def gone(person: tuple | None, today: str, accepted_on: str = "") -> bool:
    """True if this person no longer answers for what they accepted on that day.

    Someone who changed role gives up what they accepted before, but can own agents in the new one.
    """
    if not person or person[2:] and person[2] > today:   # a date that has not come yet
        return False
    return person[1] == "left" or person[1] == "moved" and accepted_on < person[2]


def how(person: tuple) -> str:
    return "has left" if person[1] == "left" else "has changed role"


def load_people(path: Path) -> dict[str, tuple[str, str, str]]:
    """CSV with person,status and optional aliases (separated by spaces) and since (a date)."""
    people = {}
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or not {"person", "status"} <= set(reader.fieldnames):
            raise ValueError(f"{path} needs a header row with person,status")
        for row in reader:
            status = (row.get("status") or "").strip().casefold()
            since = (row.get("since") or "").strip()
            if status not in ("active", "left", "moved"):
                raise ValueError(f"{path} line {reader.line_num}: status must be active, left or moved")
            if since and not is_date(since) or status == "moved" and not since:
                raise ValueError(f"{path} line {reader.line_num}: since must be a date such as 2027-01-31"
                                 + (", and is needed for someone who moved" if status == "moved" else ""))
            person = (row.get("person") or "").strip()
            for name in [person, *(row.get("aliases") or "").split()]:
                people[norm(name)] = (person, status, since)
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
    for line in (_git(root, "log", "--format=%at%x00%ae%x00%an") or "").split("\n"):
        if line.count("\0") != 2:
            continue
        when, email, name = line.split("\0")
        keys = {norm(email), norm(name)}
        if email.endswith("@users.noreply.github.com"):
            keys.add(norm(email.split("@")[0].split("+")[-1]))
        for key in keys:
            seen[key] = max(seen.get(key, 0), int(when))
    return seen


def last_changed_by(root: Path) -> dict[str, tuple[str, str]]:
    """For every file, the name and email of the last person, not bot, to change it."""
    out = _git(root, "-c", "core.quotePath=false", "log", "--relative", "--name-only", "--format=%x01%an%x00%ae")
    result: dict[str, tuple[str, str]] = {}
    who: tuple[str, str] | None = None
    for line in (out or "").split("\n"):
        if line.startswith("\1") and line.count("\0") == 1:
            name, email = line[1:].split("\0")
            bot = "[bot]" in name + email or email in ("noreply@github.com", "actions@github.com")
            who = None if bot else (clean(name), clean(email))
        elif line and who:
            result.setdefault(line, who)
    return result


def recorded_by(root: Path) -> dict[str, set[str]]:
    """Who committed each fingerprint in the record: fingerprint to author names and emails."""
    out = _git(root, "blame", "--line-porcelain", "HEAD", "--", RECORD)
    lines, commit = {}, ""
    for line in (out or "").split("\n"):
        if re.match(r"[0-9a-f]{40,64} \d+ \d+", line):
            commit = line.split(" ")[0]
        elif line.startswith("\t") and "fingerprint: sha256:" in line:
            lines[line.split("fingerprint: ")[1].strip()] = commit
    who: dict[str, set[str]] = {}
    for commit in set(lines.values()):
        # %an and %ae are the author as committed. Names from .mailmap, which anyone can edit, are not used.
        name, _, email = (_git(root, "show", "-s", "--format=%an%x00%ae", commit) or "").rstrip("\n").partition("\0")
        who[commit] = {norm(name), norm(email)} - {""}
        if email.endswith("@users.noreply.github.com"):
            who[commit].add(norm(email.split("@")[0].split("+")[-1]))
    return {mark: who[commit] for mark, commit in lines.items()}


def scan(root: Path, people: dict | None = None, inactive_days: int = 90,
         base: str | None = None, now: float | None = None) -> tuple[list[Agent], list[Finding]]:
    agents, unreadable = discover(root)
    record = load_record(root)
    seen = last_seen(root) if inactive_days else None
    now = now if now is not None else dt.datetime.now(dt.timezone.utc).timestamp()
    today = dt.datetime.fromtimestamp(now, dt.timezone.utc).date().isoformat()
    authors = recorded_by(root) if seen is not None and record else {}
    findings: list[Finding] = []
    present = {a.id for a in agents}
    changed = last_changed_by(root) if any(not (record.get(a.id) or {}).get("owner") for a in agents) else {}

    def add(rule: str, agent: str, path: str, message: str, fix: str) -> None:
        findings.append(Finding(rule, RULES[rule][1], agent, path, message, fix))

    def check_refusals(agent: Agent, entry: dict) -> None:
        for said in entry.get("declined") or []:
            name = clean(str(said.get("by")))
            if said.get("fingerprint") != refusal_mark(agent.id, said):
                add("DG004", agent.id, RECORD, f"The refusal by {name} was edited by hand.", f"Ask {name} to decline again.")
            by = authors.get(str(said.get("fingerprint")))
            if by and not by & same_person(name, people):
                add("DG009", agent.id, RECORD, f"It says {name} declined, but {sorted(by)[0]} recorded it.",
                    f"Ask {name} to confirm.")

    for agent in agents:
        accept = f"delegrant accept {shlex.quote(agent.id)} --owner NAME"
        decide = f"Name someone else, or a deputy with --until, or shut the agent down. To accept: {accept}"
        entry = record.get(agent.id)
        if not entry or not entry.get("owner"):
            who, email = changed.get(agent.path) or (None, "")
            hint = f" Last changed by {who}." if who else ""
            check_refusals(agent, entry or {})
            left = (people or {}).get(norm(email)) or (people or {}).get(norm(who or ""))
            if entry and entry.get("declined"):
                add("DG011", agent.id, agent.path, f"{refusals(entry)} Nobody else has accepted it.", decide)
            elif left and left[1] == "left" and gone(left, today):
                add("DG001", agent.id, agent.path,
                    f"No owner on record, and {who}, who last changed it, {how(left)}.", accept)
            else:
                add("DG002", agent.id, agent.path, f"Nobody has accepted this agent.{hint}", accept)
            continue

        owner = str(entry["owner"])
        accepted = [str(p) for p in entry.get("powers") or []]
        on, until = str(entry.get("accepted_on", "")), str(entry.get("until", "") or "")
        renewed = str(entry.get("renewed", "") or "")
        status = (people or {}).get(norm(owner))
        check_refusals(agent, entry)
        ended = gone(status, today, on)
        # Accepting again removes old refusals, so one by the owner, under any name, came after the acceptance.
        gave_up = any(norm(d.get("by", "")) in same_person(owner, people) for d in entry.get("declined") or [])
        if entry.get("declined") and (ended or gave_up or until and until < today):
            why = (f"{owner} owns this agent and {how(status)}" if ended else f"{owner} gave it up" if gave_up
                   else f"{owner} accepted this only until {until}")
            add("DG011", agent.id, agent.path, f"{why}. {refusals(entry)}", decide)
        elif ended:
            add("DG001", agent.id, agent.path, f"{owner} owns this agent and {how(status)}.", accept)
        if entry.get("fingerprint") != fingerprint(agent.id, owner, on, accepted, until, renewed):
            add("DG004", agent.id, agent.path,
                f"The record names {owner}, but it was edited without an acceptance.", accept)
        elif sorted(accepted) != agent.powers:
            gained = sorted(set(agent.powers) - set(accepted))
            lost = sorted(set(accepted) - set(agent.powers))
            change = "; ".join(filter(None, [
                "added: " + ", ".join(gained) if gained else "",
                "removed: " + ", ".join(lost) if lost else ""]))
            refused = [str(p) for p in entry.get("refused") or []]
            if gained and not lost and set(gained) <= set(refused):
                add("DG003", agent.id, agent.path, f"{owner} refused some of its powers: {', '.join(gained)}. Reason: {entry.get('reason')}.",
                    "Remove them from the agent. If nothing else changes, no new acceptance is needed after that.")
            else:
                add("DG003", agent.id, agent.path, f"Changed since {owner} accepted it ({change}).", accept)
        if until and until < today:
            add("DG008", agent.id, agent.path, f"{owner} accepted this only until {until}.", accept)
        by = authors.get(str(entry.get("fingerprint")))
        known = status or (seen or {}).get(norm(owner)) is not None
        if by and known and not by & same_person(owner, people):
            add("DG009", agent.id, RECORD, f"The acceptance names {owner}, but {sorted(by)[0]} recorded it.",
                f"Ask {owner} to run the accept command and commit it.")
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
        old_text = _git(root, "show", f"{merge_base}:./{RECORD}")
        old = load_record_text(old_text) if old_text else {}
        for key in sorted(set(old) | set(record)):
            if old.get(key) != record.get(key):
                owner = (record.get(key) or {}).get("owner", "nobody")
                add("DG006", key, RECORD, f"This pull request changes the acceptance (owner now: {owner}).",
                    f"Ask {owner if owner != 'nobody' else 'the last owner'} to review this pull request.")
    for path, reason in unreadable:
        add("DG007", path, path, f"May hold an agent, but was not checked: {reason}.",
            "Fix the file, or check it by hand.")
    for key in sorted(set(record) - present):
        # It may have been removed, renamed, or changed so that it is no longer recognised.
        add("DG010", key, RECORD, "Accepted, but no longer found. It may still run in a form that is not recognised.",
            f"If it was removed or renamed, run: delegrant forget {shlex.quote(key)}. Then accept the new name.")
    order = {"error": 0, "warning": 1}
    findings.sort(key=lambda f: (order[f.level], f.path, f.agent, f.rule))
    return agents, findings


def _reason(text: str) -> str:
    return seal(text.strip()).rstrip(".")[:300]


def refusals(entry: dict) -> str:
    return " ".join(clean(f"{d.get('by')} declined it on {d.get('on')}: {d.get('reason')}.") for d in entry["declined"])


def refusal_mark(agent_id: str, said: dict) -> str:
    """Binds who refused, when and why, and shows in Git who recorded it."""
    body = json.dumps([agent_id, norm(said.get("by", "")), *(str(said.get(k, "")) for k in ("on", "reason", "id"))])
    return "sha256:" + hashlib.sha256(body.encode()).hexdigest()


def _find(agents: list[Agent], ids: list[str]) -> list[str]:
    """Agent names as given. A file path stands for every agent defined in that file."""
    known = {a.id for a in agents}
    ids = [x for i in ids for x in ([i] if i in known else [a.id for a in agents if a.path == i] or [i])]
    missing = [i for i in ids if i not in known]
    if missing:
        raise ValueError(f"no such agent: {', '.join(missing)}. Run `delegrant scan` for the names.")
    return ids


def decline(root: Path, ids: list[str], person: str, reason: str, today: str,
            people: dict | None = None) -> list[tuple[str, str]]:
    """Record that someone was asked to answer for these agents and said no.

    Returns each agent and the owner it still has. A refusal ends only the refuser's own acceptance.
    """
    reason = _reason(reason)
    if not person.strip() or not reason:
        raise ValueError("a refusal needs a name and a reason")
    person = clean(person.strip())
    me = same_person(person, people)
    ids, record, result = _find(discover(root)[0], ids), load_record(root), []
    for agent_id in ids:
        entry = dict(record.get(agent_id) or {})
        if norm(str(entry.get("owner", ""))) in me:   # giving back what they had accepted
            entry = {"last_owner": entry["owner"], "declined": entry.get("declined") or []}
        others = [d for d in entry.get("declined") or [] if norm(d.get("by", "")) not in me]
        said = {"by": person, "on": today, "reason": reason, "id": secrets.token_hex(4)}
        said["fingerprint"] = refusal_mark(agent_id, said)
        record[agent_id] = {**entry, "declined": [*others, said]}
        result.append((agent_id, str(entry.get("owner", ""))))
    save_record(root, record)
    return result


def accept(root: Path, ids: list[str], owner: str, today: str, until: str | None = None,
           without: list[str] = (), reason: str = "") -> list[Agent]:
    agents, _ = discover(root)
    by_id = {a.id: a for a in agents}
    if not owner.strip():
        raise ValueError("--owner cannot be empty")
    ids = _find(agents, ids)
    unknown = [w for w in without if not any(w in by_id[i].powers for i in ids)]
    if unknown:
        raise ValueError(f"no such power: {', '.join(unknown)}. Copy it exactly as it is shown.")
    if until and not re.fullmatch(r"\d{4}-\d\d-\d\d", until):
        raise ValueError("--until must look like 2027-01-31")
    if until:
        dt.date.fromisoformat(until)   # raises ValueError if it is not a date
    if until and until <= today:
        raise ValueError("--until must be a later date")
    if without and not reason.strip():
        raise ValueError("refusing a power needs a reason")
    record = load_record(root)
    for agent_id in ids:
        powers = [p for p in by_id[agent_id].powers if p not in without]
        refused = [p for p in by_id[agent_id].powers if p in without]
        new = fingerprint(agent_id, owner, today, powers, until or "")
        # Accepting again must change the line, so that Git shows who did it this time.
        old = str((record.get(agent_id) or {}).get("fingerprint", ""))
        renewed = secrets.token_hex(4) if old == new or (record.get(agent_id) or {}).get("renewed") else ""
        record[agent_id] = {"owner": owner, "accepted_on": today, **({"until": until} if until else {}),
                            "powers": powers, **({"refused": refused} if refused else {}),
                            **({"reason": _reason(reason)} if reason.strip() and (refused or not without) else {}),
                            **({"renewed": renewed} if renewed else {}),
                            "fingerprint": fingerprint(agent_id, owner, today, powers, until or "", renewed)}
    save_record(root, record)
    return [by_id[i] for i in ids]


def forget(root: Path, ids: list[str]) -> list[str]:
    """Drop agents that were removed. One that still exists cannot be forgotten, only accepted."""
    record, present, refused = load_record(root), {a.id for a in discover(root)[0]}, []
    for agent_id in ids:
        if agent_id not in record:
            raise ValueError(f"no such record: {agent_id}")
        if agent_id in present:
            raise ValueError(f"{agent_id} still exists")
        if record[agent_id].get("declined"):
            refused.append(f"{agent_id}: {refusals(record[agent_id])}")
        del record[agent_id]
    save_record(root, record)
    return refused


def end_of(until: str) -> str:
    """The moment a temporary acceptance stops counting: the end of its last day, UTC."""
    return (dt.date.fromisoformat(until) + dt.timedelta(days=1)).isoformat() + "T00:00:00Z"


def same_person(owner: str, people: dict | None) -> set[str]:
    """Every name, email and alias of this owner."""
    status = (people or {}).get(norm(owner))
    return {norm(owner)} | {k for k, v in (people or {}).items() if status and v[0] == status[0]}


def currently_accepted(root: Path, people: dict | None = None, now: float | None = None,
                       strict: bool = False, exact: bool = False, export: list[str] = ()) -> dict[str, list[str]]:
    """Agents with no error against them, and the powers their owner accepted.

    A temporary acceptance also carries an "until" line, which the cluster checks by itself.
    With strict, an acceptance counts only if its owner is the author of the commit that recorded it.
    With exact, commands are given in full, the way the cluster has to compare them.
    """
    if not (root / RECORD).is_file():
        raise ValueError(f"no {RECORD} in {root}. Is the path right? Nothing was written.")
    agents, findings = scan(root, people, 0, None, now)
    blocked = {f.agent for f in findings if f.level == "error"}
    if strict:
        if (_git(root, "rev-parse", "--is-shallow-repository") or "true").strip() != "false":
            raise ValueError("--strict needs the full Git history (fetch-depth: 0)")
        authors = recorded_by(root)
        blocked |= {k for k, v in load_record(root).items() if not
                    authors.get(str(v.get("fingerprint")), set()) & same_person(str(v.get("owner", "")), people)}
    full = {a.id: {k: "hidden " + k if secret and a.id not in export else raw for k, (raw, secret) in a.exact.items()}
            for a in agents} if exact else {}
    present = {a.id for a in agents}
    return {k: [full.get(k, {}).get(str(p), str(p)) for p in v.get("powers") or []] + ([f"until {end_of(str(v['until']))}"] if v.get("until") else [])
            for k, v in load_record(root).items()
            if k in present and k not in blocked and v.get("owner")}


def as_dict(agents: list[Agent], findings: list[Finding]) -> dict:
    return {"agents": [asdict(a) for a in agents], "findings": [asdict(f) for f in findings]}
