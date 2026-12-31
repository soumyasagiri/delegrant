# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/delegrant
"""Where every agent stands: who has it, who refused it, and what is still waiting for a decision."""
from __future__ import annotations

import datetime as dt
from pathlib import Path

from .check import gone, load_record, norm, scan
from .discover import clean

ORDER = ("declined", "waiting", "expired", "changed", "not found", "temporary", "no owner yet", "accepted")
OPEN = (*ORDER[:5], "no owner yet")   # these need someone to act


def _days(since: str, today: str) -> int | None:
    try:
        return (dt.date.fromisoformat(today) - dt.date.fromisoformat(since)).days
    except ValueError:
        return None


def status(root: Path, people: dict | None, today: str, claim_days: int = 14) -> list[dict]:
    now = dt.datetime.fromisoformat(today + "T12:00:00+00:00").timestamp()
    agents, findings = scan(root, people, 0, None, now)
    record, rules = load_record(root), {}
    for f in findings:
        rules.setdefault(f.agent, {})[f.rule] = f.message
    rows = []
    for agent_id in sorted({a.id for a in agents} | set(record)):
        entry, found = record.get(agent_id) or {}, rules.get(agent_id, {})
        owner, person = str(entry.get("owner") or ""), None
        if owner:
            person = (people or {}).get(norm(owner))
        state = next((name for rule, name in (
            ("DG010", "not found"), ("DG011", "declined"), ("DG001", "waiting"), ("DG008", "expired"),
            ("DG003", "changed"), ("DG004", "changed"), ("DG002", "no owner yet")) if rule in found), None)
        state = state or ("temporary" if entry.get("until") else "accepted")
        note = clean(found.get("DG011") or next((m for r, m in found.items() if r != "DG009"), ""))
        since = person[2] if gone(person, today, str(entry.get("accepted_on", ""))) and len(person) > 2 else ""
        if not since and entry.get("until") and str(entry["until"]) < today:
            since = str(entry["until"])
        waited = _days(since, today) if since and state in ("declined", "waiting", "expired") else None
        if waited is not None:
            note += f" No owner for {waited} days."
            if waited > claim_days:
                note += f" That is more than {claim_days}: shut it down, or name a deputy."
        if state == "temporary":
            note = f"{owner} accepted it until {entry['until']}."
        rows.append({"agent": agent_id, "state": state, "owner": owner, "waited_days": waited,
                     "overdue": bool(waited is not None and waited > claim_days), "note": note.strip()})
    return sorted(rows, key=lambda r: (ORDER.index(r["state"]), -(r["waited_days"] or 0), r["agent"]))


def status_text(rows: list[dict], show: int = 20, markdown: bool = False) -> str:
    if not rows:
        return "No AI agents found in this repository."
    lines = []
    for state in ORDER:
        group = [r for r in rows if r["state"] == state]
        if not group:
            continue
        lines.append(f"{state.capitalize()}: {len(group)}")
        if state != "accepted":
            lines += [f"  {clean(r['agent'])}\n      {r['note']}" for r in group[:show]]
            if len(group) > show:
                lines.append(f"  and {len(group) - show} more")
    need = sum(r["state"] in OPEN for r in rows)
    total = f"{need} of {len(rows)} agents need a decision."
    if not markdown:
        return "\n".join([*lines, "", total])
    # Names and reasons are written by people, so show them as plain text: no links, mentions or HTML.
    body = "\n".join(lines).replace("~~~", "~ ~ ~")
    return f"**{total}**\n\n~~~~text\n{body}\n~~~~"
