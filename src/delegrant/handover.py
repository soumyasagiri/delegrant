# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/delegrant
"""Turn hundreds of agents into a few decisions for a new owner.

Risk comes from what an agent can do, never from its name, its description or
a label the previous owner could have written. Anything not recognised counts
as risky.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from .check import accept, decline, last_changed_by, load_record, norm, same_person
from .discover import Agent, discover

SAFE = re.compile(r"^(tool (Read|Grep|Glob|LS|NotebookRead)(\(.*\))?|github [\w-]+:read|github read-all|"
                  r"service account [\w.-]+|volume claim \S+|new volume.*|csi driver \S+|step variables .*|job variables .*|"
                  r"k8s (get|list|watch) (?!\*)[\w./-]+( .*)?)$")
RISKS = [
    ("move money", r"pay(?!load)|invoice|bank|billing|transfer|purchase|wallet|refund|stripe|ledger"),
    ("change or delete things", r"write|\bedit\b|delete|remove|deploy|terraform|kubectl|admin|update|create|patch|"
                                r"permission-mode |dangerously|k8s (?!get|list|watch)"),
    ("use secrets", r"^secret |^csi \S+ secretProviderClass|^token for |^(env|headers) .*(token|key|secret|passw|cred|auth)|k8s \S+ secrets|\*\*\*|"
                    r"\(.*(~|/etc|\.aws|\.ssh|\.env|\.kube|\.pem|secret|cred|token|passw)"),
    ("send data outside", r"^connect |webfetch|websearch|slack|e?mail|smtp|webhook|http"),
    ("run code", r"\bbash\b|^run |^image |^command|^action |^hooks |code_execution|privileged|sandbox|shell|exec"),
    ("give others access", r"delegation|impersonate|\biam\b|rolebinding|escalate|\bbind\b"),
    ("reach the host machine", r"^host |privileged|/proxy"),
]


@dataclass
class Group:
    id: str
    risks: list[str]
    agents: list[Agent]

    @property
    def powers(self) -> list[tuple[str, int]]:
        count = Counter(p for a in self.agents for p in a.powers)
        return sorted(count.items(), key=lambda item: (item[1], item[0]))


def risks_of(agent: Agent) -> list[str]:
    powers = [p for p in agent.powers if not p.startswith("service account ")]   # only a name
    found = [name for name, pattern in RISKS if any(re.search(pattern, p, re.I) for p in powers)]
    known = [p for p in agent.powers if SAFE.match(p) or any(re.search(x, p, re.I) for _, x in RISKS)]
    if len(known) < len(agent.powers) or not agent.powers:
        found.append("do something this tool does not recognise")
    return found


def _group_id(agents: list[Agent]) -> str:
    """Name a group by its exact content, so a decision covers only what was shown."""
    body = json.dumps(sorted([a.id, a.powers] for a in agents), separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()[:32]


def plan(root: Path, leaver: str, people: dict | None = None) -> list[Group]:
    record = load_record(root)
    names = same_person(leaver, people)
    changed = last_changed_by(root)
    mine = []
    for agent in discover(root)[0]:
        entry = record.get(agent.id) or {}
        owner = entry.get("owner") or entry.get("last_owner")
        if owner:
            who = (people or {}).get(norm(owner))
            kept = who and who[1] == "moved" and str(entry.get("accepted_on", "")) >= who[2]   # accepted in the new role
            if norm(owner) in names and not kept:
                mine.append(agent)
        elif names & {norm(x) for x in changed.get(agent.path, ())}:
            mine.append(agent)
    groups: dict[tuple, list[Agent]] = {}
    for agent in mine:
        groups.setdefault(tuple(risks_of(agent)), []).append(agent)
    result = [Group(_group_id(a), list(r), a) for r, a in groups.items()]
    order = [name for name, _ in RISKS]
    return sorted(result, key=lambda g: (min([order.index(r) for r in g.risks if r in order] or [99]),
                                         -len(g.risks), g.agents[0].id))


def _agents(groups: list[Group], ids: list[str]) -> list[str]:
    known = {g.id: g for g in groups}
    missing = [i for i in ids if i not in known]
    if missing:
        raise ValueError(f"no decision {', '.join(missing)}. The agents may have changed since you looked; "
                         "run the handover again and read the new list.")
    return [a.id for i in ids for a in known[i].agents]


def decline_groups(root: Path, groups: list[Group], ids: list[str], person: str, reason: str, today: str,
                   people: dict | None = None) -> list[tuple[str, str]]:
    return decline(root, _agents(groups, ids), person, reason, today, people)


def accept_groups(root: Path, groups: list[Group], ids: list[str], owner: str, today: str,
                  until: str | None = None, without: list[str] = (), reason: str = "") -> list[Agent]:
    return accept(root, _agents(groups, ids), owner, today, until, without, reason)


KEY = re.compile(r"^(secret|env|headers) (?:written in env )?(.*(?:token|key|secret|passw|cred|auth).*)$|^(secret) (.+)$", re.I)


def keys(groups: list[Group]) -> dict[str, list[str]]:
    """Long-lived keys the leaver's agents use, each with its agents. A key shared by many is replaced once."""
    found: dict[str, set[str]] = {}
    for agent in (a for g in groups for a in g.agents):
        for power in agent.powers:
            if not KEY.match(power):
                if "***" in power or re.match(r"(env|headers) ", power):
                    found.setdefault(f"possible: {power}  ({agent.id})", set()).add(agent.id)
            else:
                # A key's name means something only where it lives: its namespace, or this repository.
                place = agent.id.rsplit("/", 1)[0] if agent.id.startswith("kubernetes/") else "repository"
                found.setdefault(f"{power}  ({place})", set()).add(agent.id)
    return {k: sorted(v) for k, v in sorted(found.items(), key=lambda item: (-len(item[1]), item[0]))}


def keys_report(groups: list[Group], leaver: str) -> str:
    found, total = keys(groups), sum(len(g.agents) for g in groups)
    using = len({a for agents in found.values() for a in agents})
    lines = [f"{leaver} leaves {total} agents. {using} of them use {sum(not k.startswith('possible') for k in found)} long-lived keys.",
             "Replace each key once, before accepting an agent that uses it. If no agent is accepted, just delete the key.",
             "The leaver may have copied any of these, and accepting an agent does not cancel a copy.", ""]
    lines += [f"  {len(agents):>4} agents  {name}" for name, agents in found.items()]
    return "\n".join(lines + ["", "Lines marked possible may hold a key; check them. Keys not named in this repository are not listed."])


def report(groups: list[Group], leaver: str, show: int = 5, record: dict | None = None) -> str:
    total = sum(len(g.agents) for g in groups)
    if not total:
        return f"No agents found for {leaver}. Check the spelling, or give their other names with --people."
    lines = [f"{leaver} leaves {total} agents, grouped into {len(groups)} decisions.", ""]
    for number, group in enumerate(groups, 1):
        can = "; ".join(group.risks) if group.risks else "only read"
        lines += [f"Decision {number} of {len(groups)}  [{group.id}]",
                  f"  {len(group.agents)} agents that can: {can}"]
        for agent in group.agents[:show]:
            lines.append(f"    {agent.id}")
        if len(group.agents) > show:
            lines.append(f"    and {len(group.agents) - show} more (use --all to list them)")
        said = Counter((d.get("by"), d.get("reason")) for a in group.agents
                       for d in ((record or {}).get(a.id) or {}).get("declined") or [])
        lines += [f"  {who} declined {count}: {why}" for (who, why), count in said.most_common(5)]
        lines.append("  What they hold:")
        for power, count in group.powers:
            rare = "   <- unusual" if len(group.agents) >= 5 and count == 1 else ""
            lines.append(f"    {count:>4} x {power}{rare}")
        lines.append("")
    return "\n".join(lines).rstrip()
