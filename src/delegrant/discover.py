# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/delegrant
"""Find agent definitions in a repository and list the powers each one has.

Values of environment variables, headers and secrets are never read into a
power. Only their names are.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", "vendor", "__pycache__"}
MCP_FILES = {".mcp.json", "mcp.json"}
AGENT_ACTIONS = re.compile(
    r"^(anthropics/claude-code(-base)?-action|openai/codex-action|"
    r"google-github-actions/run-gemini-cli|google-gemini/gemini-cli-action)(/|@|$)", re.I)
AGENT_COMMANDS = re.compile(
    r"(?:^|[\s;&|(])(claude\s+(?:-p|--print)|codex\s+exec|gemini\s+(?:-p|--prompt)|copilot\s+(?:-p|--prompt))(?=\s|$)")
SECRET = re.compile(r"secrets\.([A-Za-z_][A-Za-z0-9_]*)|secrets\[['\"]([A-Za-z0-9_]+)['\"]\]")
SECRET_FLAG = re.compile(r"(token|key|secret|password|passwd|pwd|auth|credential|header|bearer)", re.I)
LONG_TOKEN = re.compile(r"(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9_\-+=.]{20,}")


@dataclass
class Agent:
    id: str
    path: str
    kind: str
    powers: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        # Names come from the repository, so keep them on one line in reports and logs.
        self.id = re.sub(r"[\x00-\x1f\x7f]+", " ", self.id)
        self.powers = [re.sub(r"[\x00-\x1f\x7f]+", " ", p) for p in self.powers]


def list_files(root: Path) -> list[str]:
    """Tracked files when root is a Git work tree, otherwise every file."""
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"],
                             capture_output=True, check=True).stdout.decode("utf-8", "replace")
        files = [f for f in out.split("\0") if f]
        if files:
            return sorted(f for f in files if not SKIP_DIRS & set(f.split("/")[:-1]))
    except (OSError, subprocess.CalledProcessError):
        pass
    found = []
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        found += [Path(base, n).relative_to(root).as_posix() for n in names]
    return sorted(found)


def strip_json_comments(text: str) -> str:
    """Remove // and /* */ comments and trailing commas, leaving strings alone."""
    token = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/', re.S)
    text = token.sub(lambda m: m[0] if m[0].startswith('"') else " ", text)
    comma = re.compile(r'"(?:\\.|[^"\\])*"|,(?=\s*[}\]])', re.S)
    return comma.sub(lambda m: m[0] if m[0].startswith('"') else "", text)


def _url(value: str) -> str:
    parts = urlsplit(value)
    host = parts.hostname or ""
    if parts.port:
        host += f":{parts.port}"
    # Some services put the access key in the path.
    path = "/".join("***" if LONG_TOKEN.fullmatch(p) else p for p in parts.path.split("/"))
    return f"{parts.scheme}://{host}{path}"


def _safe_args(args) -> list[str]:
    """Command arguments with anything that could be a secret replaced."""
    safe, hide = [], False
    for raw in args if isinstance(args, list) else []:
        arg = str(raw)
        if hide:
            safe.append("***")
            hide = False
        elif arg.startswith("-") and SECRET_FLAG.search(arg):
            safe.append(arg.split("=", 1)[0] + ("=***" if "=" in arg else ""))
            hide = "=" not in arg
        elif "://" in arg:
            safe.append(_url(arg) if re.match(r"^[a-z][a-z0-9+.-]*://", arg, re.I) else "***")
        elif LONG_TOKEN.fullmatch(arg) or re.search(r"[:\s]", arg) and SECRET_FLAG.search(arg):
            safe.append("***")
        elif re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", arg):
            safe.append(arg.split("=", 1)[0] + "=***")
        else:
            safe.append(arg)
    return safe


def _words(value: str) -> list[str]:
    try:
        return shlex.split(value)
    except ValueError:
        return value.split()


def _names(value) -> list[str]:
    if isinstance(value, str):
        return [v.strip() for v in re.split(r",(?![^(]*\))", value) if v.strip()]
    if isinstance(value, dict):
        return [f"{k}={v}" if isinstance(v, (bool, str)) else str(k) for k, v in value.items()]
    if isinstance(value, list):
        return [str(v) for v in value]
    return []


def parse_mcp(path: str, text: str) -> list[Agent]:
    data = json.loads(strip_json_comments(text.lstrip("\ufeff")))
    if not isinstance(data, dict):
        return []
    servers = data.get("mcpServers", data.get("servers"))
    if not isinstance(servers, dict):
        return []
    agents = []
    for name, conf in servers.items():
        if not isinstance(conf, dict):
            continue
        powers = []
        if conf.get("url"):
            powers.append(f"connect {_url(str(conf['url']))}")
        if conf.get("command"):
            powers.append(" ".join(["run", str(conf["command"]), *_safe_args(conf.get("args"))]))
        for key in ("env", "headers"):
            if isinstance(conf.get(key), dict):
                powers += [f"{key} {n}" for n in conf[key]]
        agents.append(Agent(f"{path}#{name}", path, "MCP server", sorted(powers)))
    return agents


def parse_markdown_agent(path: str, text: str) -> list[Agent]:
    match = re.match(r"^\ufeff?---\s*\n(.*?)\n---\s*(?:\n|$)", text, re.S)
    if not match:
        return []
    try:
        meta = yaml.safe_load(match[1])
    except yaml.YAMLError:
        # Agent descriptions often contain unquoted colons. Keep the simple lines.
        meta = dict(re.findall(r"^(name|tools|disallowedTools):[ \t]*(\S.*)$", match[1], re.M))
    if not isinstance(meta, dict):
        return []
    tools = _names(meta.get("tools"))
    powers = [f"tool {t}" for t in tools] if "tools" in meta else ["all inherited tools"]
    for server in meta.get("mcp-servers") or meta.get("mcpServers") or []:
        powers.append("mcp " + (server if isinstance(server, str) else ",".join(server)))
    return [Agent(path, path, "coding agent", sorted(powers))]


def parse_crew(path: str, text: str) -> list[Agent]:
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        return []
    agents = []
    for name, conf in data.items():
        if isinstance(conf, dict) and "role" in conf and ("goal" in conf or "backstory" in conf):
            powers = [f"tool {t}" for t in _names(conf.get("tools"))]
            powers += [k for k in ("allow_delegation", "allow_code_execution") if conf.get(k) is True]
            agents.append(Agent(f"{path}#{name}", path, "CrewAI agent", sorted(powers)))
    return agents


def _permissions(value) -> list[str]:
    if isinstance(value, str):
        return [f"github {value}"]
    if isinstance(value, dict):
        return [f"github {k}:{v}" for k, v in value.items() if v != "none"]
    return ["github default token permissions"]


def parse_workflow(path: str, text: str) -> list[Agent]:
    data = yaml.safe_load(text)
    if not isinstance(data, dict) or not isinstance(data.get("jobs"), dict):
        return []
    agents = []
    for job_id, job in data["jobs"].items():
        if not isinstance(job, dict):
            continue
        steps = [s for s in job.get("steps") or [] if isinstance(s, dict)]
        used = [s for s in steps if AGENT_ACTIONS.match(str(s.get("uses", "")))
                or AGENT_COMMANDS.search(str(s.get("run", "")))]
        if not used:
            continue
        powers = set(_permissions(job.get("permissions", data.get("permissions"))))
        for step in used:
            if step.get("uses"):
                powers.add(f"action {str(step['uses']).split('@')[0]}")
            for key, value in (step.get("with") or {}).items():
                if key in ("allowed_tools", "allowed-tools", "claude_args", "codex-args", "sandbox"):
                    powers.add(" ".join([key, *_safe_args(_words(str(value)))]))
        scope = json.dumps([data.get("env"), job.get("env"), steps], default=str)
        powers |= {f"secret {a or b}" for a, b in SECRET.findall(scope.replace('\\"', '"'))}
        agents.append(Agent(f"{path}#{job_id}", path, "pipeline agent", sorted(powers)))
    return agents


def parser_for(path: str):
    parts = path.split("/")
    name = parts[-1]
    folder = "/" + "/".join(parts[:-1]) + "/"
    if name in MCP_FILES:
        return parse_mcp
    if name.endswith(".md") and ("/.claude/agents/" in folder or "/.github/agents/" in folder):
        return parse_markdown_agent
    if name in ("agents.yaml", "agents.yml"):
        return parse_crew
    if folder == "/.github/workflows/" and name.endswith((".yml", ".yaml")):
        return parse_workflow
    return None


def discover(root: Path) -> tuple[list[Agent], list[tuple[str, str]]]:
    """Return the agents found and the files that could not be read."""
    agents, unreadable = [], []
    for path in list_files(root):
        parse = parser_for(path)
        full = root / path
        if not parse or not full.is_file() or full.is_symlink():
            continue
        try:
            agents += parse(path, full.read_text(encoding="utf-8"))
        except (ValueError, yaml.YAMLError, AttributeError, TypeError) as exc:
            unreadable.append((path, type(exc).__name__))
    return agents, unreadable
