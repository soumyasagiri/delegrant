# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/delegrant
"""Find agent definitions in a repository and list the powers each one has.

Values of environment variables, headers and secrets are never read into a
power. Only their names are.
"""
from __future__ import annotations

import hashlib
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
# The program may be a path or an npx package, and its options may come in any order.
AGENT_PROGRAM = re.compile(
    r"(?:^|[\s(\"'`/])(claude|claude-code|gemini|gemini-cli|copilot|codex)(?:@[\w.\-]+)?(?=\s)")
AGENT_OPTION = re.compile(r"\s(?:-p|--print|--prompt)(?=[\s=\"'`)]|$)")
CODEX_OPTION = re.compile(r"\sexec(?=[\s\"'`)]|$)")
# Quoted text, an escaped character, a comment, or a sign that ends a command.
SHELL_PIECE = re.compile(r"""'[^']*'|"(?:\\.|[^"\\])*"|\\.|(?P<comment>(?:^|(?<=\s))\#[^\n]*)|(?P<end>[;&|\n]+)""", re.M | re.S)
SECRET = re.compile(r"secrets\.([A-Za-z_][A-Za-z0-9_]*)|secrets\[['\"]([A-Za-z0-9_]+)['\"]\]")
SECRET_FLAG = re.compile(r"(?<!max[-_])(?<!max)(token(?![-_]?(limit|budget)|i[sz]e)|key(?!space|board|word)|secret|password|passwd|pwd|pass(?![a-z])|auth(?!ors?(?![a-z]))|credential|header|bearer)", re.I)
TOKEN = re.compile(
    r"\b(?:sk-|sk_|pk_|rk_|gh[pousr]_|github_pat_|glpat-|xox[abeprs]-|AKIA|ASIA|AIza|eyJ|hf_|npm_|pypi-)[\w.\-]{6,}"
    r"|\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b"
    r"|(?<!sha256:)(?<![\w+#@])(?=[\w+]*\d)(?=[\w+]*[A-Za-z])[\w+]{24,}={0,2}")
NOT_SECRET = re.compile(r"^(/|\./|\$[({]?\w|true$|false$)", re.I)   # a path or a variable
LONG_TOKEN = re.compile(r"(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9_\-+=.]{20,}")


def clean(text: str) -> str:
    """Names come from the repository, so keep them on one line in reports and logs."""
    return re.sub(r"[\x00-\x1f\x7f]+", " ", text)


@dataclass
class Agent:
    id: str
    path: str
    kind: str
    powers: list[str] = field(default_factory=list)
    exact: dict[str, tuple[str, bool]] = field(default_factory=dict)   # power: text for the cluster, holds a secret

    def __post_init__(self) -> None:
        self.id = clean(self.id)
        self.powers = [seal(p) for p in self.powers]


def list_files(root: Path) -> list[str]:
    """Tracked files when root is a Git work tree, otherwise every file."""
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                             capture_output=True, check=True).stdout.decode("utf-8", "replace")
        files = [f for f in out.split("\0") if f]
        if files:
            return sorted(f for f in set(files) if not SKIP_DIRS & set(f.split("/")[:-1]))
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


def mark(raw) -> str:
    """A short hash of the exact text, so a change shows even where the text itself is hidden."""
    text = raw if isinstance(raw, str) else json.dumps(raw, sort_keys=True, default=str)
    return "#" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:32]


def mask(text: str) -> str:
    """Hide what looks like a secret, wherever it stands."""
    text = re.sub(r"://[^/\s@]+@", "://***@", text)
    text = re.sub(r"((?:password|passwd|pwd|secret|token|api[-_]?key|credentials?)[\"']?\s*[=:]\s*)[^\s,;&]+", r"\1***", text,
                  flags=re.I)
    return TOKEN.sub("***", text)


# These powers hold names, not values. The cluster compares them, so they must stay as written.
NAMES = re.compile(r"(image|volume claim|secret|service account|csi driver|host|token for|k8s|unsupported volume) ")


def seal(power: str) -> str:
    """A power as it may be shown and stored: masked, with a fingerprint of what was hidden."""
    if NAMES.match(power):
        return clean(power)
    shown = mask(power)
    return clean(power if shown == power else f"{shown} {mark(power)}")


def _url(value: str) -> str:
    try:
        parts = urlsplit(value)
        host = parts.hostname or ""
        if parts.port:
            host += f":{parts.port}"
    except ValueError:   # for example a port that is a variable
        return mask(value.split("?")[0])
    # Some services put the access key in the path.
    path = "/".join("***" if LONG_TOKEN.fullmatch(p) else p for p in parts.path.split("/"))
    return f"{parts.scheme}://{host}{path}"


def _safe_args(args) -> list[str]:
    """Command arguments with anything that could be a secret replaced."""
    safe, hide = [], False
    for raw in args if isinstance(args, list) else []:
        arg = str(raw)
        if hide:
            safe.append(arg if NOT_SECRET.match(arg) else "***")
            hide = False
        elif arg.startswith("-") and SECRET_FLAG.search(arg):
            name, _, value = arg.partition("=")
            safe.append(arg if NOT_SECRET.match(value) else name + ("=***" if "=" in arg else ""))
            hide = "=" not in arg
        elif "://" in arg:
            safe.append(mask(re.sub(r"[a-z][a-z0-9+.\-]*://[^\s\"',]+", lambda m: _url(m[0]), arg, flags=re.I)))
        elif re.search(r"[:\s]", arg) and SECRET_FLAG.search(arg):
            safe.append("***")
        elif re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", arg):
            name, _, value = arg.partition("=")
            safe.append(f"{name}=***" if SECRET_FLAG.search(name) and not NOT_SECRET.match(value) else mask(arg))
        else:
            safe.append(TOKEN.sub("***", arg))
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
            shown, raw = _url(str(conf["url"])), str(conf["url"])
            powers.append(f"connect {shown}" + ("" if shown == raw else f" {mark(raw)}"))
        if conf.get("command"):
            shown = _safe_args([conf["command"], *(conf["args"] if isinstance(conf.get("args"), list) else [])])
            raw = [conf["command"], conf.get("args")]
            powers.append(" ".join(["run", *shown]) + (f" {mark(raw)}" if "***" in " ".join(shown) else ""))
        for key in ("env", "headers"):
            if isinstance(conf.get(key), dict):
                powers += [f"{key} {n}" + (" (value not compared)" if SECRET_FLAG.search(str(n)) else f" {mark(v)}")
                           for n, v in conf[key].items()]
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
        meta = dict(re.findall(r"^(name|tools|disallowedTools|permissionMode):[ \t]*(\S.*)$", match[1], re.M))
        if re.search(r"^hooks:", match[1], re.M):
            meta["hooks"] = True
    if not isinstance(meta, dict):
        return []
    tools = _names(meta.get("tools"))
    powers = [f"tool {t}" for t in tools] if "tools" in meta else ["all inherited tools"]
    for server in meta.get("mcp-servers") or meta.get("mcpServers") or []:
        powers.append("mcp " + (server if isinstance(server, str) else ",".join(server)))
    if meta.get("permissionMode") not in (None, "default"):
        powers.append(f"permission-mode {meta['permissionMode']}")
    if meta.get("hooks"):
        powers.append("hooks that run commands")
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


def _settings(value) -> set[str]:
    """What an agent's settings allow. The value is JSON text or the name of a settings file."""
    try:
        data = json.loads(value) if isinstance(value, str) else value
        allow = _names((data.get("permissions") or {}).get("allow"))
    except (ValueError, AttributeError):
        return {"settings from a file this tool did not read"}
    return {f"settings allow {a}" for a in allow} | ({"hooks that run commands"} if data.get("hooks") else set())


def _agent_call(run) -> str | None:
    """The first command in a script that starts an agent."""
    script = re.sub(r"\\\r?\n", " ", str(run or ""))
    parts, start = [], 0
    text = ""
    for piece in SHELL_PIECE.finditer(script):
        if piece["comment"] is not None or piece["end"]:
            text += script[start:piece.start()]
            start = piece.end()
            if piece["end"]:
                parts.append(text)
                text = ""
    parts.append(text + script[start:])
    for part in parts:
        first: dict[bool, int] = {}   # where Codex, and where any other agent program, first appears
        for program in AGENT_PROGRAM.finditer(part):
            first.setdefault(program[1] == "codex", program.end())
        if any((CODEX_OPTION if codex else AGENT_OPTION).search(part, at) for codex, at in first.items()):
            return part.strip()
    return None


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
                or _agent_call(s.get("run"))]
        if not used:
            continue
        powers = set(_permissions(job.get("permissions", data.get("permissions"))))
        for step in used:
            if step.get("uses"):
                powers.add(f"action {step['uses']}")
            if step.get("run"):
                shown = " ".join(_safe_args(_words(_agent_call(step["run"]) or "")))
                powers.add(f"command {shown[:160]} {mark(str(step['run']))}")
            for key, value in (step.get("with") or {}).items():
                if key in ("allowed_tools", "allowed-tools", "claude_args", "codex-args", "sandbox"):
                    powers.add(" ".join([key, *_safe_args(_words(str(value))), mark(str(value))]))
                elif key == "settings":
                    powers |= _settings(value) | {f"settings {mark(value)}"}
                elif key not in ("prompt", "direct_prompt"):
                    powers.add(f"input {key} {mark(value)}")
            if step.get("env"):
                powers.add(f"step variables {mark(step['env'])}")
        if data.get("env") or job.get("env"):
            powers.add(f"job variables {mark([data.get('env'), job.get('env')])}")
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
    from .k8s import HINT, find_agents   # imported here because k8s needs Agent from this module

    agents, unreadable, manifests = [], [], []
    for path in list_files(root):
        parse = parser_for(path)
        full = root / path
        if not parse and path.endswith((".yaml", ".yml")) and full.is_file() and not full.is_symlink():
            text = full.read_text(encoding="utf-8", errors="replace")
            if len(text) < 2_000_000:
                manifests.append((path, text))
            elif HINT.search(text):
                unreadable.append((path, "larger than 2 MB"))
            continue
        if parse and full.is_symlink():
            unreadable.append((path, "a link to another file"))
        if not parse or not full.is_file() or full.is_symlink():
            continue
        try:
            agents += parse(path, full.read_text(encoding="utf-8"))
        except (ValueError, yaml.YAMLError, AttributeError, TypeError, RecursionError) as exc:
            unreadable.append((path, type(exc).__name__))
    if any(HINT.search(text) for _, text in manifests):
        found, bad = find_agents(manifests)
        agents += found
        unreadable += bad
    return agents, unreadable
