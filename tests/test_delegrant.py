# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/delegrant
import json
import subprocess

import pytest

from delegrant.check import accept, load_people, load_record, save_record, scan
from delegrant.cli import github_report, main, sarif_report, text_report
from delegrant.discover import (parse_crew, parse_markdown_agent, parse_mcp, parse_workflow,
                                strip_json_comments)

MCP = {"mcpServers": {"pay": {"command": "npx", "args": ["-y", "pay-mcp"], "env": {"BANK": "s3cr3t"}}}}
PAY = ".mcp.json#pay"
DAY = 86400


@pytest.fixture
def repo(tmp_path):
    (tmp_path / ".mcp.json").write_text(json.dumps(MCP))
    return tmp_path


def rules(root, **kw):
    return [f.rule for f in scan(root, **kw)[1]]


def git(root, *args, who="Maya <maya@x.com>", when="2026-01-01T00:00:00Z"):
    name, email = who[:-1].split(" <")
    env = {"GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": email, "GIT_COMMITTER_NAME": name,
           "GIT_COMMITTER_EMAIL": email, "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when,
           "PATH": __import__("os").environ["PATH"], "HOME": str(root)}
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, env=env)


def commit(root, message="x", **kw):
    git(root, "add", "-A")
    git(root, "commit", "-m", message, **kw)


# Ownership rules

def test_unowned_agent_is_a_warning(repo):
    assert rules(repo) == ["DG002"]


def test_accepted_agent_is_clear(repo):
    accept(repo, [PAY], "@maya", "2026-01-01")
    assert rules(repo) == []


def test_owner_left(repo):
    accept(repo, [PAY], "@Maya", "2026-01-01")
    assert rules(repo, people={"maya": ("maya", "left")}) == ["DG001"]


def test_unowned_agent_whose_last_author_left(repo):
    git(repo, "init", "-b", "main")
    commit(repo)
    assert rules(repo, people={"maya@x.com": ("maya", "left")}, inactive_days=0) == ["DG001"]


def test_new_power_needs_acceptance(repo):
    accept(repo, [PAY], "maya", "2026-01-01")
    changed = json.loads(json.dumps(MCP))
    changed["mcpServers"]["pay"]["env"]["ADMIN"] = "x"
    (repo / ".mcp.json").write_text(json.dumps(changed))
    _, findings = scan(repo)
    assert [f.rule for f in findings] == ["DG003"]
    assert "added: env ADMIN" in findings[0].message


@pytest.mark.parametrize("field,value", [("owner", "sam"), ("accepted_on", "2027-01-01"), ("powers", [])])
def test_hand_edited_record_is_caught(repo, field, value):
    accept(repo, [PAY], "maya", "2026-01-01")
    record = load_record(repo)
    record[PAY][field] = value
    save_record(repo, record)
    assert rules(repo) == ["DG004"]


def test_record_cannot_be_copied_to_another_agent(repo):
    accept(repo, [PAY], "maya", "2026-01-01")
    (repo / ".mcp.json").write_text(json.dumps({"mcpServers": {"pay2": MCP["mcpServers"]["pay"]}}))
    record = load_record(repo)
    save_record(repo, {".mcp.json#pay2": record[PAY]})
    assert rules(repo) == ["DG004"]


def test_inactive_owner(repo):
    git(repo, "init", "-b", "main")
    accept(repo, [PAY], "maya", "2026-01-01")
    commit(repo)
    start = 1767225600
    assert rules(repo, now=start + 89 * DAY) == []
    assert rules(repo, now=start + 91 * DAY) == ["DG005"]
    assert rules(repo, now=start + 91 * DAY, people={"maya": ("maya", "active")}) == []
    assert rules(repo, now=start + 91 * DAY, inactive_days=0) == []


def test_pull_request_cannot_quietly_approve_itself(repo):
    git(repo, "init", "-b", "main")
    commit(repo)
    git(repo, "checkout", "-b", "pr")
    accept(repo, [PAY], "sam", "2026-01-02")
    commit(repo)
    assert "DG006" in rules(repo, base="main", inactive_days=0)
    git(repo, "checkout", "main")
    assert rules(repo, base="main", inactive_days=0) == ["DG002"]


def test_unknown_base_is_an_error_not_a_pass(repo):
    git(repo, "init", "-b", "main")
    commit(repo)
    with pytest.raises(ValueError):
        scan(repo, base="nope")


def test_broken_file_is_reported(repo):
    (repo / ".mcp.json").write_text("{")
    assert rules(repo) == ["DG007"]


def test_accept_by_file_and_unknown_agent(repo):
    assert [a.id for a in accept(repo, [".mcp.json"], "maya", "2026-01-01")] == [PAY]
    with pytest.raises(ValueError):
        accept(repo, ["nope"], "maya", "2026-01-01")


# Finding agents

def test_secret_values_never_appear(repo):
    config = {"mcpServers": {"a": {
        "url": "https://user:hunter2@x.com/mcp?token=hunter2", "headers": {"Authorization": "hunter2"},
        "command": "run", "env": {"K": "hunter2"},
        "args": ["--api-key", "hunter2", "--token=hunter2", "KEY=hunter2", "sk1hunter2aaaaaaaaaaaaaaaaaa99",
                 "postgres://u:hunter2@db/x", "Authorization: hunter2", "--header", "X: hunter2"]}}}
    (repo / ".mcp.json").write_text(json.dumps(config))
    accept(repo, [".mcp.json#a"], "maya", "2026-01-01")
    written = (repo / ".delegrant.yml").read_text() + json.dumps([a.powers for a in scan(repo)[0]])
    assert "hunter2" not in written


def test_key_in_url_path_and_action_arguments_are_hidden():
    config = {"servers": {"a": {"url": "https://x.com/s/abc123abc123abc123abc123/mcp"}}}
    power, = parse_mcp("mcp.json", json.dumps(config))[0].powers
    assert power.startswith("connect https://x.com/s/***/mcp #")
    text = """
jobs:
  a:
    steps:
      - uses: anthropics/claude-code-action@v1
        with: {claude_args: "--allowedTools Bash,Read --api-key hunter2"}
"""
    powers = " ".join(parse_workflow("w.yml", text)[0].powers)
    assert "hunter2" not in powers and "--allowedTools Bash,Read" in powers


def test_json_with_comments():
    text = '{// c\n"servers": {"a": {"url": "https://x.com/a//b",}, /* z */ }}'
    assert parse_mcp("mcp.json", text)[0].powers == ["connect https://x.com/a//b"]
    assert strip_json_comments('"a // b"') == '"a // b"'


def test_markdown_agent():
    agent, = parse_markdown_agent("a.md", "---\nname: x\ntools: Read, Bash(git:*, ls)\n---\nhi")
    assert agent.powers == ["tool Bash(git:*, ls)", "tool Read"]
    assert parse_markdown_agent("a.md", "---\nname: x\n---\n")[0].powers == ["all inherited tools"]
    assert parse_markdown_agent("a.md", "---\nname: x\ndescription: a: b: c\ntools: Read\n---\n")[0].powers == ["tool Read"]
    assert parse_markdown_agent("README.md", "# hi") == []


def test_crew_agent():
    agent, = parse_crew("agents.yaml", "a:\n  role: r\n  goal: g\n  allow_code_execution: true\nb: 1\n")
    assert agent.powers == ["allow_code_execution"]


WORKFLOW = """
on: push
permissions: write-all
jobs:
  build: {runs-on: x, steps: [{run: make}]}
  bot:
    runs-on: x
    steps:
      - uses: anthropics/claude-code-action@v1
        with: {anthropic_api_key: "${{ secrets.KEY }}"}
  cli:
    runs-on: x
    permissions: {contents: read}
    steps: [{run: "npx x && claude -p 'fix it'"}]
"""


def test_workflow_agents():
    bot, cli = parse_workflow("w.yml", WORKFLOW)
    assert {next(p for p in bot.powers if p.startswith("action anthropics/claude-code-action@")), "github write-all", "secret KEY"} <= set(bot.powers)
    assert "github contents:read" in cli.powers and any(p.startswith("command ") for p in cli.powers)


# Output

def test_exit_codes(repo, capsys):
    path = str(repo)
    assert main(["scan", path]) == 0
    assert main(["scan", path, "--fail-on", "warning"]) == 1
    people = repo / "people.csv"
    people.write_text("person,status,aliases\nmaya,left,m@x.com mm\n")
    main(["accept", PAY, "--owner", "MM", "--path", path])
    assert main(["scan", path, "--people", str(people)]) == 1
    assert main(["scan", path, "--people", str(people), "--fail-on", "never"]) == 0
    people.write_text("person,status\nmaya,gone\n")
    assert main(["scan", path, "--people", str(people)]) == 2
    assert main(["scan", str(repo / "missing")]) == 2


def test_people_aliases(tmp_path):
    f = tmp_path / "p.csv"
    f.write_text("person,status,aliases\nmaya,left,@mm m@x.com\n")
    assert set(load_people(f)) == {"maya", "mm", "m@x.com"}


def test_agent_name_cannot_inject_pipeline_commands(repo, capsys, monkeypatch, tmp_path):
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "s.md"))
    (repo / ".mcp.json").write_text(json.dumps({"mcpServers": {"a\n::error::pwned\r::set-env": {"command": "x"}}}))
    main(["scan", str(repo), "--format", "github"])
    lines = capsys.readouterr().out.replace("\r", "\n").splitlines()
    assert [x for x in lines if x.startswith("::")] == [x for x in lines if x.startswith("::warning file=.mcp.json,title=DG002::")]
    assert len([x for x in lines if x.startswith("::")]) == 1


def test_sarif_and_text(repo):
    agents, findings = scan(repo)
    result, = sarif_report(findings)["runs"][0]["results"]
    assert result["ruleId"] == "DG002" and result["level"] == "warning"
    assert "Agents checked: 1. Clear: 0. Errors: 0. Warnings: 1." in text_report(agents, findings)
    assert github_report(findings).startswith("::warning ")


def test_demo(capsys):
    assert main(["demo"]) == 0
    out = capsys.readouterr().out
    assert "DG001" in out and "DG004" in out and "Sam gets 5 decisions" in out
