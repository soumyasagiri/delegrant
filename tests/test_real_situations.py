# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/delegrant
"""One test for each situation in USE_CASES.md, run through the command line like a person would."""
import datetime as dt
import json
import subprocess

import pytest
import yaml

from delegrant import check, k8s
from delegrant.cli import main

TODAY = dt.date.today()
DAY = lambda n: (TODAY + dt.timedelta(days=n)).isoformat()  # noqa: E731
PAY, READ = ".claude/agents/pay.md", ".claude/agents/read.md"


@pytest.fixture
def repo(tmp_path):
    (tmp_path / ".claude/agents").mkdir(parents=True)
    (tmp_path / PAY).write_text("---\nname: pay\ntools: Read, pay_invoice\n---\n")
    (tmp_path / READ).write_text("---\nname: read\ntools: Read\n---\n")
    check.accept(tmp_path, [PAY, READ], "maya", DAY(-90))
    people(tmp_path, f"maya,left,,{DAY(-3)}")
    return tmp_path


def people(root, *rows):
    (root / "people.csv").write_text("\n".join(["person,status,aliases,since", *rows, "sam,active,,", "priya,active,,"]) + "\n")


def run(root, *args, who=True):
    return main([*args, "--path", str(root), *(["--people", str(root / "people.csv")] if who else [])])


def rules(root):
    return {f.agent: f.rule for f in check.scan(root, check.load_people(root / "people.csv"), 0)[1] if f.level == "error"}


def states(root, capsys, *extra):
    capsys.readouterr()
    run(root, "status", "--format", "json", *extra)
    return {r["agent"]: r for r in json.loads(capsys.readouterr().out)}


def test_the_new_owner_says_no(repo, capsys):
    assert run(repo, "decline", PAY, "--owner", "sam", "--reason", "I do not run payments", who=False) == 0
    assert rules(repo) == {PAY: "DG011", READ: "DG001"}
    row = states(repo, capsys)[PAY]
    assert row["state"] == "declined" and "sam declined it" in row["note"] and "I do not run payments" in row["note"]
    assert check.currently_accepted(repo, check.load_people(repo / "people.csv")) == {}
    run(repo, "accept", PAY, "--owner", "priya", who=False)   # someone else says yes
    assert rules(repo) == {READ: "DG001"}


def test_a_refusal_needs_a_reason_and_never_removes_the_present_owner(repo):
    people(repo)   # maya has not left
    assert run(repo, "decline", PAY, "--owner", "sam", "--reason", "  ", who=False) == 2
    assert run(repo, "decline", PAY, "--owner", "sam", "--reason", "too busy", who=False) == 0
    assert rules(repo) == {}


def test_an_owner_gives_an_agent_back(repo):
    people(repo)
    run(repo, "decline", PAY, "--owner", "maya", "--reason", "new project", who=False)
    assert rules(repo) == {PAY: "DG011"}


def test_the_new_owner_accepts_only_part(repo, capsys):
    assert run(repo, "accept", PAY, "--owner", "sam", "--without", "tool pay_invoice", who=False) == 2   # why?
    assert run(repo, "accept", PAY, "--owner", "sam", "--without", "tool pay_invoice", "--reason",
               "payments belong to finance", who=False) == 0
    assert "refused" in capsys.readouterr().out and rules(repo)[PAY] == "DG003"
    assert "payments belong to finance" in states(repo, capsys)[PAY]["note"]
    (repo / PAY).write_text("---\nname: pay\ntools: Read\n---\n")
    assert PAY not in rules(repo)   # removing the power is enough
    (repo / PAY).write_text("---\nname: pay\ntools: Read, pay_invoice\n---\n")
    assert rules(repo)[PAY] == "DG003"   # and it cannot come back quietly
    assert run(repo, "accept", PAY, "--owner", "sam", "--without", "tool typo", "--reason", "x", who=False) == 2


def test_nobody_answers(repo, capsys):
    row = states(repo, capsys)[PAY]
    assert row["state"] == "waiting" and row["waited_days"] == 3 and not row["overdue"]
    people(repo, f"maya,left,,{DAY(-20)}")
    row = states(repo, capsys)[PAY]
    assert row["overdue"] and "shut it down" in row["note"]
    assert run(repo, "status", "--check") == 1 and run(repo, "status") == 0


def test_a_deputy_covers_payday(repo, capsys):
    run(repo, "accept", PAY, "--owner", "priya", "--until", DAY(5), who=False)
    assert states(repo, capsys)[PAY]["state"] == "temporary" and PAY not in rules(repo)
    later = dt.datetime.now(dt.timezone.utc).timestamp() + 7 * 86400
    found = check.scan(repo, check.load_people(repo / "people.csv"), 0, None, later)[1]
    assert (PAY, "DG008") in [(f.agent, f.rule) for f in found]


def test_someone_changes_team(repo):
    people(repo, f"maya,moved,,{DAY(-3)}")
    assert rules(repo) == {PAY: "DG001", READ: "DG001"}
    check.accept(repo, [READ], "maya", DAY(-1))   # in the new role, maya can own agents again
    assert rules(repo) == {PAY: "DG001"}
    people(repo, f"maya,moved,,{DAY(5)}")
    assert rules(repo) == {}   # not yet
    people(repo, "maya,moved,,")
    with pytest.raises(ValueError, match="needed for someone who moved"):
        check.load_people(repo / "people.csv")


def test_nobody_wants_it(repo):
    run(repo, "accept", READ, "--owner", "sam", who=False)
    (repo / PAY).unlink()
    assert rules(repo) == {PAY: "DG010"}
    assert run(repo, "forget", PAY, who=False) == 0 and rules(repo) == {}


def test_refusing_a_group_and_showing_it_to_the_next_person(repo, capsys):
    capsys.readouterr()
    run(repo, "handover", "maya")
    group = capsys.readouterr().out.split("[")[1].split("]")[0]
    assert run(repo, "handover", "maya", "--to", "sam", "--decline", group) == 2   # no reason given
    assert run(repo, "handover", "maya", "--to", "sam", "--decline", group, "--reason", "not my area") == 0
    capsys.readouterr()
    run(repo, "handover", "maya")
    assert "sam declined 1: not my area" in capsys.readouterr().out
    assert run(repo, "handover", "maya", "--to", "priya", "--accept", group) == 0


def test_a_refused_agent_cannot_start_in_the_cluster(tmp_path):
    spec = {"serviceAccountName": "payer", "containers": [{"name": "a", "image": "i"}]}
    (tmp_path / "a.yaml").write_text(yaml.safe_dump({
        "kind": "Deployment", "metadata": {"name": "p", "namespace": "pay"},
        "spec": {"template": {"metadata": {"labels": {"delegrant-agent": "true"}}, "spec": spec}}}))
    data = lambda: k8s.config_map(check.currently_accepted(tmp_path))["data"]  # noqa: E731
    check.decline(tmp_path, ["kubernetes/pay/payer"], "sam", "no", DAY(0))
    assert data() == {}
    check.accept(tmp_path, ["kubernetes/pay/payer"], "priya", DAY(0))
    assert list(data()) == ["pay.payer"]


def test_a_refusal_recorded_in_someone_elses_name_is_reported(repo):
    def git(*args):
        subprocess.run(["git", "-C", str(repo), "-c", "user.name=mallory", "-c", "user.email=m@x.com",
                        "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)
    git("init")
    check.decline(repo, [PAY], "sam", "no", DAY(0))
    git("add", ".")
    git("commit", "-m", "x")
    found = check.scan(repo, check.load_people(repo / "people.csv"))[1]
    assert any(f.rule == "DG009" and "declined, but" in f.message for f in found)


def test_a_reason_cannot_leak_a_secret_or_forge_a_line(repo):
    check.decline(repo, [PAY], "sam", "no\n::error::x sk-live-SECRET123456", DAY(0))
    text = (repo / check.RECORD).read_text()
    assert "SECRET123456" not in text and "\n::error" not in text


# Found by an independent review of 0.3.0 before release.

def commit(root, who):
    if not (root / ".git").exists():
        subprocess.run(["git", "-C", str(root), "init"], check=True, capture_output=True)
    for cmd in (["add", "."], ["commit", "-m", "x"]):
        subprocess.run(["git", "-C", str(root), "-c", f"user.name={who}", "-c", f"user.email={who}@x.com",
                        "-c", "commit.gpgsign=false", *cmd], check=True, capture_output=True)


def test_a_forged_refusal_of_the_present_owner_is_reported(repo):
    people(repo)
    check.decline(repo, [PAY], "maya", "x", DAY(0))
    commit(repo, "mallory")
    found = [(f.agent, f.rule) for f in check.scan(repo, check.load_people(repo / "people.csv"))[1]]
    assert (PAY, "DG009") in found and (PAY, "DG011") in found


def test_refusing_under_another_name_counts(repo):
    (repo / "people.csv").write_text("person,status,aliases\nsam,active,sam@x.com\n")
    check.accept(repo, [PAY], "sam@x.com", DAY(-1))
    assert run(repo, "decline", PAY, "--owner", "sam", "--reason", "x") == 0
    assert rules(repo)[PAY] == "DG011"


def test_an_edited_reason_is_noticed(repo):
    check.decline(repo, [PAY], "sam", "too risky", DAY(0))
    file = repo / check.RECORD
    file.write_text(file.read_text().replace("too risky", "fine by me"))
    assert "DG004" in [f.rule for f in check.scan(repo, None, 0)[1] if f.agent == PAY]


def test_the_weekly_issue_shows_names_and_reasons_as_plain_text(repo, capsys):
    check.decline(repo, [PAY], "sam\n# heading", "[x](https://evil.example) @acme/all <img src=x> ~~~~ `", DAY(0))
    capsys.readouterr()
    run(repo, "status", "--format", "markdown")
    out = capsys.readouterr().out
    start, end = out.index("~~~~text"), out.rindex("~~~~")
    assert out.count("~~~~") == 2 and start < out.index("@acme") < end and "\n# heading" not in out


@pytest.mark.parametrize("bad", [{"declined": "x"}, {"declined": True}, {"declined": ["x"]}, {"refused": 5},
                                 {"owner": "a", "until": "soon"}, {"owner": "a", "powers": "x"}])
def test_a_malformed_record_is_an_error_not_a_decision(repo, bad):
    (repo / check.RECORD).write_text(yaml.safe_dump({"agents": {PAY: bad}}))
    assert run(repo, "status", "--check") == 2 and main(["scan", str(repo)]) == 2


def test_agents_never_accepted_are_in_the_reminder(tmp_path, capsys):
    (tmp_path / ".claude/agents").mkdir(parents=True)
    (tmp_path / PAY).write_text("---\nname: pay\ntools: Read\n---\n")
    assert run(tmp_path, "status", "--check", who=False) == 1 and PAY in capsys.readouterr().out


def test_kubernetes_is_mentioned_only_for_kubernetes_agents(repo, capsys):
    run(repo, "decline", PAY, "--owner", "sam", "--reason", "x", who=False)
    out = capsys.readouterr().out
    assert "Kubernetes" not in out and "Still on record as owner: maya" in out


def test_an_expired_deputy_does_not_hide_a_refusal(repo):
    check.accept(repo, [PAY], "priya", DAY(-9), DAY(-2))
    check.decline(repo, [PAY], "sam", "x", DAY(-1))
    assert rules(repo)[PAY] == "DG011"


def test_an_agent_given_back_is_still_in_the_handover(repo, capsys):
    check.decline(repo, [PAY], "maya", "x", DAY(0))
    capsys.readouterr()
    run(repo, "handover", "maya")
    assert PAY in capsys.readouterr().out


def test_forgetting_a_refused_agent_says_so(repo, capsys):
    check.decline(repo, [PAY], "sam", "too risky", DAY(0))
    (repo / PAY).unlink()
    run(repo, "forget", PAY, who=False)
    assert "too risky" in capsys.readouterr().out


def test_bad_dates_in_the_people_file(repo):
    people(repo, "maya,left,,2027-13-45")
    with pytest.raises(ValueError):
        check.load_people(repo / "people.csv")


def test_refusing_under_another_name_counts_even_without_the_people_file(repo):
    (repo / "people.csv").write_text("person,status,aliases\nsam,active,sam@x.com\n")
    check.accept(repo, [PAY], "sam@x.com", DAY(-1))
    check.decline(repo, [PAY], "sam", "x", DAY(0))
    assert rules(repo)[PAY] == "DG011"


def test_status_shows_a_refusal_after_a_deputy_expired(repo, capsys):
    check.accept(repo, [PAY], "priya", DAY(-9), DAY(-2))
    check.decline(repo, [PAY], "sam", "too risky", DAY(-1))
    row = states(repo, capsys)[PAY]
    assert row["state"] == "declined" and "too risky" in row["note"] and row["waited_days"] == 2


def test_a_name_that_is_not_text_is_explained(repo):
    (repo / check.RECORD).write_text("agents: {5: {owner: a}}\n")
    with pytest.raises(ValueError, match="must be text"):
        check.load_record(repo)
