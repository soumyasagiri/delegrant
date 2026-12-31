# Delegrant

**Find the AI agents in your repository whose owner has left.**

People leave. Their AI agents keep running, with the same keys and the same powers. Delegrant lists every agent in a repository and shows what each can do. It warns when nobody has accepted an agent. It fails the build when the owner has left, the agent's powers have changed, or a new owner never accepted.

## Try it in 10 seconds

```bash
uvx --from git+https://github.com/soumyasagiri/delegrant delegrant demo
```

Then check your own repository. It needs no setup and sends nothing anywhere:

```bash
uvx --from git+https://github.com/soumyasagiri/delegrant delegrant scan
```

No `uv`? Use `pip install git+https://github.com/soumyasagiri/delegrant`, then `delegrant scan`.

```
ERROR   DG001  .mcp.json#payments
        maya owns this agent and has left.
        Fix: delegrant accept '.mcp.json#payments' --owner NAME
```

## Add it to your pipeline

Save this as `.github/workflows/delegrant.yml`:

```yaml
name: Delegrant
on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: "17 6 * * 1"
permissions:
  contents: read
jobs:
  agent-owners:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: soumyasagiri/delegrant@v0.1.0
```

The first run only warns, so it will not break your build. The weekly run matters: people leave without making a commit.

## Accept an agent

```bash
delegrant accept '.mcp.json#payments' --owner sam
```

This prints everything the agent can do and records it in `.delegrant.yml`. Commit that file. If the agent later gains a power, or someone types a new owner's name over the old one, the check fails until the owner accepts again.

## What it checks

| Rule | Level | Meaning |
|---|---|---|
| DG001 | error | The owner has left |
| DG002 | warning | Nobody has accepted this agent |
| DG003 | error | The agent's powers changed after the owner accepted them |
| DG004 | error | The owner was changed, but the new owner never accepted |
| DG005 | warning | The owner has not committed here for 90 days |
| DG006 | warning | This pull request changes who accepted an agent |
| DG007 | warning | An agent file could not be read |

It finds MCP (Model Context Protocol) servers in `.mcp.json` and `mcp.json`, agents in `.claude/agents` and `.github/agents`, CrewAI `agents.yaml` files, and GitHub workflow jobs that run Claude Code, Codex, Gemini or Copilot.

## Tell it who has left

Delegrant can only be sure someone left if you tell it. Pass a CSV file:

```csv
person,status,aliases
maya,left,maya@example.com
sam,active,sam@example.com
```

```bash
delegrant scan --people people.csv
```

A list of who has left is personal data. Do not commit it to a public repository. Without the file, Delegrant uses commit activity as a hint and only warns.

## Other options

- `--fail-on warning` is stricter; `--fail-on never` only reports.
- `--sarif delegrant.sarif` writes a file for GitHub code scanning.
- `--format json` is for other tools.
- A `pre-commit` hook with the id `delegrant` is included.

## What it cannot do

- **Prove who ran `accept`.** Anyone who can commit can run it. Add `.delegrant.yml` and `.github/workflows/` to `CODEOWNERS` and require review, so an owner has to approve their own entry.
- **Switch an agent off.** It reports problems and can fail the build. Removing keys is up to you.
- **See agents that are not in the repository**, such as ones set up in a web console.
- **Know every power.** It reads what the files declare, not what a server really does.

## How it relates to the protocol

This tool applies one rule to files in a repository: *when an agent changes hands, it should keep only the powers its new owner agreed to.* The [Delegrant protocol](https://github.com/soumyasagiri/non-human-identity-delegation) and [Internet-Draft](https://datatracker.ietf.org/doc/draft-sagiri-agent-accepted-accountability/) describe how running systems can enforce the same rule. The tool does not implement the protocol's signed messages.

## Credit and reuse

Created by [Soumya Sagiri](https://github.com/soumyasagiri).

You may use, change, and share this work under the Apache License 2.0. If you redistribute it or a modified version, the license requires you to keep the copyright and attribution notices, include the license, carry forward the attribution in [`NOTICE`](NOTICE), and mark the files you changed.

If you use this in a product, paper, or talk, please cite it using [`CITATION.cff`](CITATION.cff).

AI tools were used to help develop the code and text. The author is responsible for the content.
