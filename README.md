# Delegrant

**When an AI agent's owner leaves, nothing continues unless the new owner accepts it.**

People leave. Their AI agents keep running, with the same keys and the same powers. Delegrant lists the agents it finds in a repository and shows what each can do. It warns when nobody has accepted an agent. It fails the build when the owner has left, the agent's powers have changed, or a new owner never accepted.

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
      - uses: soumyasagiri/delegrant@v0.3.0
```

The first run only warns, so it will not break your build. The weekly run matters: people leave without making a commit.

## Accept an agent

```bash
delegrant accept '.mcp.json#payments' --owner sam
```

This prints everything the agent can do and records it in `.delegrant.yml`. Commit that file. If the agent later gains a power, or someone types a new owner's name over the old one, the check fails until the owner accepts again.

## When someone leaves

```bash
delegrant handover maya --people people.csv
```

This groups Maya's agents by what they can do, riskiest first, so the new owner makes a few decisions instead of reading every file. Rare powers inside a group are marked. Risk comes from the powers. A reassuring name or description never lowers it, and anything Delegrant does not recognise counts as risky.

```bash
delegrant handover maya --keys                                      # long-lived keys to replace, each one once
delegrant handover maya --to sam --accept ID                        # accept one decision
delegrant handover maya --to deputy --accept ID --until 2027-01-08   # a deputy, for a few days
```

A decision covers only the agents and powers that were shown. If one changes, its number changes too, and the old number is refused.

**Replace the keys first.** Accepting an agent does not cancel a key the leaver may have copied. Give new keys only to agents the new owner accepts, and delete the keys nobody claims. Where you can, use short-lived tokens that the platform issues to the workload, so there is less to replace next time.

### If the new owner says no

```bash
delegrant decline .claude/agents/pay.md --owner sam --reason "Payments belong to finance" --people people.csv
delegrant accept .claude/agents/pay.md --owner sam --without "tool pay_invoice" --reason "Payments belong to finance"
delegrant status --people people.csv        # accepted, refused, waiting, and for how long
```

The first refuses the agent. The second refuses one power and accepts the rest; the check fails until that power is removed. In a workflow, removing a power can change other recorded parts too, and then the owner accepts once more. Both record who, when, and why. [`examples/ownership-reminder.yml`](examples/ownership-reminder.yml) lists what is still waiting in a GitHub issue every week.

[**Real situations**](USE_CASES.md) shows what each choice does, technically and for the business, with sources.

## Kubernetes

Delegrant can stop an unaccepted agent from starting in a cluster. It uses a rule type built into Kubernetes 1.30 and later, so there is no server to run.

```bash
delegrant k8s policy --people people.csv > policy.yaml
kubectl apply -f policy.yaml
kubectl label namespace payments delegrant=enforce
```

Start with `--warn-only`, which warns and does not block. Use this for namespaces that hold agents: **every** pod in an enforced namespace needs an acceptance, or an exception with `--not-agent NAMESPACE/ACCOUNT`. Allow helper images your platform adds with `--allow-image`.

Mark an agent with the pod label `delegrant-agent: "true"`. Pods that use a well-known AI variable, such as `OPENAI_API_KEY`, are found without it.

A new pod is refused if:

- its owner has left, or nobody accepted it
- it uses an image, command, hook or health-check command, secret, storage or host access that was not accepted
- a temporary acceptance has run out; the cluster checks this by itself
- the list of who has left is out of date, if you set `--refresh-hours`

[`examples/kubernetes-refresh.yml`](examples/kubernetes-refresh.yml) refreshes the policy every hour. Pods that are already running are not stopped, so it also reports those:

```bash
kubectl get pods -A -o json | delegrant k8s check --people people.csv
```

To roll back an agent, revert its commit. That restores the acceptance for the old version too. With `--strict`, the owner has to make or repeat that acceptance.

If a command seems to hold a secret, the agent is left out of the policy and its new pods are refused, so that the secret is not copied into the cluster. Move it to a Kubernetes Secret.

## What it checks

| Rule | Level | Meaning |
|---|---|---|
| DG001 | error | The owner has left or changed role |
| DG002 | warning | Nobody has accepted this agent |
| DG003 | error | The agent's powers changed after the owner accepted them |
| DG004 | error | The owner was changed, but the new owner never accepted |
| DG005 | warning | The owner has not committed here for 90 days |
| DG006 | warning | This pull request changes who accepted an agent |
| DG007 | warning | A file may hold an agent but could not be checked. |
| DG008 | error | A temporary acceptance has run out |
| DG011 | error | Someone was asked to take over and refused, and nobody else has accepted |
| DG010 | error | An accepted agent can no longer be found. If you removed it, run `delegrant forget` |
| DG009 | warning | Someone other than the owner recorded the acceptance |

It finds MCP (Model Context Protocol) servers in `.mcp.json` and `mcp.json`, agents in `.claude/agents` and `.github/agents`, CrewAI `agents.yaml` files, Kubernetes manifests, and GitHub workflow jobs that run Claude Code, Codex, Gemini or Copilot.

## Tell it who has left

Delegrant can only be sure someone left if you tell it. Pass a CSV file:

```csv
person,status,aliases,since
maya,left,maya@example.com,2026-12-15
sam,active,sam@example.com,
```

Use `moved` for someone who changed role; `since` is then required. For someone who left, `since` is optional; with it, `status` counts the days that the agents they had accepted have been without an owner. A date in the future takes effect on that day.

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

- **Prove who ran `accept` or `decline`.** Anyone who can commit can run them. Add `.delegrant.yml` and `.github/workflows/` to `CODEOWNERS` and require review, so an owner has to approve their own entry. For Kubernetes, `--strict` counts an acceptance only if its owner is the author of the commit. Git author names can be faked, so also require signed commits.
- **Switch off an agent that is running.** It can fail the build and refuse new pods. Stopping a running pod and replacing keys are up to you.
- **Know on its own that someone left.** You supply the list, for example from Okta, Entra or HR.
- **See rights given inside the cluster.** It shows roles it finds in your files. A role added directly in the cluster is not seen.
- **Protect itself from cluster admins.** Anyone who can edit the policy, its ConfigMap or the namespace label can get around it. Limit who can.
- **Read templates or custom agent types.** Render Helm charts first. Kinds such as kagent's `Agent` are reported as not checked.
- **See agents that are not in the repository**, such as ones set up in a web console.
- **Know every power.** It reads what the files declare, not what a server really does.
- **Check everything in a pod.** Plain environment values, HTTP hooks and health checks, mounted ConfigMaps, image pull secrets, and what an `--allow-image` helper runs are not compared. An image tag can be moved to different content, so accept images by digest.
- **Recognise every way to start an agent.** In workflows it looks for the usual commands and actions. One started by your own script or another tool is not found.
- **Compare the values of secrets.** For a variable whose name suggests a secret, only the name is recorded.
- **Catch every secret in your files.** It hides text that looks like a secret and shows a short fingerprint instead. A secret with no recognisable shape can still appear in the record, so keep secrets out of commands.

## How it relates to the protocol

This tool applies one rule to files in a repository: *when an agent changes hands, it should keep only the powers its new owner agreed to.* The [Delegrant protocol](https://github.com/soumyasagiri/non-human-identity-delegation) and [Internet-Draft](https://datatracker.ietf.org/doc/draft-sagiri-agent-accepted-accountability/) describe how running systems can enforce the same rule. The tool does not implement the protocol's signed messages.

## Credit and reuse

Created by [Soumya Sagiri](https://github.com/soumyasagiri).

You may use, change, and share this work under the Apache License 2.0. If you redistribute it or a modified version, the license requires you to keep the copyright and attribution notices, include the license, carry forward the attribution in [`NOTICE`](NOTICE), and mark the files you changed.

If you use this in a product, paper, or talk, please cite it using [`CITATION.cff`](CITATION.cff).

AI tools were used to help develop the code and text. The author is responsible for the content.
