# Real situations

What happens to an AI agent when the person responsible for it goes, and what each choice means for the systems and for the business.

Maya and Sam are invented names. The situations are not: each one is linked to a published source where there is one, and marked where there is not.

## The choices

Maya built an agent that pays suppliers. She leaves, and Sam is asked to take it over. The technical outcomes assume that Maya is on your list of people who have left, that the check is required before merging, and that the Kubernetes policy is refreshed. An agent that appears both as a file and as a Kubernetes workload has two records, and each needs its own decision.

| Sam's choice | Technical outcome | Business outcome |
|---|---|---|
| **Accepts** | The check passes. New pods start. The exact powers he saw are recorded with his name and the date. | Payments go on. One named person answers for them. |
| **Rejects, with a reason** | The check fails. New pods are refused, if the refused agent is the Kubernetes one. His name, the date, and the reason are recorded. | No new version of the payments agent goes out under nobody's name. Someone still has to stop the one that is running. Managers can see why Sam said no, and choose someone else. |
| **Accepts part** and refuses the payment power, with a reason | The check fails until that power is removed from the agent. Then it passes, usually without another approval. If the power comes back, it fails again. | Invoice reading resumes as soon as the change is made. Payment stays with the team that should own it. |
| **Names a deputy** until Friday | The check passes until the end of Friday (UTC). After that it fails, and the cluster refuses new pods by itself. | Payday is met. The exception ends on its own. |
| **Does nothing** | The check keeps failing. If your list says when Maya left, `delegrant status` counts the days, and after 14 advises shutting the agent down. | The decision stays visible instead of being forgotten. |
| **Nobody wants it** | The agent and its keys are deleted, and `delegrant forget` clears the record. | Less cost, and fewer keys that could be stolen. |

An agent that is already running keeps running in every case until someone stops it. `delegrant k8s check` lists those.

## Where these situations come from

**Access left on as a favour.** A security company let a departing engineer keep one account so that he could finish some work. Nothing ended that exception. His laptop was later compromised, private code was taken, and the company found out about four months later ([report](https://www.techtarget.com/cybersecurity/news/366651571/CrowdSec-breach-exposes-security-blind-spots-in-developer-access)). That was a person's account, not an agent. The lesson is the same: a temporary exception needs an end date that a machine enforces.

    delegrant accept .claude/agents/pay.md --owner priya --until 2027-01-08

**An account that outlived its owner.** Attackers entered a US state government network through a former employee's administrator account ([CISA advisory AA24-046A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-046a)). OWASP (Open Worldwide Application Security Project) lists improper offboarding first among its [top 10 risks for non-human identities](https://owasp.org/www-project-non-human-identities-top-10/2025/top-10-2025/).

    delegrant handover maya --people people.csv

**Nobody claims the agent.** One [industry guide](https://nhimg.org/ownership-for-orphaned-and-abandoned-ai-agents-guide) says that a person who claims an orphaned agent must accept it, confirm its purpose, and approve its access, and that an agent nobody claims in time should be retired. It gives 14 days as an example, which is the default here.

    delegrant status --people people.csv --claim-days 14

**The person asked says no.** We found no published numbers on how often this happens. It is included because a record that cannot show a refusal makes "refused" and "not asked yet" look the same.

    delegrant decline .claude/agents/pay.md --owner sam --reason "Payments belong to finance"

**Someone changes team.** They are still in the company, so a list of leavers does not show them. Mark them as `moved` with a date. What they accepted before that date needs a new owner. They can still own agents in the new role.

    person,status,aliases,since
    maya,moved,maya@example.com,2027-01-04

**The agent does more than the new owner wants.** Refuse one power and keep the rest.

    delegrant accept .claude/agents/pay.md --owner sam --without "tool pay_invoice" --reason "Payments belong to finance"

## Challenges to expect

| Challenge | What helps |
|---|---|
| **People will accept everything to be done with it.** No tool can make someone read. | Groups are sorted by risk, and unusual powers are marked. Ask for a reason on risky ones. |
| **Blocking can stop real work.** | Start with `--fail-on never` and `--warn-only`. Name deputies for urgent work before you turn blocking on. |
| **The list of leavers is late or wrong.** | Export it from your identity system or HR on a schedule, and use `--refresh-hours`, so an old list is not trusted for ever. |
| **The leaver may have copied a key.** | `delegrant handover maya --keys` lists the keys to replace. Accepting an agent does not cancel a copy. |
| **Someone records a decision in another person's name.** | The check warns when the author of the commit is someone else. Require reviews and signed commits. |
| **A big company may already have a product for this.** | Delegrant covers agents defined in repositories and Kubernetes. It does not replace an identity governance product. |
