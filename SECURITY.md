# Security policy

## Report a problem privately

Please do not open a public issue for a security problem. Use GitHub's private form instead:

**[Report a vulnerability](https://github.com/soumyasagiri/delegrant/security/advisories/new)**

Please include:

- the version or commit you used
- the steps, or a small example, that show the problem
- what an attacker could do with it

Do not send real passwords, keys or customer data. Replace them with made-up values.

## What to expect

One person maintains this project, so there is no guaranteed response time. Confirmed problems will be fixed on `main` and described in a security advisory. You will be credited unless you ask not to be.

## Supported versions

Only the latest release gets security fixes.

## What counts as a security problem

- a check passes when the documented rules say it should fail
- the Kubernetes policy lets in a pod that it should refuse
- a file in a scanned repository makes Delegrant run code or write outside that repository
- a secret with a recognizable format appears in the output or in `.delegrant.yml`

These are not security problems, so please open a normal issue:

- limits already listed under [What it cannot do](README.md#what-it-cannot-do)
- wrong or missing warnings that do not let anything through
