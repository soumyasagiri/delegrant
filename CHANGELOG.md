# Changelog

## 0.3.0

- `delegrant decline`: records that someone was asked to take an agent and said no, with the reason (new rule DG011).
- `--without`: accept an agent but refuse one of its powers, with the reason.
- `delegrant status`: what is accepted, refused, and waiting, and for how many days.
- People can be listed as `moved`, for someone who changed role, with a `since` date.
- `USE_CASES.md`: real situations, with technical and business outcomes. `examples/ownership-reminder.yml`: a weekly reminder.

## 0.2.0

- `delegrant handover`: groups a leaver's agents into a few decisions, lists the keys to replace, and records temporary acceptances.
- `delegrant k8s policy` and `delegrant k8s check`: refuse unaccepted agents in Kubernetes, and report running ones.
- New rules DG008 (temporary acceptance ran out) and DG009 (someone else recorded the acceptance).
- Permission modes, hooks, settings, workflow commands and changed hidden arguments now count as powers. **After upgrading, many agents accepted with 0.1.0 will ask for acceptance again.**
- New rule DG010: an accepted agent that can no longer be found is an error. `delegrant forget` removes the record of one you deleted.
- GitHub Actions are recorded with their version, so changing the version asks for acceptance again.
