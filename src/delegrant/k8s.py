# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/delegrant
"""Kubernetes: find agents in manifests, and stop unaccepted ones from starting.

The cluster side uses only a built-in ValidatingAdmissionPolicy and one
ConfigMap, so there is no extra server to run or to fail.
"""
from __future__ import annotations

import json
import re

import yaml

from .discover import Agent, _safe_args, clean, mark, mask, seal

LABEL = "delegrant-agent"
NAMESPACE = "delegrant-system"
PREFIX = "kubernetes/"
UNSET = PREFIX + "-/"   # the file names no namespace
_AI = r"OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_AI|MISTRAL|COHERE|GROQ|DEEPSEEK|XAI|HUGGINGFACE|LANGCHAIN|LANGSMITH"
AI_ENV = re.compile(rf"^({_AI}|AZURE_OPENAI|HF|LLM|MCP)_")
AI_SECRET = re.compile(r"openai|anthropic|claude|gemini|mistral|llm", re.I)
HINT = re.compile(rf"{LABEL}|kagent\.dev|\b({_AI}|AZURE_OPENAI|HF|LLM|MCP)_|name:.*(openai|anthropic|claude|gemini|"
                  r"mistral|llm)", re.I)
SECRET_NAME = re.compile(r"key|token|secret|passw|cred", re.I)
CHECKED_VOLUMES = ("emptyDir", "configMap", "downwardAPI", "secret", "projected", "hostPath")
PROBES = ("livenessProbe", "readinessProbe", "startupProbe")
ERRORS = (yaml.YAMLError, AttributeError, TypeError, ValueError, RecursionError)


def _dict(value) -> dict:
    if value is not None and not isinstance(value, dict):
        raise TypeError("expected named fields")
    return value or {}


def _list(value) -> list[dict]:
    if value is not None and not isinstance(value, list):
        raise TypeError("expected a list")
    return [_dict(v) for v in value or []]


def _pod(doc: dict) -> tuple[dict, dict] | None:
    """The metadata and spec of the pod inside a workload, or None."""
    if doc.get("kind") == "Pod":
        return _dict(doc.get("metadata")), _dict(doc.get("spec"))
    if doc.get("kind") not in ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job",
                               "CronJob", "Rollout", "Service"):
        return None
    spec = _dict(doc.get("spec"))
    if doc["kind"] == "CronJob":
        spec = _dict(_dict(spec.get("jobTemplate")).get("spec"))
    template = _dict(spec.get("template"))
    return (_dict(template.get("metadata")), _dict(template["spec"])) if template.get("spec") else None


def _containers(spec: dict) -> list[dict]:
    return [c for key in ("initContainers", "containers", "ephemeralContainers") for c in _list(spec.get(key))]


def _account(spec: dict) -> str:
    return str(spec.get("serviceAccountName") or spec.get("serviceAccount") or "default")   # the second is the old name


def _commands(box: dict) -> list[tuple[str, str, bool]]:
    """Everything a container starts: its own command, and those of its hooks and health checks."""
    found = [(box.get("command"), box.get("args"))]
    for hook in ("postStart", "preStop"):
        found.append((_dict(_dict(_dict(box.get("lifecycle")).get(hook)).get("exec")).get("command"), None))
    for probe in PROBES:
        found.append((_dict(_dict(box.get(probe)).get("exec")).get("command"), None))
    return [_command(c, a) for c, a in found if c is not None or a is not None]


def _exact(value) -> str:
    """Text for one line of the policy. The characters used as separators there are refused."""
    if re.search("[␟␞␤]", str(value)):
        raise ValueError("a reserved character")
    return str(value).replace("\n", "␤")


def _command(command, args) -> tuple[str, str, bool]:
    """A command as shown to people, with secrets hidden, and as the cluster compares it."""
    if not isinstance(command or [], list) or not isinstance(args or [], list):
        raise TypeError("expected a list")
    raw = "␞".join("␟".join(map(_exact, part or [])) for part in (command, args))
    shown = " ".join(_safe_args([*(command or []), *(args or [])]))
    shown = mask(shown)
    secret = "***" in shown   # decided before shortening
    shown = shown if len(shown) <= 80 else shown[:77] + "... (shortened)"
    return seal(f"command {shown} {mark(raw)}"), f"command {raw}", secret


def pod_powers(spec: dict, shared: list[str] = ()) -> tuple[list[str], dict[str, tuple[str, bool]]]:
    """What a pod can use, and the exact text of its commands. POLICY below checks the same things."""
    powers, exact = {f"service account {_account(spec)}"}, {}
    for box in _containers(spec):
        if box.get("image") not in shared:
            powers.add(f"image {box.get('image', '')}")
            for shown, raw, secret in _commands(box):
                powers.add(shown)
                exact[shown] = (raw, secret)
        context = _dict(box.get("securityContext"))
        if context.get("privileged"):
            powers.add("privileged container")
        powers |= {f"host capability {name}" for name in _dict(context.get("capabilities")).get("add") or []}
        if any(p.get("hostPort") for p in _list(box.get("ports"))):
            powers.add("host port")
        for env in _list(box.get("env")):
            ref = _dict(_dict(env.get("valueFrom")).get("secretKeyRef")).get("name")
            if ref:
                powers.add(f"secret {ref}")
            elif env.get("value") and SECRET_NAME.search(str(env.get("name"))):
                powers.add(f"secret written in env {env['name']}")
        powers |= {f"secret {e['secretRef']['name']}" for e in _list(box.get("envFrom"))
                   if _dict(e.get("secretRef")).get("name")}
    for volume in _list(spec.get("volumes")):
        if _dict(volume.get("secret")).get("secretName"):
            powers.add(f"secret {volume['secret']['secretName']}")
        for source in _list(_dict(volume.get("projected")).get("sources")):
            if _dict(source.get("secret")).get("name"):
                powers.add(f"secret {source['secret']['name']}")
            if _dict(source.get("serviceAccountToken")).get("audience"):
                powers.add(f"token for {source['serviceAccountToken']['audience']}")
        if volume.get("hostPath"):
            powers.add(f"host path {_dict(volume['hostPath']).get('path', '')}")
        elif volume.get("persistentVolumeClaim"):
            powers.add(f"volume claim {_dict(volume['persistentVolumeClaim']).get('claimName')}")
        elif volume.get("csi"):
            csi = _dict(volume["csi"])
            powers.add(f"csi driver {csi.get('driver')}")
            if _dict(csi.get("nodePublishSecretRef")).get("name"):
                powers.add(f"secret {csi['nodePublishSecretRef']['name']}")
            for key, value in _dict(csi.get("volumeAttributes")).items():
                raw = f"csi {_exact(csi.get('driver'))} {_exact(key)}={_exact(value)}"
                hide = SECRET_NAME.search(str(key)) and key != "secretProviderClass"
                shown = clean(f"csi {csi.get('driver')} {key}=*** {mark(raw)}") if hide else seal(raw)
                powers.add(shown)
                exact[shown] = (raw, bool(hide) or mask(raw) != raw)
        elif volume.get("ephemeral"):
            claim = _dict(_dict(_dict(volume["ephemeral"]).get("volumeClaimTemplate")).get("spec"))
            copied = [k for k in ("dataSource", "dataSourceRef", "volumeName") if claim.get(k)]
            powers.add(f"unsupported volume that copies existing data ({copied[0]})" if copied else "new volume")
        else:
            powers |= {f"unsupported volume {k}" for k in volume if k != "name" and k not in CHECKED_VOLUMES}
    for key, name in (("hostNetwork", "host network"), ("hostPID", "host processes"), ("hostIPC", "host memory")):
        if spec.get(key):
            powers.add(name)
    return sorted({p if p in exact else seal(p) for p in powers}), exact


def is_agent(meta: dict, spec: dict) -> bool:
    if str(_dict(meta.get("labels")).get(LABEL, "")).lower() == "true":
        return True
    boxes = _containers(spec)
    return (any(AI_ENV.match(str(e.get("name", ""))) for c in boxes for e in _list(c.get("env")))
            or any(AI_SECRET.search(str(_dict(e.get("secretRef")).get("name", "")))
                   for c in boxes for e in _list(c.get("envFrom"))))


def _rule_powers(role: dict) -> set[str]:
    powers = set()
    for rule in _list(role.get("rules")):
        for verb in rule.get("verbs") or []:
            groups = [f".{g}" if g else "" for g in rule.get("apiGroups") or [""]]
            names = f" named {','.join(map(str, rule['resourceNames']))}" if rule.get("resourceNames") else ""
            powers |= {f"k8s {verb} {r}{g}{names}" for r in rule.get("resources") or [] for g in groups}
            powers |= {f"k8s {verb} {u}" for u in rule.get("nonResourceURLs") or []}
    if role.get("aggregationRule"):
        powers.add(f"k8s role {_dict(role.get('metadata')).get('name')} (its rules are filled in by the cluster)")
    return powers


def _subject(subject: dict, space: str) -> tuple[str, str]:
    """Namespace and account a binding applies to. "*" means every one."""
    kind, name = subject.get("kind"), str(subject.get("name"))
    if kind == "ServiceAccount":
        return subject.get("namespace") or space, name
    if kind == "User" and name.startswith("system:serviceaccount:"):
        return tuple((name.split(":") + [""])[2:4])
    if kind == "Group" and name.startswith("system:serviceaccounts:"):
        return name.split(":")[2], "*"
    if kind == "Group" and name in ("system:serviceaccounts", "system:authenticated"):
        return "*", "*"
    return "", ""


class _Rights:
    """What the roles in this repository give each service account."""

    def __init__(self, docs: list[dict]) -> None:
        roles: dict[tuple, set[str]] = {}
        self.given: list[tuple[str, str, set[str]]] = []
        for doc in docs:
            if doc.get("kind") in ("Role", "ClusterRole"):
                meta = _dict(doc.get("metadata"))
                space = meta.get("namespace", "-") if doc["kind"] == "Role" else ""
                # The same role in two files, such as test and production: count both.
                roles.setdefault((doc["kind"], space, meta.get("name")), set()).update(_rule_powers(doc))
        for doc in docs:
            if doc.get("kind") not in ("RoleBinding", "ClusterRoleBinding"):
                continue
            ref, space = _dict(doc.get("roleRef")), _dict(doc.get("metadata")).get("namespace", "-")
            key = (ref.get("kind"), space if ref.get("kind") == "Role" else "", ref.get("name"))
            powers = roles.get(key) or {f"k8s role {ref.get('name')} (rules not in this repository)"}
            where = "all namespaces" if doc["kind"] == "ClusterRoleBinding" else f"namespace {space}"
            powers = {f"{p} in {where}" for p in powers}
            for subject in _list(doc.get("subjects")):
                self.given.append((*_subject(subject, space), powers))

    def of(self, space: str, account: str) -> set[str]:
        found: set[str] = set()
        for where, who, powers in self.given:
            if who in (account, "*") and (where in (space, "*", "-") or space == "-"):
                found |= powers
        return found


def find_agents(files: list[tuple[str, str]]) -> tuple[list[Agent], list[tuple[str, str]]]:
    docs: list[tuple[str, dict]] = []
    unreadable: dict[str, str] = {}
    hinted = {path for path, text in files if HINT.search(text)}
    marked = {path for path, text in files if re.search(rf"{LABEL}[\"']?\s*:\s*[\"']?true|kagent\.dev", text, re.I)}
    for path, text in files:
        if not re.search(r"\bkind[\"']?\s*:", text):
            continue
        try:
            for doc in yaml.safe_load_all(text):
                items = doc.get("items") if isinstance(doc, dict) and str(doc.get("kind")).endswith("List") else None
                docs += [(path, d) for d in (items if isinstance(items, list) else [doc]) if isinstance(d, dict)]
        except ERRORS as exc:
            if path in hinted or re.search(r"kind[\"']?\s*:\s*[\"']?(Cluster)?Role", text):
                template = "{{" in text
                unreadable[path] = ("a template; render it first, for example with helm template" if template
                                    else f"not valid YAML ({type(exc).__name__})")
    usable = []
    for path, doc in docs:
        try:
            _Rights([doc])
            usable.append(doc)
        except ERRORS:
            unreadable[path] = "a role or binding is malformed"
    rights, merged, seen = _Rights(usable), {}, set()
    for path, doc in docs:
        try:
            pod = _pod(doc)
            if not pod or not is_agent(*pod):
                continue
            space, account = _dict(doc.get("metadata")).get("namespace") or "-", _account(pod[1])
            if not re.fullmatch(r"[\w.-]+", str(space)) or not re.fullmatch(r"[\w.-]+", account):
                raise ValueError("not a valid name")
            powers, exact = pod_powers(pod[1])
        except ERRORS:
            if path in hinted:
                unreadable[path] = f"this {doc.get('kind')} is malformed"
            continue
        seen.add(path)
        agent = merged.setdefault((space, account), Agent(f"{PREFIX}{space}/{account}", path, "Kubernetes agent"))
        agent.powers = sorted(set(agent.powers) | set(powers) | {seal(p) for p in rights.of(space, account)})
        agent.exact.update(exact)
    for path in marked - seen - set(unreadable):
        unreadable[path] = "marked as an agent, but this kind of object is not supported yet"
    return list(merged.values()), sorted(unreadable.items())


# Each check below mirrors pod_powers(). A pod may use less than the owner accepted. Two things are not
# checked here: rights given to the service account inside the cluster, and secrets written straight into env.
# Debug containers have their own type in Kubernetes, so they get their own copy of each container check.
_BOXES = "(object.spec.containers + (has(object.spec.initContainers) ? object.spec.initContainers : []))"
_CLEAN = "(!has(c.{0}) || c.{0}.all(x, !x.matches('[␟␞␤]')))"
_COMMAND = ("((has(c.command) ? c.command.join('␟') : '') + '␞' + (has(c.args) ? c.args.join('␟') : ''))"
            ".replace('\\n', '␤')")
_DEBUG = "(has(object.spec.ephemeralContainers) ? object.spec.ephemeralContainers : [])"


def _each_box(test: str) -> str:
    return f"variables.boxes.all(c, {test}) && variables.debug.all(c, {test})"


def _ok(kind: str, value: str) -> str:
    return f"('{kind} ' + {value}) in variables.accepted"


def _unless_exempt(checks: list[dict]) -> list[dict]:
    return [{**c, "expression": f"variables.exempt || ({c['expression']})"} for c in checks]


def _hook(path: str, before: str = "") -> str:
    run = f"c.{path}.exec.command"
    line = f"(({run}.join('␟')) + '␞').replace('\\n', '␤')"
    return (f"(!({before}has(c.{path}) && has(c.{path}.exec) && has({run})) || "
            f"({_ok('command', line)} && {run}.all(x, !x.matches('[␟␞␤]'))))")


def _host(field: str, power: str) -> str:
    return f"(!has(object.spec.{field}) || !object.spec.{field} || '{power}' in variables.accepted)"


POLICY = {
    "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy",
    "metadata": {"name": "delegrant-accepted-agents"},
    "spec": {
        "failurePolicy": "Fail",
        "paramKind": {"apiVersion": "v1", "kind": "ConfigMap"},
        "matchConstraints": {"resourceRules": [{
            "apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"],
            "resources": ["pods", "pods/ephemeralcontainers"]}]},
        # Labels and clean-up markers on running pods must stay editable, or finished jobs would hang.
        "matchConditions": [{"name": "starts-or-changes-the-pod", "expression":
                             "request.operation == 'CREATE' || object.spec != oldObject.spec"}],
        "variables": [
            {"name": "account", "expression":
                "has(object.spec.serviceAccountName) && object.spec.serviceAccountName != '' ? "
                "object.spec.serviceAccountName : 'default'"},
            {"name": "key", "expression": "request.namespace + '.' + variables.account"},
            {"name": "exempt", "expression": "has(params.data) && 'not-agents' in params.data && "
                                             "variables.key in params.data['not-agents'].split('\\n')"},
            {"name": "shared", "expression": "has(params.data) && 'shared-images' in params.data ? "
                                             "params.data['shared-images'].split('\\n') : []"},
            {"name": "accepted", "expression":
                "has(params.data) && variables.key in params.data ? params.data[variables.key].split('\\n') : []"},
            {"name": "boxes", "expression": _BOXES},
            {"name": "debug", "expression": _DEBUG},
            {"name": "volumes", "expression": "has(object.spec.volumes) ? object.spec.volumes : []"},
        ],
        "validations": _unless_exempt([
            {"expression": "size(variables.accepted) > 0",
             "messageExpression": "'Delegrant: no current owner has accepted agent ' + request.namespace + '/' + "
                                  "variables.account"},
            # Kubernetes sets the start time itself and ignores one sent by the caller.
            {"expression": "request.operation != 'CREATE' || variables.accepted.all(p, !p.startsWith('until ') || "
                           "timestamp(object.metadata.creationTimestamp) < timestamp(p.substring(6)))",
             "message": "Delegrant: this temporary acceptance has run out"},
            {"expression": "request.operation != 'CREATE' || !has(params.data) || !('fresh-until' in params.data) || "
                           "timestamp(object.metadata.creationTimestamp) < timestamp(params.data['fresh-until'])",
             "message": "Delegrant: the list of who has left is out of date; run the refresh job"},
            {"expression": _each_box("c.image in variables.shared || " + _ok("image", "c.image")),
             "message": "Delegrant: this image is not the one the owner accepted"},
            {"expression": _each_box(
                "c.image in variables.shared || ((!has(c.command) && !has(c.args)) || " + _ok("command", _COMMAND) + ") && "
                + _CLEAN.format("command") + " && " + _CLEAN.format("args")),
             "message": "Delegrant: the container starts a different command from the one the owner accepted"},
            {"expression": _each_box("c.image in variables.shared || (" + " && ".join(
                [_hook("lifecycle.postStart", "has(c.lifecycle) && "), _hook("lifecycle.preStop", "has(c.lifecycle) && ")]
                + [_hook(p) for p in PROBES]) + ")"),
             "message": "Delegrant: a hook or health check runs a command the owner did not accept"},
            {"expression": _each_box("!has(c.ports) || c.ports.all(p, !has(p.hostPort) || p.hostPort == 0) || "
                                     "'host port' in variables.accepted"),
             "message": "Delegrant: the owner did not accept a port on the host machine"},
            {"expression": _each_box(
                "!has(c.securityContext) || ((!has(c.securityContext.privileged) || !c.securityContext.privileged || "
                "'privileged container' in variables.accepted) && (!has(c.securityContext.capabilities) || "
                "!has(c.securityContext.capabilities.add) || c.securityContext.capabilities.add.all(k, "
                + _ok("host capability", "k") + ")))"),
             "message": "Delegrant: the owner did not accept a container with extra host rights"},
            {"expression": _each_box(
                "(!has(c.env) || c.env.all(e, !has(e.valueFrom) || !has(e.valueFrom.secretKeyRef) || "
                + _ok("secret", "e.valueFrom.secretKeyRef.name") + ")) && (!has(c.envFrom) || "
                "c.envFrom.all(e, !has(e.secretRef) || " + _ok("secret", "e.secretRef.name") + "))"),
             "message": "Delegrant: the pod uses a secret the owner did not accept"},
            {"expression":
                "variables.volumes.all(v, (!has(v.secret) || " + _ok("secret", "v.secret.secretName") + ")"
                " && (!has(v.projected) || !has(v.projected.sources) || v.projected.sources.all(s, !has(s.secret) || "
                + _ok("secret", "s.secret.name") + ")) && (!has(v.projected) || !has(v.projected.sources) || "
                "v.projected.sources.all(s, !has(s.serviceAccountToken) || !has(s.serviceAccountToken.audience) || "
                "s.serviceAccountToken.audience == '' || " + _ok("token for", "s.serviceAccountToken.audience")
                + ")) && (!has(v.hostPath) || "
                + _ok("host path", "v.hostPath.path") + "))",
             "message": "Delegrant: the pod mounts a secret or host folder the owner did not accept"},
            {"expression":
                "variables.volumes.all(v, " + " || ".join(f"has(v.{k})" for k in CHECKED_VOLUMES) +
                " || (has(v.persistentVolumeClaim) && " + _ok("volume claim", "v.persistentVolumeClaim.claimName") +
                ") || (has(v.csi) && " + _ok("csi driver", "v.csi.driver") + " && (!has(v.csi.nodePublishSecretRef) || "
                + _ok("secret", "v.csi.nodePublishSecretRef.name") + ") && (!has(v.csi.volumeAttributes) || "
                "v.csi.volumeAttributes.all(k, !(k + v.csi.volumeAttributes[k]).matches('[␟␞␤]') && "
                + _ok("csi", "v.csi.driver + ' ' + (k + '=' + v.csi.volumeAttributes[k]).replace('\\n', '␤')") + ")))"
                " || (has(v.ephemeral) && 'new volume' in variables.accepted && has(v.ephemeral.volumeClaimTemplate) && "
                "!has(v.ephemeral.volumeClaimTemplate.spec.dataSource) && "
                "!has(v.ephemeral.volumeClaimTemplate.spec.dataSourceRef) && "
                "!has(v.ephemeral.volumeClaimTemplate.spec.volumeName)))",
             "message": "Delegrant: the pod mounts storage the owner did not accept"},
            {"expression": " && ".join([_host("hostNetwork", "host network"), _host("hostPID", "host processes"),
                                         _host("hostIPC", "host memory")]),
             "message": "Delegrant: the owner did not accept access to the host machine"},
        ])}}


def config_map(accepted: dict[str, list[str]], fresh_until: str = "", shared: list[str] = (),
               not_agents: list[str] = ()) -> dict:
    data = {"fresh-until": fresh_until} if fresh_until else {}
    if shared:
        data["shared-images"] = "\n".join(shared)
    if not_agents:
        data["not-agents"] = "\n".join(n.replace("/", ".", 1) for n in not_agents)
    for agent_id, powers in sorted(accepted.items()):
        if agent_id.startswith(PREFIX):
            data[agent_id[len(PREFIX):].replace("/", ".", 1)] = "\n".join(powers)
    return {"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "delegrant-accepted", "namespace": NAMESPACE}, "data": data}


def policy_yaml(accepted: dict[str, list[str]], action: str = "Deny", fresh_until: str = "",
                shared: list[str] = (), not_agents: list[str] = ()) -> str:
    binding = {
        "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": {"name": "delegrant-accepted-agents"},
        "spec": {"policyName": "delegrant-accepted-agents",
                 "validationActions": ["Deny"] if action == "Deny" else ["Warn", "Audit"],
                 "paramRef": {"name": "delegrant-accepted", "namespace": NAMESPACE,
                              "parameterNotFoundAction": "Deny"},
                 "matchResources": {"namespaceSelector": {"matchLabels": {"delegrant": "enforce"}}}}}
    space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NAMESPACE}}
    return yaml.safe_dump_all([space, config_map(accepted, fresh_until, shared, not_agents), POLICY, binding], sort_keys=False, width=1000)


def check_running(pods_json: str, accepted: dict[str, list[str]], shared: list[str] = (),
                  not_agents: list[str] = ()) -> list[tuple[str, str]]:
    """Compare running agent pods with what is accepted. Admission cannot stop a pod that already started."""
    data = json.loads(pods_json)
    if not isinstance(data, dict) or not (data.get("kind") == "Pod" or str(data.get("kind")).endswith("List")):
        raise ValueError("expected the output of: kubectl get pods -A -o json")
    spaces = {agent_id.split("/")[1] for agent_id in accepted if agent_id.startswith(PREFIX)}
    problems = []
    for pod in [data] if data["kind"] == "Pod" else data.get("items") or []:
        meta, spec = _dict(pod.get("metadata")), _dict(pod.get("spec"))
        space, account = meta.get("namespace", "default"), _account(spec)
        if (_dict(pod.get("status")).get("phase") in ("Succeeded", "Failed") or f"{space}/{account}" in not_agents
                or not (space in spaces or is_agent(meta, spec))):
            continue
        agent_id, name = f"{PREFIX}{space}/{account}", f"{space}/{meta.get('name', '?')}"
        if agent_id not in accepted:
            problems.append((name, f"no current owner has accepted {agent_id}"))
        else:
            try:
                extra = sorted(set(pod_powers(spec, shared)[0]) - set(accepted[agent_id]))
            except ERRORS as exc:
                extra = [f"this pod could not be read ({exc})"]
            if extra:
                problems.append((name, "not accepted: " + ", ".join(extra)))
    return problems
