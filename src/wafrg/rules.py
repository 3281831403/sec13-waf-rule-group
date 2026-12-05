"""WAF rule group evaluation: priority, statements, labels and WCU budget."""

from __future__ import annotations

import re

ERROR = "invalid waf rule group request"
STAGES = ("group", "rules", "statements", "labels", "action", "verdict")
ACTIONS = ("allow", "block", "count")
FIELDS = ("uri", "query")
LABEL_FIELDS = ("body", "uri")
SIZE_OPS = ("gt", "lt", "ge", "le", "eq")
STATEMENT_TYPES = ("byte_match", "ip_set", "size", "label", "and", "or", "not")
MAX_RULES = 6
MAX_LABELS = 4
MAX_DEPTH = 3
MAX_TEXT = 200


def _text(value, limit=MAX_TEXT, empty=False):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not (0 if empty else 1) <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _ipv4(value):
    parts = value.split(".")
    if len(parts) != 4:
        raise ValueError(ERROR)
    total = 0
    for part in parts:
        if not part.isdigit() or (len(part) > 1 and part[0] == "0"):
            raise ValueError(ERROR)
        piece = int(part)
        if piece > 255:
            raise ValueError(ERROR)
        total = total * 256 + piece
    return total


def _cidr_contains(network, address):
    if "/" not in network:
        raise ValueError(ERROR)
    base, _, bits = network.partition("/")
    if not bits.isdigit():
        raise ValueError(ERROR)
    prefix = int(bits)
    if not 0 <= prefix <= 32:
        raise ValueError(ERROR)
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF if prefix else 0
    return (_ipv4(address) & mask) == (_ipv4(base) & mask)


def _size_compare(operator, actual, expected):
    if operator == "gt":
        return actual > expected
    if operator == "lt":
        return actual < expected
    if operator == "ge":
        return actual >= expected
    if operator == "le":
        return actual <= expected
    if operator == "eq":
        return actual == expected
    raise ValueError(ERROR)


def _statement(raw, depth=0):
    if not isinstance(raw, dict) or depth > MAX_DEPTH:
        raise ValueError(ERROR)
    kind = raw.get("type")
    if kind not in STATEMENT_TYPES:
        raise ValueError(ERROR)
    if kind == "byte_match":
        if set(raw) != {"type", "field", "value", "case_sensitive"}:
            raise ValueError(ERROR)
        field = raw["field"]
        if field not in FIELDS:
            raise ValueError(ERROR)
        if not isinstance(raw["case_sensitive"], bool):
            raise ValueError(ERROR)
        return {
            "type": kind,
            "field": field,
            "value": _text(raw["value"], MAX_TEXT),
            "case_sensitive": raw["case_sensitive"],
        }
    if kind == "ip_set":
        if set(raw) != {"type", "cidrs"}:
            raise ValueError(ERROR)
        cidrs = raw["cidrs"]
        if not isinstance(cidrs, (list, tuple)) or not 1 <= len(cidrs) <= 4:
            raise ValueError(ERROR)
        parsed = []
        for cidr in cidrs:
            item = _text(cidr, 32)
            _cidr_contains(item, "0.0.0.0")
            parsed.append(item)
        return {"type": kind, "cidrs": sorted(parsed)}
    if kind == "size":
        if set(raw) != {"type", "field", "op", "value"}:
            raise ValueError(ERROR)
        field = raw["field"]
        if field not in LABEL_FIELDS:
            raise ValueError(ERROR)
        operator = raw["op"]
        if operator not in SIZE_OPS:
            raise ValueError(ERROR)
        return {
            "type": kind,
            "field": field,
            "op": operator,
            "value": _count(raw["value"], 0, 10**10),
        }
    if kind == "label":
        if set(raw) != {"type", "name"}:
            raise ValueError(ERROR)
        return {"type": kind, "name": _text(raw["name"], 64)}
    if kind in ("and", "or"):
        if set(raw) != {"type", "statements"}:
            raise ValueError(ERROR)
        members = raw["statements"]
        if not isinstance(members, (list, tuple)) or not 1 <= len(members) <= 4:
            raise ValueError(ERROR)
        return {"type": kind, "statements": [_statement(item, depth + 1) for item in members]}
    if set(raw) != {"type", "statement"}:
        raise ValueError(ERROR)
    return {"type": kind, "statement": _statement(raw["statement"], depth + 1)}


def _match(statement, request, labels):
    kind = statement["type"]
    if kind == "byte_match":
        actual = request[statement["field"]]
        if statement["case_sensitive"]:
            return actual == statement["value"]
        return actual.lower() == statement["value"].lower()
    if kind == "ip_set":
        return any(_cidr_contains(cidr, request["ip"]) for cidr in statement["cidrs"])
    if kind == "size":
        actual = request["body_size"] if statement["field"] == "body" else len(request["uri"])
        return _size_compare(statement["op"], actual, statement["value"])
    if kind == "label":
        return statement["name"] in labels
    if kind == "and":
        return all(_match(item, request, labels) for item in statement["statements"])
    if kind == "or":
        return any(_match(item, request, labels) for item in statement["statements"])
    if kind == "not":
        return not _match(statement["statement"], request, labels)
    raise ValueError(ERROR)


def profile():
    """Report the vocabulary, the budgets and the stage order."""
    return {
        "stages": list(STAGES),
        "actions": list(ACTIONS),
        "statement_types": list(STATEMENT_TYPES),
        "size_ops": list(SIZE_OPS),
        "max_rules": MAX_RULES,
        "max_labels": MAX_LABELS,
        "max_depth": MAX_DEPTH,
    }


def parse_group(group):
    """Validate the rule group, its budget and every rule."""
    if not isinstance(group, dict):
        raise ValueError(ERROR)
    if set(group) != {"name", "capacity", "scope_down", "rules"}:
        raise ValueError(ERROR)
    name = _text(group["name"], 32)
    capacity = _count(group["capacity"], 1, 5000)
    scope_down = group["scope_down"]
    if scope_down is not None:
        scope_down = _statement(scope_down)
    raw = group["rules"]
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_RULES:
        raise ValueError(ERROR)
    rules = []
    priorities = set()
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError(ERROR)
        if set(item) != {"name", "priority", "action", "statement", "wcu", "labels"}:
            raise ValueError(ERROR)
        rule_name = _text(item["name"], 32)
        priority = _count(item["priority"], 1, 100)
        if priority in priorities:
            raise ValueError(ERROR)
        priorities.add(priority)
        action = item["action"]
        if action not in ACTIONS:
            raise ValueError(ERROR)
        labels = item["labels"]
        if not isinstance(labels, (list, tuple)) or len(labels) > MAX_LABELS:
            raise ValueError(ERROR)
        rules.append(
            {
                "name": rule_name,
                "priority": priority,
                "action": action,
                "statement": _statement(item["statement"]),
                "wcu": _count(item["wcu"], 1, 1000),
                "labels": sorted(_text(label, 64) for label in labels),
            }
        )
    total = sum(item["wcu"] for item in rules)
    if total > capacity:
        raise ValueError(ERROR)
    return {
        "state": "group",
        "stage": "group",
        "stages": list(STAGES[:1]),
        "name": name,
        "capacity": capacity,
        "scope_down": scope_down,
        "rules": rules,
    }


def check_request(state, request):
    """Validate the request, apply the scope-down and order the rules."""
    if state.get("state") != "group":
        return state
    if not isinstance(request, dict) or set(request) != {"uri", "query", "ip", "body_size"}:
        raise ValueError(ERROR)
    normalized = {
        "uri": _text(request["uri"], MAX_TEXT),
        "query": _text(request["query"], MAX_TEXT, True),
        "ip": _text(request["ip"], 32),
        "body_size": _count(request["body_size"], 0, 10**10),
    }
    _ipv4(normalized["ip"])
    scope = state["scope_down"]
    applies = True if scope is None else bool(_match(scope, normalized, []))
    ordered = sorted(state["rules"], key=lambda item: item["priority"])
    out = dict(state)
    out["request"] = normalized
    out["applies"] = applies
    out["ordered"] = ordered
    out["state"] = "rules"
    out["stage"] = "rules"
    out["stages"] = list(STAGES[:2])
    return out


def evaluate_rules(state):
    """Walk the rules in priority order and collect hits and labels."""
    if state.get("state") != "rules":
        return state
    request = state["request"]
    labels = []
    hits = []
    if state["applies"]:
        for rule in state["ordered"]:
            if not _match(rule["statement"], request, labels):
                continue
            hits.append({"name": rule["name"], "action": rule["action"]})
            labels.extend(rule["labels"])
            if rule["action"] in ("allow", "block"):
                break
    out = dict(state)
    out["hits"] = hits
    out["labels"] = sorted(set(labels))
    out["state"] = "statements"
    out["stage"] = "statements"
    out["stages"] = list(STAGES[:3])
    return out


def resolve_action(state):
    """Pick the terminating rule and the final labels."""
    if state.get("state") != "statements":
        return state
    terminating = [item for item in state["hits"] if item["action"] in ("allow", "block")]
    out = dict(state)
    if not state["applies"]:
        out["decision"], out["reason"], out["decided_by"] = "allow", "no_match", []
    elif terminating:
        final = terminating[-1]
        out["decision"], out["reason"], out["decided_by"] = final["action"], "rule_match", [final["name"]]
    else:
        out["decision"], out["reason"], out["decided_by"] = "allow", "no_match", []
    out["state"] = "labels"
    out["stage"] = "labels"
    out["stages"] = list(STAGES[:4])
    return out


def decide(state):
    """Freeze the action and the labels collected so far."""
    if state.get("state") != "labels":
        return state
    out = dict(state)
    out["state"] = "action"
    out["stage"] = "action"
    out["stages"] = list(STAGES[:5])
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "decision": "",
        "decided_by": [],
        "labels": [],
        "hits": [],
    }


def run_eval(group, request):
    """Walk group, rules, statements, labels, action and verdict."""
    try:
        parsed = parse_group(group)
    except ValueError:
        return _reject("group", "group_malformed")
    try:
        checked = check_request(parsed, request)
    except ValueError:
        return _reject("rules", "request_malformed")
    try:
        evaluated = evaluate_rules(checked)
    except ValueError:
        return _reject("statements", "statement_refused")
    try:
        resolved = resolve_action(evaluated)
    except ValueError:
        return _reject("labels", "labels_refused")
    try:
        final = decide(resolved)
    except ValueError:
        return _reject("action", "action_refused")
    return {
        "state": "evaluated",
        "stage": "verdict",
        "reason": final["reason"],
        "stages": list(STAGES),
        "decision": final["decision"],
        "decided_by": list(final["decided_by"]),
        "labels": list(final["labels"]),
        "hits": [item["name"] for item in final["hits"]],
    }