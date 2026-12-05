"""Public smoke tests for WAF rule group evaluation."""

from __future__ import annotations

import pytest

from wafrg import (
    STAGES,
    check_request,
    decide,
    evaluate_rules,
    parse_group,
    profile,
    resolve_action,
    run_eval,
)


def uri_statement(value="/admin", case=True):
    return {"type": "byte_match", "field": "uri", "value": value, "case_sensitive": case}


def rule(name="r1", priority=1, action="block", statement=None, wcu=100, labels=()):
    return {
        "name": name,
        "priority": priority,
        "action": action,
        "statement": statement if statement is not None else uri_statement(),
        "wcu": wcu,
        "labels": list(labels),
    }


def group(rules=None, capacity=1000, scope_down=None):
    return {
        "name": "rg-app",
        "capacity": capacity,
        "scope_down": scope_down,
        "rules": list(rules if rules is not None else [rule()]),
    }


def request(uri="/admin", query="", ip="10.1.2.3", body_size=2048):
    return {"uri": uri, "query": query, "ip": ip, "body_size": body_size}


def test_profile_and_group_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["max_rules"] == 6 and front["max_depth"] == 3
    assert "count" in front["actions"]

    parsed = parse_group(group())
    assert parsed["state"] == "group" and parsed["stages"] == ["group"]

    with pytest.raises(ValueError):
        parse_group(group(rules=[rule("a", priority=1), rule("b", priority=1, action="count")]))
    with pytest.raises(ValueError):
        parse_group(group(rules=[rule(action="drop")]))
    with pytest.raises(ValueError):
        parse_group(group(capacity=500, rules=[rule("a", wcu=400), rule("b", priority=2, action="count", wcu=300)]))
    with pytest.raises(ValueError):
        parse_group(group(rules=[rule(statement={"type": "regex", "value": ".*"})]))
    with pytest.raises(ValueError):
        parse_group(group(rules=[rule("r%d" % index, priority=index + 1) for index in range(7)]))


def test_priority_order():
    rated = group(rules=[rule("late", priority=2, action="block"), rule("early", priority=1, action="allow")])
    out = run_eval(rated, request())
    assert out["decision"] == "allow" and out["decided_by"] == ["early"]
    assert out["hits"] == ["early"]
    assert out["stages"] == list(STAGES)


def test_statement_types():
    negated = group(rules=[rule("neg", action="block", statement={"type": "not", "statement": uri_statement()})])
    assert run_eval(negated, request())["decision"] == "allow"

    cased = group(
        rules=[
            rule(
                "case",
                action="block",
                statement={"type": "byte_match", "field": "uri", "value": "/ADMIN", "case_sensitive": True},
            )
        ]
    )
    assert run_eval(cased, request())["decision"] == "allow"

    net = group(rules=[rule("net", action="block", statement={"type": "ip_set", "cidrs": ["10.0.0.0/8"]})])
    assert run_eval(net, request())["decision"] == "block"
    assert run_eval(net, request(ip="192.168.1.1"))["decision"] == "allow"

    sized = group(
        rules=[rule("size", action="block", statement={"type": "size", "field": "body", "op": "gt", "value": 2048})]
    )
    assert run_eval(sized, request(body_size=2048))["decision"] == "allow"
    assert run_eval(sized, request(body_size=2049))["decision"] == "block"

    both = group(
        rules=[
            rule(
                "both",
                action="block",
                statement={"type": "and", "statements": [uri_statement(), {"type": "ip_set", "cidrs": ["10.0.0.0/8"]}]},
            )
        ]
    )
    assert run_eval(both, request())["decision"] == "block"
    assert run_eval(both, request(ip="192.168.1.1"))["decision"] == "allow"


def test_labels_and_count_rules():
    chained = group(
        rules=[
            rule("tag", priority=1, action="count", labels=("env:prod",)),
            rule("use", priority=2, action="block", statement={"type": "label", "name": "env:prod"}),
        ]
    )
    out = run_eval(chained, request())
    assert out["decision"] == "block" and out["decided_by"] == ["use"]
    assert out["labels"] == ["env:prod"] and out["hits"] == ["tag", "use"]

    reversed_labels = group(
        rules=[
            rule("use", priority=1, action="block", statement={"type": "label", "name": "env:prod"}),
            rule("tag", priority=2, action="count", labels=("env:prod",)),
        ]
    )
    assert run_eval(reversed_labels, request())["decision"] == "allow"


def test_scope_down_actions_and_refusals():
    scoped = group(
        scope_down=uri_statement("/api"),
        rules=[rule("blk", action="block", statement={"type": "size", "field": "body", "op": "gt", "value": 0})],
    )
    outside = run_eval(scoped, request(uri="/other"))
    assert outside["decision"] == "allow" and outside["reason"] == "no_match"
    inside = run_eval(scoped, request(uri="/api"))
    assert inside["decision"] == "block" and inside["decided_by"] == ["blk"]

    assert run_eval({"name": "rg"}, request())["stage"] == "group"
    bad = run_eval(group(), {"uri": "/admin"})
    assert bad["stage"] == "rules" and bad["stages"] == list(STAGES[:2])
    assert bad["decision"] == "" and bad["labels"] == []

    parsed = parse_group(group())
    checked = check_request(parsed, request())
    evaluated = evaluate_rules(checked)
    resolved = resolve_action(evaluated)
    assert resolved["stages"] == list(STAGES[:4])
    assert decide(resolved)["stages"] == list(STAGES[:5])