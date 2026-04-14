"""Tests for built-in deception campaign templates."""

from app.services.campaign_templates import (
    get_template,
    get_templates_for_rule,
    list_templates,
)


def test_list_templates_returns_all():
    templates = list_templates()
    assert len(templates) == 3
    ids = {t["id"] for t in templates}
    assert ids == {"lateral_movement_trap", "apt_engagement", "rapid_response"}


def test_get_template_by_id():
    t = get_template("lateral_movement_trap")
    assert t is not None
    assert t["name"] == "Lateral Movement Trap"
    assert t["honeypot_types"] == ["cowrie", "dionaea"]
    assert t["depth"] == 3
    assert t["ttl_seconds"] == 7200


def test_get_template_not_found():
    assert get_template("nonexistent") is None


def test_get_templates_for_rule_lateral_movement():
    matches = get_templates_for_rule("LateralMovementRule")
    assert len(matches) == 1
    assert matches[0]["id"] == "lateral_movement_trap"


def test_get_templates_for_rule_known_threat_actor():
    matches = get_templates_for_rule("KnownThreatActorRule")
    assert len(matches) == 1
    assert matches[0]["id"] == "apt_engagement"


def test_get_templates_for_rule_rapid_escalation():
    matches = get_templates_for_rule("RapidEscalationRule")
    assert len(matches) == 1
    assert matches[0]["id"] == "rapid_response"


def test_get_templates_for_rule_no_match():
    assert get_templates_for_rule("UnknownRule") == []


def test_apt_engagement_requires_approval():
    t = get_template("apt_engagement")
    assert t is not None
    assert t["requires_approval"] is True
    assert t["depth"] == 5


def test_rapid_response_short_ttl():
    t = get_template("rapid_response")
    assert t is not None
    assert t["ttl_seconds"] == 3600
    assert t["cooldown_seconds"] == 900
