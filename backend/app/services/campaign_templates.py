"""Built-in deception campaign templates."""

CAMPAIGN_TEMPLATES = [
    {
        "id": "lateral_movement_trap",
        "name": "Lateral Movement Trap",
        "description": "Deploy honeypots in adjacent segments with credential breadcrumbs",
        "trigger_rules": ["LateralMovementRule", "MultiHoneypotRule"],
        "honeypot_types": ["cowrie", "dionaea"],
        "breadcrumb_types": ["credential"],
        "depth": 3,
        "ttl_seconds": 7200,
        "cooldown_seconds": 1800,
        "requires_approval": False,
    },
    {
        "id": "apt_engagement",
        "name": "APT Engagement",
        "description": "Full service spread for high-value attacker engagement",
        "trigger_rules": ["KnownThreatActorRule", "DeceptionAwareRule"],
        "honeypot_types": ["cowrie", "dionaea", "snare", "rdphoney"],
        "breadcrumb_types": ["credential", "network"],
        "depth": 5,
        "ttl_seconds": 14400,
        "cooldown_seconds": 3600,
        "requires_approval": True,
    },
    {
        "id": "rapid_response",
        "name": "Rapid Response",
        "description": "Quick same-segment deployment mirroring attacked honeypot",
        "trigger_rules": ["RapidEscalationRule"],
        "honeypot_types": [],
        "breadcrumb_types": ["credential"],
        "depth": 2,
        "ttl_seconds": 3600,
        "cooldown_seconds": 900,
        "requires_approval": False,
    },
]


def list_templates() -> list[dict]:
    return CAMPAIGN_TEMPLATES


def get_template(template_id: str) -> dict | None:
    for t in CAMPAIGN_TEMPLATES:
        if t["id"] == template_id:
            return t
    return None


def get_templates_for_rule(rule_name: str) -> list[dict]:
    return [t for t in CAMPAIGN_TEMPLATES if rule_name in t["trigger_rules"]]
