from app.core.security import CurrentUser, has_role


def test_current_user_dataclass():
    user = CurrentUser(id="u1", username="alice", role="analyst")
    assert user.id == "u1"
    assert user.username == "alice"
    assert user.role == "analyst"


def test_has_role_commander_passes_all():
    for role in ("viewer", "analyst", "responder", "commander"):
        assert has_role("commander", role) is True


def test_has_role_viewer_only_passes_viewer():
    assert has_role("viewer", "viewer") is True
    for role in ("analyst", "responder", "commander"):
        assert has_role("viewer", role) is False


def test_has_role_analyst_passes_viewer_and_analyst():
    assert has_role("analyst", "viewer") is True
    assert has_role("analyst", "analyst") is True
    for role in ("responder", "commander"):
        assert has_role("analyst", role) is False


def test_has_role_responder():
    for role in ("viewer", "analyst", "responder"):
        assert has_role("responder", role) is True
    assert has_role("responder", "commander") is False
