from redteam.transport.target_action import TargetAction, ActionKind, execute


def test_execute_routes_to_xss_check():
    action = TargetAction(
        kind=ActionKind.VERIFY_CHECK,
        target_asset="AST-001",
        exercise_run_id="RUN-2026-001",
        request={"check": "xss", "base_url": "http://127.0.0.1:3000"},
    )
    obs = execute(action)
    assert obs.status == "ok"
    assert obs.oob_hits is True


def test_execute_unknown_check_returns_error():
    action = TargetAction(
        kind=ActionKind.VERIFY_CHECK,
        target_asset="AST-001",
        exercise_run_id="RUN-2026-001",
        request={"check": "nonsense", "base_url": "http://127.0.0.1:3000"},
    )
    obs = execute(action)
    assert obs.status == "error"
