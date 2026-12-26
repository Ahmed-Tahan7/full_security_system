from scripts.evaluate_mapping import kappa, scores


def test_scores_and_kappa():
    assert scores([("gap", "gap"), ("conflict", "gap")])["gap"][:2] == (0.5, 1.0)
    assert kappa([("gap", "gap"), ("conflict", "conflict")]) == 1.0
    assert kappa([("gap", "gap"), ("gap", "conflict")]) == 0.0
