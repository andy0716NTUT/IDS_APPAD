import pytest

from experiments.model import metrics
from experiments.threshold_sweep import paired_tables, select_threshold, sweep


def test_lower_threshold_changes_boundary_without_rounding_or_clipping():
    result = metrics([0, 0, 1, 1], [.1, .3199999, .32, 1.2], threshold=.32)
    assert result["confusion_matrix"] == [[2, 0], [0, 2]]
    assert result["threshold"] == .32
    assert result["out_of_range_count"] == 1
    assert metrics([0, 1], [.32, .49])["confusion_matrix"] == [[1, 0], [1, 0]]


@pytest.mark.parametrize("threshold", [float("nan"), float("inf"), -.1, 1.1])
def test_invalid_threshold_is_rejected(threshold):
    with pytest.raises(ValueError, match="threshold"):
        metrics([0, 1], [.1, .9], threshold)


def test_recall_and_predicted_positive_counts_never_fall_as_threshold_drops():
    rows = [{"sample_key": str(i), "label": y, "score": s} for i, (y, s) in enumerate(zip([0,1,0,1,1], [.31,.32,.34,.49,.5]))]
    table = sweep(rows, [t/100 for t in range(50,31,-1)])
    recall = [r["recall"] for r in table]
    assert recall == sorted(recall)
    assert table[0]["confusion_matrix"] == [[2,0],[2,1]]
    assert table[-1]["confusion_matrix"] == [[1,1],[0,3]]
    assert len(table) == 19


def test_selection_uses_f1_then_precision_then_larger_threshold():
    a = {"threshold": .5, "f1": .6, "precision": .9}
    b = {"threshold": .4, "f1": .7, "precision": .7}
    c = {"threshold": .35, "f1": .7, "precision": .8}
    d = {"threshold": .36, "f1": .7, "precision": .8}
    assert select_threshold([a,b,c,d]) is d
    assert select_threshold([d,c,b,a]) is d
    with pytest.raises(ValueError):
        select_threshold([])


def test_duplicate_rows_and_single_class_are_not_silently_used():
    with pytest.raises(ValueError):
        sweep([{"sample_key":"a","label":0,"score":.3}], [.5])
    with pytest.raises(ValueError, match="duplicate"):
        sweep([{"sample_key":"a","label":0,"score":.3}, {"sample_key":"a","label":1,"score":.8}], [.5])


def test_paired_thresholds_expose_activation_disagreement():
    rows=[]
    for mode,scores in [("plaintext",[.1,.34]),("ckks",[-.02,.37])]:
        rows.extend({"run_key":"r","sample_key":str(i),"group_key":str(i),"label":i,"score":score,"mode":mode} for i,score in enumerate(scores))
    table=paired_tables(rows,["r"],[.5,.35,.32])
    assert [r["disagreements"] for r in table] == [0,1,0]
    assert table[1]["ckks"]["recall"] == 1
    assert table[1]["plaintext"]["recall"] == 0
