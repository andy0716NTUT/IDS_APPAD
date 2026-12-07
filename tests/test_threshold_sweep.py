import pytest

from experiments.model import metrics
from experiments.threshold_sweep import csv_write, format_metric, paired_tables, select_threshold, sweep, validate_config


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


def test_both_frozen_protocol_grids_and_reject_missing_or_repeated_points():
    common = {"selection_split":"validation","selection_metric":"f1","tie_break":["precision_descending","threshold_descending"]}
    v1 = {**common,"protocol":"threshold-sweep-v1-2026-12-07","threshold_cents":list(range(50,31,-1))}
    v2 = {**common,"protocol":"threshold-sweep-v2-full-2026-12-07","threshold_cents":list(range(1,100))}
    assert validate_config(v1) == "threshold-sweep-v1"
    assert validate_config(v2) == "threshold-sweep-v2"
    for grid in [list(range(1,99)), [1,1,*range(3,100)], list(range(99,0,-1))]:
        with pytest.raises(ValueError): validate_config({**v2,"threshold_cents":grid})


def test_full_grid_preserves_undefined_precision_and_csv_empty_value(tmp_path):
    import csv
    rows = [{"sample_key":"a","label":0,"score":.2},{"sample_key":"b","label":1,"score":.8}]
    table = sweep(rows, [t/100 for t in range(1,100)])
    assert len(table) == 99 and table[0]["threshold"] == .01 and table[-1]["threshold"] == .99
    assert table[0]["precision"] == .5 and table[0]["recall"] == 1
    assert table[-1]["precision"] is None and table[-1]["recall"] == 0 and table[-1]["f1"] == 0
    assert format_metric(table[-1]["precision"]) == "NA"
    output = tmp_path/"scores.csv"
    csv_write(output,[{"threshold":r["threshold"],"precision":r["precision"]} for r in table])
    with output.open(newline="") as f: exported = list(csv.DictReader(f))
    assert len(exported) == 99 and exported[-1]["precision"] == ""
