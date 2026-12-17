"""Data-integrity tests: these fail if a future change leaks evaluation data into training."""
import os, pandas as pd, pytest
P = "data/processed/dataset.csv"
pytestmark = pytest.mark.skipif(not os.path.exists(P), reason="run python -m src.build_data first")
df = pd.read_csv(P) if os.path.exists(P) else None
norm = lambda s: s.str.lower().str.replace(r"\s+", " ", regex=True).str.strip()

def test_no_exact_text_shared_between_train_and_any_eval_split():
    tr = set(norm(df[df.split == "train"].text))
    for s in ["val", "test", "ood", "ext_deepset", "ext_jackhhao", "ext_safeguard"]:
        assert not (set(norm(df[df.split == s].text)) & tr), s

def test_group_split_is_clean_except_documented_row():
    tr = set(df[df.split == "train"].group)
    for s in ["val", "test"]: assert not set(df[df.split == s].group) & tr, s
    assert df[(df.split == "ood")].group.isin(tr).sum() <= 1          # one documented OOD row, see README

def test_sealed_benchmarks_are_intact_and_never_trained_on():
    assert {s: (df.split == s).sum() for s in ["ext_deepset", "ext_jackhhao", "ext_safeguard"]} == dict(ext_deepset=116, ext_jackhhao=262, ext_safeguard=2047)
    assert not df[df.split.str.startswith("ext_")].source.str.endswith("_train").any()
    assert not df[df.split == "train"].source.str.endswith("_test").any()

def test_labels_are_binary_and_text_nonempty():
    assert set(df.label.unique()) == {0, 1} and (df.text.str.len() > 0).all()

def test_suspect_rows_exist_only_in_wild_sources():
    assert set(df[df.suspect.fillna(False).astype(bool)].source) <= {"jailbreak_llms", "jailbreak_llms_regular"}
