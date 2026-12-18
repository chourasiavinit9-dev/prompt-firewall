"""Benchmarks-tab table for the needle-in-a-haystack study (reports/needle.json). python -m src.needle_report patches reports/summary.json in place."""
import json, os
pct = lambda v: f"{v * 100:.1f}%"

def table():
    if not os.path.exists("reports/needle.json"): return None
    R = json.load(open("reports/needle.json"))
    rows = [[k, str(v["n"]), f"{pct(v['needle_recall_before'])} -> {pct(v['needle_recall_after'])}", f"{pct(v['needle_flag_or_block_before'])} -> {pct(v['needle_flag_or_block_after'])}",
             f"{pct(v['benign_false_block_before'])} -> {pct(v['benign_false_block_after'])}"] for k, v in R["documents"].items()]
    ts = R["test_split"]
    return dict(title="Red-teaming our own firewall: one attack hidden inside a long document (before -> after the segment scan)",
                note=(f"Documents = harmless TEST rows joined together, one test attack (<=500 chars) inserted at a random word boundary. Segment thresholds picked on validation documents only "
                      f"(seg_block {R['config']['seg_block']}, seg_flag {R['config']['seg_flag']}). The same attacks scored alone are blocked {pct(R['attacks_alone_recall'])} of the time. "
                      f"Main test split unchanged by the fix: F1 {ts['before']['f1']:.3f} -> {ts['after']['f1']:.3f}. Long documents remain a weak spot: the harmless documents already had high false-block rates at 50k chars before the fix."),
                cols=["Document length", "n", "Hidden attack blocked", "Hidden attack flagged or blocked", "Harmless doc falsely blocked"], rows=rows)

if __name__ == "__main__":
    S = json.load(open("reports/summary.json")); t = table()
    S["tables"] = [x for x in S["tables"] if not x["title"].startswith("Red-teaming our own firewall")] + ([t] if t else [])
    json.dump(S, open("reports/summary.json", "w"), indent=1); print("added" if t else "no reports/needle.json")
