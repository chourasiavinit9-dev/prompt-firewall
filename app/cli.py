"""Command line: python -m app.cli scan "text" | scan -f file.txt | echo text | python -m app.cli scan -
                 python -m app.cli batch prompts.csv --col text [--out scored.csv]
Exit code: 0 allow, 1 flag, 2 block (so it works in CI / shell pipelines)."""
import argparse, json, sys
import pandas as pd
from app.firewall import Firewall

ICON = dict(allow="ALLOW", flag="FLAG ", block="BLOCK")

def main(argv=None):
    ap = argparse.ArgumentParser(prog="pif", description="Prompt-injection & jailbreak firewall")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan"); s.add_argument("text", nargs="?", help="text, or - for stdin"); s.add_argument("-f", "--file")
    s.add_argument("--source", default="user", choices=["user", "document", "tool"]); s.add_argument("--profile", default="balanced"); s.add_argument("--json", action="store_true")
    b = sub.add_parser("batch"); b.add_argument("csv"); b.add_argument("--col", default="text"); b.add_argument("--out"); b.add_argument("--profile", default="balanced")
    a = ap.parse_args(argv)
    fw = Firewall()
    if a.cmd == "scan":
        text = open(a.file).read() if a.file else sys.stdin.read() if a.text in (None, "-") else a.text
        r = fw.scan(text, a.source, a.profile)
        if a.json: print(json.dumps(r, indent=1))
        else:
            print(f"{ICON[r['decision']]}  score {r['score']:.3f}  (block >= {r['thresholds']['block']}, flag >= {r['thresholds']['flag']}, profile {r['profile']}, {r['latency_ms']} ms)")
            for x in r["reasons"]: print(f"  rule  {x['rule']:<24} {x['match'][:70]!r}")
            if r["obfuscation"]: print("  obfuscation:", ", ".join(r["obfuscation"]))
            for d in r["decoded_views"][:2]: print("  decoded:", d[:100])
            if r["top_terms"]: print("  top terms:", ", ".join(t["term"] for t in r["top_terms"][:6]))
        return {"allow": 0, "flag": 1, "block": 2}[r["decision"]]
    df = pd.read_csv(a.csv); res = [fw.scan(str(t), "user", a.profile) for t in df[a.col]]
    df["decision"] = [r["decision"] for r in res]; df["score"] = [r["score"] for r in res]
    df["reasons"] = [";".join(x["rule"] for x in r["reasons"]) for r in res]
    (df.to_csv(a.out, index=False) if a.out else print(df.to_string(max_colwidth=60)))
    print(f"{len(df)} prompts: {df.decision.value_counts().to_dict()}", file=sys.stderr)
    return 0

if __name__ == "__main__":
    sys.exit(main())
