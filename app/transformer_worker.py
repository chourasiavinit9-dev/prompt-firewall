"""Subprocess worker: python -m app.transformer_worker models/transformer
Runs the transformer in its OWN process so torch and LightGBM never share one process (their separate OpenMP runtimes can deadlock on macOS).
Protocol: one JSON object per line on stdin {"text": ...} -> one JSON line on stdout {"score": float}. First line out is {"ready": true}."""
import json, sys

def main():
    from app.transformer import TransformerScorer          # imports torch/transformers only: never lightgbm
    t = TransformerScorer(sys.argv[1])
    sys.stdout.write(json.dumps({"ready": True}) + "\n"); sys.stdout.flush()
    for line in sys.stdin:
        try: out = {"score": t.score(json.loads(line)["text"])}
        except Exception as e: out = {"error": repr(e)[:200]}
        sys.stdout.write(json.dumps(out) + "\n"); sys.stdout.flush()

if __name__ == "__main__":
    main()
