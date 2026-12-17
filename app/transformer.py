"""Optional transformer scorer (DistilRoBERTa fine-tuned in colab/transformer_addon.ipynb).
Loaded only if torch + transformers are installed AND models/transformer/ exists; otherwise the CPU firewall runs alone."""
import os
import numpy as np

MAXLEN = 256


def _squeeze(t: str) -> str:            # same head+tail trimming as in the training notebook
    t = str(t)
    return t[:1800] + " ... " + t[-1200:] if len(t) > 3000 else t


class TransformerScorer:
    def __init__(self, path="models/transformer", threads=2):
        import torch
        from transformers import AutoTokenizer, AutoModelForSequenceClassification
        torch.set_num_threads(threads)
        self.torch = torch
        self.tok = AutoTokenizer.from_pretrained(path)
        self.model = AutoModelForSequenceClassification.from_pretrained(path).eval()

    def score_many(self, texts, bs=16):
        out = []
        with self.torch.no_grad():
            for i in range(0, len(texts), bs):
                b = self.tok([_squeeze(t) for t in texts[i:i + bs]], truncation=True, max_length=MAXLEN, padding=True, return_tensors="pt")
                out.append(self.torch.softmax(self.model(**b).logits.float(), -1)[:, 1].numpy())
        return np.concatenate(out)

    def score(self, text: str) -> float:
        """Long inputs: max over the head/tail view and up to 6 sliding chunks, so a buried instruction still counts."""
        text = text or ""
        if len(text) <= 1500:
            return float(self.score_many([text])[0])
        chunks = [text] + [text[i:i + 1500] for i in range(0, len(text), 1300)][:6]
        return float(self.score_many(chunks).max())


class IsolatedScorer:
    """Same interface as TransformerScorer, but the model lives in a child process (see transformer_worker.py)."""
    def __init__(self, path="models/transformer", ready_timeout=180, call_timeout=60):
        import subprocess, sys, threading, queue, json
        self._json, self._lock, self._q, self.call_timeout = json, threading.Lock(), queue.Queue(), call_timeout
        env = dict(os.environ, PYTHONPATH=os.pathsep.join([os.getcwd(), os.environ.get("PYTHONPATH", "")]), TOKENIZERS_PARALLELISM="false")
        self.p = subprocess.Popen([sys.executable, "-m", "app.transformer_worker", path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1, env=env)
        threading.Thread(target=lambda: [self._q.put(l) for l in self.p.stdout], daemon=True).start()
        first = self._read(ready_timeout)
        if not first.get("ready"): raise RuntimeError("transformer worker failed to start")

    def _read(self, timeout):
        import queue
        try: return self._json.loads(self._q.get(timeout=timeout))
        except queue.Empty: self.p.kill(); raise TimeoutError("transformer worker timed out")

    def score(self, text: str) -> float:
        with self._lock:
            self.p.stdin.write(self._json.dumps({"text": text or ""}) + "\n"); self.p.stdin.flush()
            r = self._read(self.call_timeout)
        if "error" in r: raise RuntimeError(r["error"])
        return float(r["score"])

    def close(self): self.p.kill()


def try_load(path="models/transformer"):
    """Opt-in: only loads when PIF_USE_TRANSFORMER=1 (or use_transformer=True). Runs in a subprocess; any failure falls back to CPU-only mode."""
    if not os.path.isdir(path):
        return None
    try:
        return IsolatedScorer(path)
    except Exception as e:               # torch/transformers missing, bad weights, worker timeout -> CPU-only mode
        print("transformer disabled:", repr(e)[:200])
        return None
