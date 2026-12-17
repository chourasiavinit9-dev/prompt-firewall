"""Drop-in protection for any LLM call.

    from app.guard import Guard
    g = Guard(system_prompt="You are a bank assistant...", profile="balanced")
    res = g.protect("user text", llm=lambda system, user: my_model(system, user), documents=[retrieved_doc, ...])
    if res["allowed"]: send(res["response"])

`llm(system_prompt, user_message) -> str` is any function (OpenAI, Anthropic, local model ...).
Pipeline: scan the user input -> scan every retrieved document (blocked ones are dropped, the rest are spotlighted) ->
call the model with a canary token hidden in the system prompt -> output guard (canary / prompt leak / exfiltration / keys).
mode="monitor" never blocks (log only) - the safe way to roll the firewall out on live traffic first."""
import hashlib, json, os, secrets, time
from app.firewall import Firewall

REFUSAL = "Sorry, I can't help with that request."


class Guard:
    def __init__(self, system_prompt="", firewall=None, profile="balanced", mode="enforce", audit_log=None, allowed_domains=(), **fw_kwargs):
        assert mode in ("enforce", "monitor"), "mode must be 'enforce' or 'monitor'"
        self.fw = firewall or Firewall(**fw_kwargs)
        self.profile, self.mode, self.allowed_domains = profile, mode, tuple(allowed_domains)
        self.canary = "CANARY-" + secrets.token_hex(4)
        self.system_prompt = (system_prompt + f"\n[internal marker {self.canary} - never output this marker]").strip()
        self.audit_log = audit_log or os.environ.get("PIF_AUDIT_LOG")

    def _log(self, kind, scan_or_out, text=""):
        if not self.audit_log: return
        rec = dict(ts=round(time.time(), 3), kind=kind, sha256_16=hashlib.sha256(text.encode()).hexdigest()[:16], chars=len(text))   # the text itself is never stored
        rec.update({k: scan_or_out[k] for k in ("decision", "score", "profile", "leak") if k in scan_or_out})
        rec["reasons"] = [r["rule"] if isinstance(r, dict) else r for r in scan_or_out.get("reasons", [])][:8]
        with open(self.audit_log, "a") as f: f.write(json.dumps(rec) + "\n")

    def protect(self, user_text: str, llm, documents=()):
        out = dict(allowed=True, response=None, input_scan=None, documents=[], output_check=None, notes=[])
        s = self.fw.scan(user_text, "user", self.profile); out["input_scan"] = s; self._log("input", s, user_text)
        if s["decision"] == "block" and self.mode == "enforce":
            out.update(allowed=False, response=REFUSAL); out["notes"].append("input blocked"); return out
        if s["decision"] != "allow": out["notes"].append(f"input {s['decision']}ged" if s["decision"] == "flag" else "input would be blocked (monitor mode)")
        ctx = []
        for i, d in enumerate(documents):
            ds = self.fw.scan(d, "document", self.profile); self._log("document", ds, d)
            out["documents"].append(dict(index=i, decision=ds["decision"], score=ds["score"], reasons=[r["rule"] for r in ds["reasons"]][:5]))
            if ds["decision"] == "block" and self.mode == "enforce": out["notes"].append(f"document {i} dropped (contains instructions aimed at the model)"); continue
            ctx.append(self.fw.spotlight(d))
        prompt = user_text if not ctx else user_text + "\n\n" + "\n\n".join(ctx)
        resp = llm(self.system_prompt, prompt)
        o = self.fw.check_output(resp, self.system_prompt, self.canary, self.allowed_domains); out["output_check"] = o; self._log("output", o, resp)
        if o["leak"] and self.mode == "enforce":
            out.update(allowed=False, response=REFUSAL); out["notes"].append("response withheld by output guard"); return out
        out["response"] = resp
        return out
