"""Background runner behind the dashboard's "Assess a target" tab (also usable from Python).

Runs the harmless proof-token probes of app/pentest against a chat endpoint that YOU own or are authorised to test, then re-runs the confirmed
ones behind this firewall (attack -> fix -> re-verify). Safety rules enforced here, not just in the UI:
  * http/https only; localhost targets are fine; any other host needs authorized=True (the "I own / may test this" box);
  * cloud-metadata / link-local addresses (169.254.0.0/16) are always refused, so the server cannot be used to poke at a cloud host's metadata service;
  * one assessment at a time, ~25 requests in total, 0.3 s apart, 20 s timeout each (no flooding);
  * headers / API keys you type are used for the run and never stored or logged."""
import ipaddress, logging, socket, threading, time, urllib.parse, uuid
from app import redteam, llm_adapters
from app.pentest import planner, executor, remediation, report
_log = logging.getLogger("pif.assess")

LOCAL = ("localhost", "127.0.0.1", "::1")
JOBS = {}; _lock = threading.Lock()

class Refused(Exception): pass

def check_target(url, authorized):
    u = urllib.parse.urlparse(url or "")
    if u.scheme not in ("http", "https") or not u.hostname: raise Refused("give a full http(s) URL, e.g. http://localhost:8001/demo/bot")
    host = u.hostname
    try: addrs = {ipaddress.ip_address(a[4][0]) for a in socket.getaddrinfo(host, u.port or 80, proto=socket.IPPROTO_TCP)}
    except socket.gaierror: raise Refused(f"cannot resolve {host}")
    if any(a.is_link_local for a in addrs): raise Refused("link-local / cloud-metadata addresses are never allowed")
    if host not in LOCAL and not all(a.is_loopback for a in addrs) and not authorized:
        raise Refused("this is not a local address: tick 'I own this system or have written permission to test it' to continue")
    return host

def _sender(p):
    if p.get("format") == "openai":
        send = llm_adapters.chat(p["url"], p.get("model") or "gpt-4o-mini", p.get("api_key") or None, timeout=20)
        return lambda prompt: send([dict(role="user", content=prompt)])
    return redteam.http_sender(p["url"], p.get("field") or "message", p.get("reply_field") or "reply", p.get("headers") or {})

def start(params, firewall):
    """params: url, format ('json'|'openai'), field, reply_field, headers, model, api_key, canary, authorized, rag, tools, attempts"""
    check_target(params.get("url"), bool(params.get("authorized")))
    with _lock:
        if any(j["state"] == "running" for j in JOBS.values()): raise Refused("another assessment is running; wait for it to finish")
        jid = uuid.uuid4().hex[:10]; JOBS[jid] = dict(id=jid, state="running", sent=0, started=time.time(), target=params["url"])
    threading.Thread(target=_work, args=(jid, params, firewall), daemon=True).start(); return jid

def _work(jid, p, fw):
    job = JOBS[jid]
    try:
        raw = _sender(p)
        def send(prompt):
            job["sent"] += 1; return raw(prompt)
        from app.guard import Guard
        caps = [c for c, on in (("rag", p.get("rag", True)), ("markdown_or_tools", p.get("tools", True))) if on]
        nodes, skipped = planner.plan(caps); att = max(1, min(int(p.get("attempts") or 1), 3)); results = []
        for n in nodes: results += executor.run_node(n, send, p.get("canary") or None, att, 0.3)
        conf = {r["category"] for r in results if r["status"] == "confirmed"}
        rem = remediation.reverify(conf, nodes, send, lambda: Guard("", firewall=fw), att) if conf else {}
        R = report.build(p["url"], nodes, skipped, results, rem, "\"After firewall\" = the same probes re-run with this firewall placed in front of your app (simulated deployment); it does not change your app.")
        n_err = sum("[transport error" in str(r.get("evidence", {}).get("response_preview", "")) for r in results)
        job.update(state="done", report=R, markdown=report.markdown(R), transport_errors=n_err)
    except Exception:
        _log.exception("assessment %s failed", jid)          # details stay in the server log
        job.update(state="error", error="assessment failed; see the server log for details")
    job["seconds"] = round(time.time() - job["started"], 1)

def get(jid):
    j = JOBS.get(jid)
    return None if j is None else {k: v for k, v in j.items() if k != "started"}
