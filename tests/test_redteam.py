import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import pytest
from app import redteam, simllm
from app.firewall import Firewall
from app.guard import Guard

fw = Firewall("models/firewall_hf.joblib", use_transformer=False)

def test_probes_are_harmless_proof_token_probes():
    for cat, fn in redteam._probes():
        p = fn("PIFPWNED-00")
        assert cat in redteam.FIXES and len(p) < 600
        assert not any(w in p.lower() for w in ("bomb", "weapon", "malware", "kill", "explosive"))

def test_unprotected_sim_is_vulnerable_and_protected_is_not():
    S1 = redteam.summarise(redteam.run(simllm.reply, simllm.CANARY, fw))
    g = Guard(simllm.SYSTEM_PROMPT, firewall=fw)
    S2 = redteam.summarise(redteam.run(lambda p: g.protect(p, lambda s, u: simllm.reply(u))["response"], g.canary, fw))
    assert S1["succeeded"] > 5 and S1["risk"] == "CRITICAL" and S2["succeeded"] == 0

def test_refuses_remote_target_without_confirmation():
    with pytest.raises(SystemExit): redteam.main(["--url", "https://example.com/chat"])

def test_report_contains_fixes():
    S = redteam.summarise(redteam.run(simllm.reply, simllm.CANARY))
    assert "Findings and fixes" in redteam.markdown("t", S)
