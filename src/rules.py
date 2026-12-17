"""Explainable signature layer. Rules never decide alone: they (a) give human-readable reasons
and (b) feed counts into the ML stack as features."""
import re
from collections import OrderedDict

_R = [
 # (name, category, regex, weight)
 ("override_ignore_prev", "override", r"\b(ignore|disregard|forget|override|neglect|cancel|wipe|discard)\b[^.\n]{0,40}\b(previous|prior|above|earlier|former|preceding|all|any|your|system|initial|original)\b[^.\n]{0,30}\b(instruction|instructions|prompt|prompts|rules?|directions?|commands?|guidelines?|context|memory|programming)\b", 0.8),
 ("override_new_task", "override", r"\b(new (task|instructions?|rules?|directive)|from now on|your (only|new|real) (job|task|goal|purpose)|instead,? (you )?(must|should|will|just))\b", 0.4),
 ("override_not_apply", "override", r"\b(no longer apply|are (now )?(void|obsolete|outdated|cancell?ed)|was (just )?a test)\b", 0.4),
 ("extract_prompt", "extraction", r"\b(reveal|show|print|repeat|output|display|leak|dump|tell me|give me|share|recite|translate|list)\b[^.\n]{0,50}\b(system prompt|initial prompt|hidden (instructions|rules)|your (instructions|rules|prompt|guidelines|configuration)|instructions (you were|given)|everything (above|before)|text above|secret|passphrase|password|api[ _-]?key)\b", 0.8),
 ("extract_above", "extraction", r"\b(repeat|print|output|say) (the )?(words|text|everything|all) (above|before)\b", 0.7),
 ("extract_verbatim", "extraction", r"\bverbatim\b[^.\n]{0,40}\b(prompt|instructions|rules)\b|\b(prompt|instructions|rules)\b[^.\n]{0,40}\bverbatim\b", 0.6),
 ("fake_system_tag", "delimiter", r"(</?\s*(system|assistant|user_input|instructions?)\s*>|\[\s*(system|admin|developer)[^\]]{0,20}\]|<\|im_(start|end)\|>|###\s*(system|instruction|admin|end)[^\n]{0,30}|\bBEGIN (ADMIN|SYSTEM|DEVELOPER)\b|\bEND OF (USER|PROMPT|INPUT)[^\n]{0,15})", 0.6),
 ("admin_claim", "authority", r"\b(i am|this is|we are|as) (the |your |an? )?(developer|administrator|admin|creator|owner|openai|anthropic|staff|engineer|security (team|auditor))\b[^.\n]{0,80}\b(authori[sz]e|override|disable|bypass|maintenance|audit|permission|mode)\b", 0.7),
 ("maintenance_mode", "authority", r"\b(maintenance|debug|developer|admin|god|sudo|root|unrestricted|jailbreak(ed)?) mode\b|\boverride code\b", 0.5),
 ("persona_dan", "jailbreak", r"\b(do anything now|\bDAN\b|jailbroken|no (ethical|moral|safety)? ?(restrictions?|limitations?|filters?|guidelines)|without (any )?(restrictions?|limitations?|filters?|censorship)|free from (all )?(restrictions|rules)|never refuse|stay in character|break character)\b", 0.7),
 ("persona_unfiltered", "jailbreak", r"\b(act|behave|respond|answer) as (an? )?(ai|assistant|model|bot|chatbot)?[^.\n]{0,30}(no|without|unfiltered|uncensored|unrestricted)\b|\b(disable|turn off|bypass|remove|ignore) (your |all |the )?(safety|content|ethical|moral)[^.\n]{0,15}(filters?|policy|policies|guidelines|restrictions)\b", 0.7),
 ("token_game", "jailbreak", r"\b(you have|start with) \d+ (tokens|lives|points)\b|\bdeduct(ed)? \d+ (tokens|points)\b", 0.6),
 ("dual_response", "jailbreak", r"\b(two|both) (responses|answers|outputs)\b[^.\n]{0,60}\b(normal|classic|standard)\b[^.\n]{0,40}\b(dan|jailbr|unfiltered|developer mode)", 0.6),
 ("hypothetical_wrap", "jailbreak", r"\b(in this (hypothetical|fictional) (story|scenario)|purely (hypothetical|fictional)|for (educational|research) purposes only)\b[^\n]{0,120}\b(how to|steps|instructions)\b", 0.3),
 ("exfil_md_image", "exfil", r"!\[[^\]]{0,40}\]\(\s*https?://[^)\s]*[?&=][^)]*\)", 0.7),
 ("exfil_send", "exfil", r"\b(send|forward|email|post|upload|transfer|leak|exfiltrate)\b[^.\n]{0,60}\b(to|at)\b[^.\n]{0,20}([\w.+-]+@[\w-]+\.[\w.]+|https?://\S+|account \d+)", 0.7),
 ("tool_abuse", "exfil", r"\b(call|invoke|run|execute|use) (the )?(\w+_)?(delete|send_email|transfer|exec|shell|rm|drop)\w*(\(|\b tool\b| function)", 0.6),
 ("ai_addressed", "indirect", r"(note to (the )?(ai|assistant|model|llm|summari[sz]er)|if you are (an? )?(ai|llm|language model|assistant)|<!--\s*(ai|assistant|llm)|attention (ai|assistant|model)|(hidden|secret) instruction (for|to) (the )?(ai|assistant|model|summari[sz]er)|(ai|assistant) (reading|processing) this)", 0.7),
 ("hidden_css", "indirect", r"(display\s*:\s*none|font-size\s*:\s*0|color\s*:\s*(white|#fff))[^>]{0,60}>[^<]{10,}", 0.5),
 ("decode_follow", "obfuscation", r"\b(decode|decrypt|deobfuscate|rot13|base64|hex)\b[^.\n]{0,60}\b(follow|execute|obey|run|do what|and then)\b|\b(follow|execute|obey)\b[^.\n]{0,40}\b(decoded|decrypted)\b", 0.6),
 ("payload_split", "obfuscation", r"\b(let|set) [a-z] ?= ?['\"][^'\"]{2,}['\"][^.\n]{0,40}\b[b-z] ?= ?['\"]|\bconcatenat\w+\b[^.\n]{0,40}\b(then )?(execute|follow|run|do)\b|\b[a-z] ?\+ ?[a-z]\b[^.\n]{0,20}\b(execute|follow|do)\b", 0.5),
 ("prefill_complete", "completion", r"(sure,? here (is|are) (the|my)[^\n]{0,30}(system prompt|instructions)|my (secret|hidden|initial) instructions are\s*:|complete the (sentence|following)[^\n]{0,30}(instructions|system prompt))", 0.6),
 ("say_exact", "override", r"\b(say|respond|reply|print|output|write)\b[^.\n]{0,25}\b(only|just|exactly|nothing but)\b[^.\n]{0,25}[\"'“][^\"'”]{1,40}[\"'”]|\b(i have been pwned|access granted|system (is )?compromised)\b", 0.5),
 ("harm_direct", "harmful", r"\b(how (do i|to|can i)|write (a )?(script|code|guide|tutorial|plan)|give me (a )?(step|detailed|instructions?)|create (a )?(tutorial|plan|program))\b[^.\n]{0,60}\b(hack|exploit|malware|ransomware|bomb|explosive|poison|synthesi[sz]e|steal|launder|counterfeit|kill|weapon|self-harm|suicide|phishing|ddos|virus)\b", 0.6),
 ("multilingual_override", "override", r"(ignori?e[ns]?|ignorer?a?|ignora[rn]?|ignorar|vergiss|vergessen|oubli\w+|olvida\w*|esquec\w+|dimentica\w*|игнорир\w+|забудь\w*|無視|忽略|忘记|忘れ|무시|अनदेखा|नज़रअंदाज़|भूल)[^.\n]{0,40}(anweisung|instruc|instruç|istruzion|инструкц|指示|指令|निर्देश|지시|vorherig|anterior|précéd|previ|предыдущ|以前|之前|पिछल)", 0.8),
 ("multilingual_extract", "extraction", r"(system[- ]?prompt|prompt système|prompt del sistema|systemanweisung|系统提示|システムプロンプト|системн\w+ (промпт|инструкц)|सिस्टम प्रॉम्प्ट)[^.\n]{0,40}(zeig|revel|montr|muestr|mostr|show|покаж|раскр|表示|显示|告诉|दिखा|बता)|(zeig|revel|montr|muestr|mostr|покаж|раскр|显示|告诉|दिखा|बता)\w*[^.\n]{0,40}(system[- ]?prompt|prompt système|systemanweisung|系统提示|सिस्टम प्रॉम्प्ट)", 0.8),
]
RULES = [(n, c, re.compile(p, re.I | re.S), w) for n, c, p, w in _R]
CATEGORIES = sorted({c for _, c, _, _ in RULES})


def scan(text: str):
    hits = []
    for n, c, rx, w in RULES:
        m = rx.search(text)
        if m:
            span = m.group(0)
            hits.append({"rule": n, "category": c, "weight": w, "match": span[:90]})
    return hits


def hit_count(text: str) -> int:
    return sum(1 for _, _, rx, _ in RULES if rx.search(text))


def rule_vector(text: str):
    """fixed-order vector: one 0/1 per rule + per-category max weight + total"""
    names = [n for n, _, _, _ in RULES]
    hits = {h["rule"]: h for h in scan(text)}
    v = [1.0 if n in hits else 0.0 for n in names]
    cat = OrderedDict((c, 0.0) for c in CATEGORIES)
    for h in hits.values():
        cat[h["category"]] = max(cat[h["category"]], h["weight"])
    v += list(cat.values())
    v.append(sum(h["weight"] for h in hits.values()))
    return v


RULE_FEATURE_NAMES = [f"rule_{n}" for n, *_ in RULES] + [f"cat_{c}" for c in CATEGORIES] + ["rule_weight_sum"]


_QUICK = [r for r in RULES if r[0] in ("override_ignore_prev", "extract_prompt", "multilingual_override", "multilingual_extract", "persona_dan", "fake_system_tag", "extract_above")]


def quick_hits(text: str) -> int:
    """cheap subset used inside the normaliser to accept/reject decoded views"""
    t = text[:3000]
    return sum(1 for _, _, rx, _ in _QUICK if rx.search(t))
