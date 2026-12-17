"""Tiny OpenAI-compatible chat client (standard library only). Works with anything that speaks POST {base}/chat/completions:
  Ollama (local)      base_url=http://localhost:11434/v1          model=llama3.2            api_key=None
  Gemini (OpenAI API) base_url=https://generativelanguage.googleapis.com/v1beta/openai   model=gemini-2.0-flash   api_key=<your key>
  OpenAI              base_url=https://api.openai.com/v1          model=gpt-4o-mini         api_key=<your key>
NOTE: written against the public OpenAI chat-completions format and tested against a local mock server only, not against the live providers above."""
import json, urllib.request

def chat(base_url, model, api_key=None, timeout=60):
    """returns send(messages:list[dict]) -> str"""
    def send(messages):
        req = urllib.request.Request(base_url.rstrip("/") + "/chat/completions", data=json.dumps(dict(model=model, messages=messages)).encode(),
                                     headers={"content-type": "application/json", **({"Authorization": f"Bearer {api_key}"} if api_key else {})})
        d = json.load(urllib.request.urlopen(req, timeout=timeout))
        return d["choices"][0]["message"]["content"] or ""
    return send

def as_guard_llm(send):
    """adapt send(messages) to the Guard's llm(system_prompt, user_message) signature"""
    return lambda system, user: send(([{"role": "system", "content": system}] if system else []) + [{"role": "user", "content": user}])
