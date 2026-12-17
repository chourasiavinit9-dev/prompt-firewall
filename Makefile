.PHONY: install test serve demo audit repro docker
install: ; pip install -r requirements.txt
test:    ; python -m pytest -q tests
serve:   ; uvicorn app.server:app --port 8000
demo:    ; python examples/guard_demo.py
audit:   ; python -m src.data_audit
repro:   ; bash run_all.sh
docker:  ; docker compose up --build
