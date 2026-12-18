"""Every response carries the security headers, and error responses do not echo internal exception text."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from fastapi.testclient import TestClient
import app.server as srv

EXPECTED = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


def test_security_headers_on_page_api_and_errors():
    client = TestClient(srv.app)
    responses = [client.get("/"), client.get("/api/health"),
                 client.post("/api/scan", json=dict(text="x", profile="bogus"))]
    for response in responses:
        for name, value in EXPECTED.items():
            assert response.headers.get(name) == value, (response.url, name)
        csp = response.headers.get("Content-Security-Policy", "")
        assert "default-src 'self'" in csp and "connect-src 'self'" in csp
    invalid_profile = responses[2]
    assert invalid_profile.status_code == 422
    assert "bogus" not in invalid_profile.text          # user input and exception text are not reflected back
