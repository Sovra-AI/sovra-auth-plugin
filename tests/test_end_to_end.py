import base64
import hashlib
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import urlopen

from joserfc import jwt
from joserfc.jwk import RSAKey

from sovra_auth.browser import login
from sovra_auth.config import Profile
from sovra_auth.oidc import Oidc


def test_real_discovery_pkce_callback_exchange_and_signed_identity():
    key = RSAKey.generate_key(2048, parameters={"kid": "fixture"})
    attempt_data = {}
    requests = []

    class Provider(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, value):
            body = json.dumps(value).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            requests.append(self.path)
            if self.path == "/.well-known/openid-configuration":
                self.reply(
                    {
                        "issuer": issuer,
                        "authorization_endpoint": issuer + "/authorize",
                        "token_endpoint": issuer + "/token",
                        "jwks_uri": issuer + "/jwks",
                        "code_challenge_methods_supported": ["S256"],
                    }
                )
            elif self.path == "/jwks":
                self.reply({"keys": [key.as_dict(private=False)]})
            else:
                self.send_error(404)

        def do_POST(self):
            form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
            assert self.path == "/token"
            assert form["grant_type"] == ["authorization_code"]
            assert form["code"] == ["single-use-code"]
            assert "client_secret" not in form
            challenge = (
                base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"][0].encode()).digest())
                .rstrip(b"=")
                .decode()
            )
            assert challenge == attempt_data["code_challenge"][0]
            assert form["redirect_uri"] == attempt_data["redirect_uri"]
            now = int(time.time())
            token = jwt.encode(
                {"alg": "RS256", "kid": "fixture"},
                {
                    "iss": issuer,
                    "aud": "desktop",
                    "sub": "verified-user",
                    "nonce": attempt_data["nonce"][0],
                    "iat": now,
                    "exp": now + 300,
                    "name": "Verified Sam",
                },
                key,
            )
            self.reply(
                {
                    "token_type": "Bearer",
                    "access_token": "fixture-access",
                    "id_token": token,
                    "refresh_token": "fixture-refresh",
                }
            )

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Provider)
    httpd.daemon_threads = True
    issuer = f"http://127.0.0.1:{httpd.server_port}"
    server_thread = threading.Thread(target=httpd.serve_forever)
    server_thread.start()
    browser_threads = []
    profile = Profile("fixture", issuer, "desktop", callback_port=0, allow_loopback=True)
    provider = Oidc(profile)

    def open_browser(url):
        attempt_data.update(parse_qs(urlsplit(url).query))
        callback = (
            attempt_data["redirect_uri"][0]
            + "?"
            + urlencode({"state": attempt_data["state"][0], "code": "single-use-code"})
        )

        def visit():
            with urlopen(callback, timeout=3) as response:  # noqa: S310 — generated loopback fixture
                assert response.status == 200

        thread = threading.Thread(target=visit)
        browser_threads.append(thread)
        thread.start()
        return True

    try:
        session = login(provider, open_browser=open_browser)
        assert session.principal.subject == "verified-user"
        assert session.principal.display_name == "Verified Sam"
        assert session.binding == profile.binding
        assert session.refresh_token == "fixture-refresh"
        assert requests == ["/.well-known/openid-configuration", "/jwks"]
    finally:
        provider.close()
        httpd.shutdown()
        httpd.server_close()
        server_thread.join(timeout=3)
        for thread in browser_threads:
            thread.join(timeout=3)
            assert not thread.is_alive()
        assert not server_thread.is_alive()
