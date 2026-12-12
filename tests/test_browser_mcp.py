import asyncio
import socket
import sys
import threading
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from sovra_auth.browser import login
from sovra_auth.config import AuthError, Profile
from sovra_auth.oidc import Oidc


def test_real_callback_ignores_bad_state_then_finishes_once():
    provider = Oidc(Profile("test", "https://id.example.com", "desktop", callback_port=0))
    provider.metadata = {"authorization_endpoint": "https://id.example.com/authorize"}
    captured = []
    threads = []
    sentinel = object()
    provider.exchange = lambda attempt, code: captured.append(code) or sentinel

    def open_browser(url):
        params = parse_qs(urlsplit(url).query)
        assert params["code_challenge_method"] == ["S256"]
        assert params["nonce"] and params["code_challenge"]
        redirect = urlsplit(params["redirect_uri"][0])

        def requests():
            for state in ("wrong", params["state"][0]):
                query = urlencode({"state": state, "code": "one-use-code"})
                with socket.create_connection(
                    (redirect.hostname, redirect.port), timeout=2
                ) as stream:
                    stream.sendall(
                        f"GET {redirect.path}?{query} HTTP/1.1\r\nHost: {redirect.netloc}\r\n\r\n".encode()
                    )
                    reply = stream.recv(4096)
                    assert (b"400" if state == "wrong" else b"200") in reply

        thread = threading.Thread(target=requests)
        threads.append(thread)
        thread.start()
        return True

    try:
        assert login(provider, open_browser=open_browser) is sentinel
        assert captured == ["one-use-code"]
    finally:
        for thread in threads:
            thread.join(timeout=3)
            assert not thread.is_alive()
        provider.close()


def test_cancel_closes_callback_without_exchange():
    provider = Oidc(Profile("test", "https://id.example.com", "desktop", callback_port=0))
    provider.metadata = {"authorization_endpoint": "https://id.example.com/authorize"}
    cancel = threading.Event()
    address = []

    def open_browser(url):
        redirect = urlsplit(parse_qs(urlsplit(url).query)["redirect_uri"][0])
        address.append((redirect.hostname, redirect.port))
        cancel.set()
        return True

    try:
        with pytest.raises(AuthError, match="cancelled"):
            login(provider, open_browser=open_browser, cancel=cancel)
        with pytest.raises(OSError):
            socket.create_connection(address[0], timeout=0.2)
    finally:
        provider.close()


def test_actual_mcp_handshake_exposes_no_credential_tool():
    async def check():
        params = StdioServerParameters(
            command=sys.executable,
            args=["-c", "from sovra_auth.mcp_server import serve; serve(None, 'stdio', 9475)"],
        )
        async with stdio_client(params) as streams:
            async with ClientSession(*streams) as client:
                await client.initialize()
                tools = await client.list_tools()
                assert {tool.name for tool in tools.tools} == {
                    "authentication_status",
                    "sign_in",
                    "sign_out",
                }
                status = await client.call_tool("authentication_status", {})
                assert not status.isError
                text = " ".join(block.text for block in status.content if hasattr(block, "text"))
                assert '"local"' in text
                assert "access_token" not in text and "refresh_token" not in text
                signin = await client.call_tool("sign_in", {})
                assert not signin.isError

    asyncio.run(asyncio.wait_for(check(), timeout=15))
