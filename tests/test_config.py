import pytest

from sovra_auth.config import AuthError, Profile, endpoint, principal_id


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com",
        "https://u:p@example.com",
        "https://x/#",
        "https://x:0",
        "https://x:bad",
        "file:///etc/passwd",
        " https://x",
    ],
)
def test_bad_endpoints(url):
    with pytest.raises(AuthError):
        endpoint(url)


def test_loopback_is_explicit():
    with pytest.raises(AuthError):
        endpoint("http://127.0.0.1:54321")
    assert endpoint("http://127.0.0.1:54321", loopback=True)
    with pytest.raises(AuthError):
        endpoint("http://127.0.0.1.attacker.test", loopback=True)


def test_profile_binding_covers_identity_and_cluster():
    base = Profile("work", "https://example.com", "desktop")
    assert base.binding != Profile("work", "https://example.com", "other").binding
    assert (
        base.binding
        != Profile(
            "work", "https://example.com", "desktop", cluster_url="https://cluster.example.com"
        ).binding
    )
    assert principal_id("https://one", "sam") != principal_id("https://two", "sam")
    assert principal_id("ab", "c") != principal_id("a", "bc")
