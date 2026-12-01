"""OAuthClient: PKCE helper, UPN extraction, silent refresh success/failure."""

import base64
import json

from avd_feed_connect import config, http
from avd_feed_connect.auth import broker
from avd_feed_connect.auth.oauth import OAuthClient, _b64url


class _FakeStore:
    def __init__(self, record=None):
        self.record = record
        self.saved = None

    def load(self):
        return self.record

    def save(self, refresh_token):
        self.saved = refresh_token


def _id_token(claims):
    """Build a minimal unsigned JWT (header.payload.sig) carrying ``claims``."""
    def seg(obj):
        raw = json.dumps(obj).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    return f"{seg({'alg': 'none'})}.{seg(claims)}.sig"


def test_b64url_is_unpadded_urlsafe():
    out = _b64url(b"\xff\xff\xfe")
    assert "=" not in out and "+" not in out and "/" not in out


def test_set_upn_prefers_preferred_username():
    c = OAuthClient(_FakeStore())
    c.upn = ""
    tok = {"id_token": _id_token({"preferred_username": "sam@contoso.com",
                                  "email": "other@contoso.com"})}
    assert c.set_upn_from_token(tok) == "sam@contoso.com"
    assert c.upn == "sam@contoso.com"


def test_set_upn_does_not_override_a_pinned_upn():
    c = OAuthClient(_FakeStore())
    c.upn = "pinned@contoso.com"  # e.g. from AVD_UPN
    tok = {"id_token": _id_token({"preferred_username": "sam@contoso.com"})}
    assert c.set_upn_from_token(tok) == "pinned@contoso.com"


def test_set_upn_tolerates_a_missing_id_token():
    c = OAuthClient(_FakeStore())
    c.upn = ""
    assert c.set_upn_from_token({}) == ""


def test_get_token_silent_refresh(monkeypatch):
    store = _FakeStore({"refresh_token": "old-rt"})
    c = OAuthClient(store)
    monkeypatch.setattr(http, "post", lambda url, data: (200, {
        "access_token": "AT", "expires_in": 3600, "refresh_token": "new-rt",
        "id_token": _id_token({"preferred_username": "sam@contoso.com"}),
    }))
    assert c.get_token(verbose=False) == "AT"
    assert store.saved == "new-rt"          # rotated refresh token persisted
    assert c.upn == "sam@contoso.com"
    assert c.last_refresh_error == ""


def test_refresh_failure_records_reason(monkeypatch):
    c = OAuthClient(_FakeStore())
    monkeypatch.setattr(http, "post", lambda url, data: (400, {
        "error": "invalid_grant", "error_description": "AADSTS70043 expired"}))
    assert c._refresh("dead-rt") is None
    assert "invalid_grant" in c.last_refresh_error
    assert "AADSTS70043" in c.last_refresh_error


# -- identity broker ----------------------------------------------------------

def _use_broker(monkeypatch, claims=None, error=None, accounts=None):
    """Point the broker's default transport at a fake; returns the call log."""
    calls = []
    claims = claims or {"tid": "t", "oid": "o", "upn": "sam@contoso.com"}
    accounts = [{"username": "sam@contoso.com", "homeAccountId": "o.t"}] if accounts is None else accounts

    def call(method, request):
        calls.append(method)
        if method == "getAccounts":
            return {"accounts": accounts}
        if error:
            return {"brokerTokenResponse": {"error": error}}
        id_token = _id_token({"aud": config.CLIENT_ID, **claims})
        return {"brokerTokenResponse": {"accessToken": id_token, "idToken": id_token}}

    monkeypatch.setenv("AVD_BROKER", "1")
    monkeypatch.setattr(broker, "_broker_is_present", lambda: True)
    monkeypatch.setattr(broker, "_call_broker", call)
    return calls


def _no_network(monkeypatch):
    def post(url, data):
        raise AssertionError("refresh-token flow must not run")
    monkeypatch.setattr(http, "post", post)


def test_get_token_uses_the_broker_instead_of_the_refresh_token(monkeypatch):
    store = _FakeStore({"refresh_token": "old-rt"})
    c = OAuthClient(store)
    c.upn = "sam@contoso.com"
    _use_broker(monkeypatch)
    _no_network(monkeypatch)
    assert c.get_token(verbose=False)   # an access token, no HTTP call
    assert store.saved is None          # the broker keeps its own refresh tokens


def test_get_token_learns_the_upn_from_the_broker_token(monkeypatch):
    c = OAuthClient(_FakeStore())
    c.upn = ""
    _use_broker(monkeypatch)
    _no_network(monkeypatch)
    c.get_token(verbose=False)
    assert c.upn == "sam@contoso.com"


def test_broker_error_falls_back_to_the_refresh_token(monkeypatch):
    store = _FakeStore({"refresh_token": "old-rt"})
    c = OAuthClient(store)
    c.upn = "sam@contoso.com"
    _use_broker(monkeypatch, error={"context": "no token", "status": 3})
    monkeypatch.setattr(http, "post", lambda url, data: (200, {
        "access_token": "AT", "expires_in": 3600, "refresh_token": "new-rt"}))
    assert c.get_token(verbose=False) == "AT"
    assert store.saved == "new-rt"


def test_broker_account_for_someone_else_is_not_used(monkeypatch):
    store = _FakeStore({"refresh_token": "old-rt"})
    c = OAuthClient(store)
    c.upn = "sam@contoso.com"
    c.account_identity = ("t", "o")
    # same user name, but the token is for another identity
    _use_broker(monkeypatch, claims={"tid": "t2", "oid": "o2", "upn": "sam@contoso.com"})
    monkeypatch.setattr(http, "post", lambda url, data: (200, {
        "access_token": "AT", "expires_in": 3600}))
    assert c.broker_token() is None
    assert c.get_token(verbose=False) == "AT"


def test_no_broker_account_for_this_user_falls_back(monkeypatch):
    c = OAuthClient(_FakeStore({"refresh_token": "old-rt"}))
    c.upn = "pat@contoso.com"
    calls = _use_broker(monkeypatch)
    monkeypatch.setattr(http, "post", lambda url, data: (200, {
        "access_token": "AT", "expires_in": 3600}))
    assert c.get_token(verbose=False) == "AT"
    assert calls == ["getAccounts"]


def test_broker_opt_out_keeps_the_old_flow(monkeypatch):
    c = OAuthClient(_FakeStore({"refresh_token": "old-rt"}))
    c.upn = "sam@contoso.com"
    calls = _use_broker(monkeypatch)
    monkeypatch.setenv("AVD_BROKER", "0")
    monkeypatch.setattr(http, "post", lambda url, data: (200, {
        "access_token": "AT", "expires_in": 3600}))
    assert c.get_token(verbose=False) == "AT"
    assert calls == []


def test_unavailable_broker_keeps_the_old_flow(monkeypatch):
    c = OAuthClient(_FakeStore({"refresh_token": "old-rt"}))
    c.upn = "sam@contoso.com"
    calls = _use_broker(monkeypatch)
    monkeypatch.setattr(broker, "_broker_is_present", lambda: False)
    monkeypatch.setattr(http, "post", lambda url, data: (200, {
        "access_token": "AT", "expires_in": 3600}))
    assert c.get_token(verbose=False) == "AT"
    assert calls == []
