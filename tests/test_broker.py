"""Identity broker client: request shape, account matching, errors, opt-out."""

import base64
import json
import time

import pytest

from avd_feed_connect import config
from avd_feed_connect.auth import broker


def _jwt(claims):
    def seg(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
    return f"{seg({'alg': 'none'})}.{seg(claims)}.sig"


ACCOUNT = {"username": "sam@contoso.com", "homeAccountId": "oid-1.tid-1"}


class FakeBroker:
    """Stands in for the D-Bus calls: records requests, replays canned answers."""

    def __init__(self, accounts=(ACCOUNT,), error=None, present=True):
        self.calls = []
        self.accounts = list(accounts)
        self.error = error
        self.present = present
        self.token = _jwt({"upn": "sam@contoso.com", "exp": int(time.time()) + 3000})
        self.id_token = _jwt({"aud": config.CLIENT_ID, "upn": "sam@contoso.com"})

    def call(self, method, request):
        self.calls.append((method, request))
        if method == "getAccounts":
            return {"accounts": self.accounts}
        if self.error:
            return {"brokerTokenResponse": {"error": self.error}}
        return {"brokerTokenResponse": {"accessToken": self.token, "idToken": self.id_token}}

    def broker(self):
        return broker.Broker(call=self.call, is_present=lambda: self.present)


@pytest.fixture(autouse=True)
def broker_on(monkeypatch):
    monkeypatch.setenv("AVD_BROKER", "1")


def test_enabled_follows_env_then_saved_preference(monkeypatch):
    monkeypatch.delenv("AVD_BROKER")
    monkeypatch.setattr(broker, "_saved_preference", True)
    assert broker.enabled()
    broker.set_preference(False)
    assert not broker.enabled()
    monkeypatch.setenv("AVD_BROKER", "1")
    assert broker.enabled()
    broker.set_preference(True)
    monkeypatch.setenv("AVD_BROKER", "0")
    assert not broker.enabled()


def test_get_accounts_request_uses_the_public_client_and_native_redirect():
    fake = FakeBroker()
    assert fake.broker().accounts() == [ACCOUNT]
    assert fake.calls == [("getAccounts", {
        "clientId": config.CLIENT_ID,
        "redirectUri": "https://login.microsoftonline.com/common/oauth2/nativeclient"})]


def test_token_request_shape():
    fake = FakeBroker()
    token = fake.broker().acquire_feed_token(ACCOUNT)
    method, request = fake.calls[0]
    params = request["authParameters"]
    assert method == "acquireTokenSilently"
    assert request["account"] == ACCOUNT and params["account"] == ACCOUNT   # passed back unchanged
    assert params["authorizationType"] == 1
    assert params["redirectUri"] == config.REDIRECT
    assert params["requestedScopes"] == ["https://www.wvd.microsoft.com/.default"]
    assert params["authority"] == "https://login.microsoftonline.com/common"
    assert params["clientId"] == config.CLIENT_ID
    assert params["username"] == "sam@contoso.com"
    assert params["uxContextHandle"] == -1
    assert token["access_token"] == fake.token
    assert 2900 < token["expires_in"] <= 3000


def test_token_request_follows_the_configured_cloud(monkeypatch):
    monkeypatch.setattr(config, "RESOURCE_SCOPE", "https://www.wvd.azure.us/.default")
    monkeypatch.setattr(config, "AAD_LOGIN_HOST", "login.microsoftonline.us")
    fake = FakeBroker()
    fake.broker().acquire_feed_token(ACCOUNT)
    params = fake.calls[0][1]["authParameters"]
    assert params["requestedScopes"] == ["https://www.wvd.azure.us/.default"]
    assert params["authority"] == "https://login.microsoftonline.us/common"
    assert params["redirectUri"] == config.REDIRECT   # the registered commercial redirect


def test_pinned_tenant_is_the_authority(monkeypatch):
    monkeypatch.setattr(config, "TENANT", "contoso.onmicrosoft.com")
    fake = FakeBroker()
    fake.broker().acquire_feed_token(ACCOUNT)
    assert fake.calls[0][1]["authParameters"]["authority"].endswith("/contoso.onmicrosoft.com")


def test_find_account_by_user_name_ignores_case():
    assert broker.find_account([ACCOUNT], "SAM@Contoso.com") is ACCOUNT
    assert broker.find_account([ACCOUNT], "pat@contoso.com") is None


def test_find_account_without_user_name_needs_exactly_one_account():
    other = {"username": "pat@contoso.com"}
    assert broker.find_account([ACCOUNT], "") is ACCOUNT
    assert broker.find_account([ACCOUNT, other], "") is None
    assert broker.find_account([], "") is None


def test_acquire_returns_a_token_for_the_matching_account():
    fake = FakeBroker()
    token = broker.acquire_feed_token("sam@contoso.com", fake.broker())
    assert token["access_token"] == fake.token
    assert [method for method, _ in fake.calls] == ["getAccounts", "acquireTokenSilently"]


def test_missing_broker_is_not_called_and_not_reported(capsys):
    fake = FakeBroker(present=False)
    assert broker.acquire_feed_token("sam@contoso.com", fake.broker()) is None
    assert fake.calls == []
    assert capsys.readouterr().err == ""


def test_opt_out_never_touches_the_broker(monkeypatch):
    monkeypatch.setenv("AVD_BROKER", "0")
    fake = FakeBroker()
    assert broker.acquire_feed_token("sam@contoso.com", fake.broker()) is None
    assert fake.calls == []


def test_no_matching_account_falls_back_and_says_so(capsys):
    fake = FakeBroker()
    assert broker.acquire_feed_token("pat@contoso.com", fake.broker()) is None
    assert [method for method, _ in fake.calls] == ["getAccounts"]
    assert "no broker account matches" in capsys.readouterr().err


def test_broker_error_keeps_the_brokers_own_fields(capsys):
    error = {"context": "interaction_required: sign in again", "status": 3,
             "errorCode": 5, "tag": "abcde"}
    fake = FakeBroker(error=error)
    with pytest.raises(broker.BrokerError) as caught:
        fake.broker().acquire_feed_token(ACCOUNT)
    assert caught.value.method == "acquireTokenSilently"
    assert caught.value.details == error

    assert broker.acquire_feed_token("sam@contoso.com", fake.broker()) is None
    logged = capsys.readouterr().err
    assert "acquireTokenSilently failed" in logged
    assert "interaction_required" in logged and "tag=abcde" in logged


def test_failed_call_falls_back_and_is_logged(capsys):
    def failing(method, request):
        raise broker.BrokerError("GDBus.Error:ServiceUnknown", method)
    unreachable = broker.Broker(call=failing, is_present=lambda: True)
    assert broker.acquire_feed_token("sam@contoso.com", unreachable) is None
    assert "getAccounts failed" in capsys.readouterr().err


def test_tokens_are_never_logged(capsys):
    fake = FakeBroker()
    broker.acquire_feed_token("sam@contoso.com", fake.broker())
    captured = capsys.readouterr()
    assert fake.token not in captured.out + captured.err
    assert "acquireTokenSilently succeeded" in captured.err


def test_expiry_comes_from_the_token_then_the_broker_then_a_default():
    now = int(time.time())
    assert 590 <= broker._seconds_until_expiry({}, _jwt({"exp": now + 600})) <= 600
    assert 1190 <= broker._seconds_until_expiry({"expiresOn": (now + 1200) * 1000}, "opaque") <= 1200
    assert 1190 <= broker._seconds_until_expiry({"expiresOn": str(now + 1200)}, "opaque") <= 1200
    assert broker._seconds_until_expiry({}, "opaque") == broker.DEFAULT_EXPIRES_IN
    assert broker._seconds_until_expiry({"expiresOn": now - 5}, _jwt({"exp": now - 5})) == \
        broker.DEFAULT_EXPIRES_IN


def test_identity_comes_from_the_brokers_id_token_when_the_access_token_is_encrypted():
    # Broker 3.0.2 returns an encrypted access token (five parts, unreadable)
    # next to a readable idToken; the app must take the identity from the latter.
    id_token = _jwt({"aud": config.CLIENT_ID, "upn": "sam@contoso.com", "tid": "tid-1", "oid": "oid-1"})
    expires_on_ms = (int(time.time()) + 1800) * 1000

    def call(method, request):
        if method == "getAccounts":
            return {"accounts": [ACCOUNT]}
        return {"brokerTokenResponse": {"accessToken": "a.b.c.d.e", "idToken": id_token,
                                        "expiresOn": expires_on_ms}}

    token = broker.acquire_feed_token(
        "sam@contoso.com", broker.Broker(call=call, is_present=lambda: True))
    assert token["access_token"] == "a.b.c.d.e"
    assert token["id_token"] == id_token
    assert 1790 <= token["expires_in"] <= 1800


def _answer_with(id_token):
    def call(method, request):
        if method == "getAccounts":
            return {"accounts": [ACCOUNT]}
        answer = {"accessToken": "a.b.c.d.e"}
        if id_token is not None:
            answer["idToken"] = id_token
        return {"brokerTokenResponse": answer}
    return broker.Broker(call=call, is_present=lambda: True)


def test_missing_id_token_is_an_error_so_the_regular_sign_in_runs(capsys):
    with pytest.raises(broker.BrokerError, match="no idToken"):
        _answer_with(None).acquire_feed_token(ACCOUNT)
    assert broker.acquire_feed_token("sam@contoso.com", _answer_with(None)) is None
    assert "no idToken" in capsys.readouterr().err


def test_id_token_for_another_application_is_refused(capsys):
    wrong = _jwt({"aud": "someone-else", "upn": "sam@contoso.com"})
    with pytest.raises(broker.BrokerError, match="different application"):
        _answer_with(wrong).acquire_feed_token(ACCOUNT)
    assert broker.acquire_feed_token("sam@contoso.com", _answer_with(wrong)) is None


def test_child_env_adds_the_opt_out_only_when_the_broker_is_off(monkeypatch):
    original = {"PATH": "/bin"}
    monkeypatch.setenv("AVD_BROKER", "0")
    assert broker.child_env(original) == {"PATH": "/bin", "FREERDP_SSO_MIB": "0"}
    assert original == {"PATH": "/bin"}   # the caller's environment is not modified
    monkeypatch.setenv("AVD_BROKER", "1")
    assert broker.child_env(original) == original


def test_child_env_leaves_an_inherited_value_alone_when_the_broker_is_on(monkeypatch):
    monkeypatch.setenv("AVD_BROKER", "1")
    assert broker.child_env({"FREERDP_SSO_MIB": "0"}) == {"FREERDP_SSO_MIB": "0"}
    assert broker.child_env({"FREERDP_SSO_MIB": "1"}) == {"FREERDP_SSO_MIB": "1"}


def test_account_has_profile_matches_by_tenant_and_object_id_or_by_user_name():
    by_ids = [{"tid": "tid-1", "oid": "oid-1", "upn": "other@contoso.com"}]
    assert broker.account_has_profile(ACCOUNT, by_ids)             # homeAccountId oid-1.tid-1
    by_name = [{"tid": "x", "oid": "y", "upn": "SAM@contoso.com"}]
    assert broker.account_has_profile(ACCOUNT, by_name)
    unrelated = [{"tid": "x", "oid": "y", "upn": "pat@contoso.com"}]
    assert not broker.account_has_profile(ACCOUNT, unrelated)
    assert not broker.account_has_profile(ACCOUNT, [])
    unfinished = [{"tid": "", "oid": "", "upn": ""}]               # a profile still being added
    assert not broker.account_has_profile({"username": ""}, unfinished)


def test_adding_an_account_skips_the_broker_when_its_account_is_already_added(capsys):
    fake = FakeBroker()
    saved = [{"tid": "tid-1", "oid": "oid-1", "upn": "sam@contoso.com"}]
    assert broker.acquire_feed_token(None, fake.broker(), known_profiles=saved) is None
    assert [method for method, _ in fake.calls] == ["getAccounts"]   # no token requested
    assert "already added" in capsys.readouterr().err


def test_adding_an_account_uses_the_broker_when_its_account_is_new():
    fake = FakeBroker()
    saved = [{"tid": "tid-9", "oid": "oid-9", "upn": "pat@fabrikam.com"}]
    assert broker.acquire_feed_token(None, fake.broker(), known_profiles=saved)["access_token"] == fake.token


def test_known_profiles_do_not_matter_for_an_existing_account():
    fake = FakeBroker()
    saved = [{"tid": "tid-1", "oid": "oid-1", "upn": "sam@contoso.com"}]
    assert broker.acquire_feed_token("sam@contoso.com", fake.broker(), known_profiles=saved)


def test_last_error_keeps_the_brokers_own_reason_and_no_token():
    fake = FakeBroker(error={"errorCode": "7", "status": "InteractionRequired",
                             "context": "MFA needed"})
    assert broker.acquire_feed_token("sam@contoso.com", fake.broker()) is None
    reason = broker.last_error()
    assert "InteractionRequired" in reason and "MFA needed" in reason and "errorCode=7" in reason
    assert fake.token not in reason


def test_last_error_is_cleared_by_the_next_call_and_set_when_no_account_matches():
    assert broker.acquire_feed_token("nobody@contoso.com", FakeBroker().broker()) is None
    assert "no matching account" in broker.last_error()
    assert broker.acquire_feed_token("sam@contoso.com", FakeBroker().broker())
    assert broker.last_error() == ""
