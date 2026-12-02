import threading
import time

from avd_feed_connect.gui.session import AccountSession
from avd_feed_connect.accounts import ProfileRegistry
from avd_feed_connect.auth.tokens import TokenStore


def session(tmp_path, monkeypatch):
    monkeypatch.setattr(TokenStore, '_keyring_store', lambda *a: False)
    monkeypatch.setattr(TokenStore, '_keyring_load', lambda *a: None)
    monkeypatch.setattr(TokenStore, '_keyring_clear', lambda *a: None)
    registry = ProfileRegistry(str(tmp_path))
    p = registry.upsert({'tid': 't', 'oid': 'o', 'upn': 'user@example.com'})
    return AccountSession(p, registry.client(), str(tmp_path / 'account'))


def test_late_refresh_cannot_restore_removed_credentials(tmp_path, monkeypatch):
    owner = session(tmp_path, monkeypatch)
    owner.client.save_refresh_token('old')
    started, finish = threading.Event(), threading.Event()
    def refresh(rt):
        started.set()
        assert finish.wait(3)
        return {'access_token': 'access', 'refresh_token': 'rotated', 'expires_in': 3600}
    monkeypatch.setattr(owner.client.oauth, '_refresh', refresh)
    worker = threading.Thread(target=owner.refresh)
    worker.start()
    assert started.wait(3)
    owner.close()
    finish.set()
    worker.join(3)
    assert not worker.is_alive()
    assert owner.client.load_token_record() is None
    assert owner.token is None


def test_feed_write_after_removal_is_discarded(tmp_path, monkeypatch):
    owner = session(tmp_path, monkeypatch)
    owner.close()
    assert not owner.save_resources([{'id': 'late'}])
    assert owner.resources == []


def test_refresh_keeps_account_identity(tmp_path, monkeypatch):
    import base64
    import json
    owner = session(tmp_path, monkeypatch)
    claims = base64.urlsafe_b64encode(json.dumps({'tid': 'other', 'oid': 'other'}).encode()).decode()
    assert not owner.apply_token({'access_token': 'wrong', 'id_token': 'x.' + claims + '.x'})
    assert owner.token is None


def test_network_failure_is_reported_without_losing_saved_account(tmp_path, monkeypatch):
    owner = session(tmp_path, monkeypatch)
    owner.client.save_refresh_token('keep')
    def offline(rt):
        raise OSError('Network unavailable')
    monkeypatch.setattr(owner.client.oauth, '_refresh', offline)
    assert owner.refresh() is False
    assert 'Network unavailable' in owner.client.last_refresh_error
    assert owner.client.load_token_record()['refresh_token'] == 'keep'


def test_display_name_prefers_alias_then_email_domain_not_workspace(tmp_path, monkeypatch):
    owner = session(tmp_path, monkeypatch)
    assert owner.display_name == 'example.com'
    owner.resources = [{'tenant_id': 't', 'tenant': 'Tessitura Network'},
                       {'tenant_id': 'other', 'tenant': 'Other company'}]
    assert owner.display_name == 'example.com'
    owner.profile['alias'] = 'My work'
    assert owner.display_name == 'My work'
    owner.profile.pop('alias')
    owner.resources = [{'tenant': 'First'}, {'tenant': 'Second'}]
    assert owner.display_name == 'example.com'


def _fake_broker(monkeypatch, claims):
    import base64
    import json
    from avd_feed_connect import config
    from avd_feed_connect.auth import broker
    seg = lambda obj: base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b'=').decode()
    monkeypatch.setenv('AVD_BROKER', '1')
    monkeypatch.setattr(broker, '_broker_is_present', lambda: True)
    monkeypatch.setattr(broker, '_call_broker', lambda method, request: (
        {'accounts': [{'username': 'user@example.com', 'homeAccountId': 'o.t'}]}
        if method == 'getAccounts' else
        {'brokerTokenResponse': {'accessToken': f'h.{seg(claims)}.s',
                                 'idToken': f'h.{seg({"aud": config.CLIENT_ID, **claims})}.s'}}))


def test_refresh_uses_the_broker_without_a_stored_refresh_token(tmp_path, monkeypatch):
    owner = session(tmp_path, monkeypatch)
    _fake_broker(monkeypatch, {'tid': 't', 'oid': 'o', 'upn': 'user@example.com'})
    def refresh(rt):
        raise AssertionError('refresh-token flow must not run')
    monkeypatch.setattr(owner.client.oauth, '_refresh', refresh)
    assert owner.client.load_token_record() is None
    assert owner.refresh() is True
    assert owner.token and owner.deadline > time.monotonic()
    assert owner.client.load_token_record() is None


def test_refresh_falls_back_when_the_broker_token_is_for_another_identity(tmp_path, monkeypatch):
    owner = session(tmp_path, monkeypatch)
    owner.client.save_refresh_token('old')
    _fake_broker(monkeypatch, {'tid': 'other', 'oid': 'other', 'upn': 'user@example.com'})
    monkeypatch.setattr(owner.client.oauth, '_refresh', lambda rt: {
        'access_token': 'from-refresh', 'expires_in': 3600})
    assert owner.refresh() is True
    assert owner.token == 'from-refresh'


def test_refresh_without_broker_or_refresh_token_fails(tmp_path, monkeypatch):
    owner = session(tmp_path, monkeypatch)
    assert owner.refresh() is False


def test_refresh_says_the_broker_declined_when_there_is_no_refresh_token_to_try(tmp_path, monkeypatch):
    from avd_feed_connect.auth import broker
    owner = session(tmp_path, monkeypatch)
    monkeypatch.setenv('AVD_BROKER', '1')
    monkeypatch.setattr(broker, '_broker_is_present', lambda: True)
    monkeypatch.setattr(broker, '_call_broker', lambda method, request: (
        {'accounts': [{'username': 'user@example.com'}]} if method == 'getAccounts' else
        {'brokerTokenResponse': {'error': {'status': 'InteractionRequired', 'context': 'MFA needed'}}}))
    assert owner.client.load_token_record() is None
    assert owner.refresh() is False
    message = owner.client.last_refresh_error
    assert message.startswith('The identity broker declined')
    assert 'InteractionRequired' in message and 'MFA needed' in message
    assert 'selected work account' not in message
