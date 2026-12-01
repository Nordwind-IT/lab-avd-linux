"""Sign-in through the Microsoft identity broker (Intune-managed Linux devices).

On a managed device the broker (``microsoft-identity-broker``) already holds the
user's work account and knows the device is compliant. Asking it for the feed
token needs no sign-in page, which is the only way to satisfy a Conditional
Access rule that requires a compliant device; the embedded WebView cannot.

How this module is meant to be used:

* ``acquire_feed_token()`` is the one entry point. It returns a token, or
  ``None`` when the caller should simply sign in the regular way.
* ``None`` is never silent: every reason (broker missing is the only quiet
  one, since that is normal on unmanaged machines) is printed with the broker's
  own error text. Tokens are never printed.

The broker is a service on the user's session D-Bus. Every call passes three
strings (protocol version, a fresh correlation id, a JSON request) and gets one
JSON string back. Connection-time tokens are not handled here: FreeRDP asks the
broker for those itself (it is built with sso-mib, see the README).
"""

import base64
import json
import os
import sys
import time
import uuid

from .. import config

BUS_NAME = "com.microsoft.identity.broker1"
OBJECT_PATH = "/com/microsoft/identity/broker1"
INTERFACE = "com.microsoft.identity.Broker1"
PROTOCOL_VERSION = "0.0"

# The broker's request code for "give me an access token". (Code 8 exists too,
# but it only fetches single-sign-on cookies and is refused for tokens.)
AUTHORIZATION_TYPE_TOKEN = 1

# Lifetime to assume when neither the token nor the broker says. Short on
# purpose: asking the broker again is cheap, using an expired token is not.
DEFAULT_EXPIRES_IN = 600

_CALL_TIMEOUT_MS = 30000
_PROBE_TIMEOUT_MS = 3000

# The saved "System identity broker" setting (True = Automatic, False = Off).
_saved_preference = True


def set_preference(enabled):
    global _saved_preference
    _saved_preference = bool(enabled)


def enabled():
    """May the broker be used? The AVD_BROKER environment variable (0 or 1)
    wins over the saved setting."""
    value = os.environ.get("AVD_BROKER", "").strip().lower()
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off"):
        return False
    return _saved_preference


def log(message):
    print("broker: " + message, file=sys.stderr)


class BrokerError(Exception):
    """A broker call failed.

    ``details`` holds the error fields the broker itself reported (context,
    status, errorCode, tag), so the log can say why. Never holds a token."""

    def __init__(self, message, method="", details=None):
        super().__init__(message)
        self.method = method
        self.details = details or {}

    def __str__(self):
        shown = [f"{name}={self.details[name]}"
                 for name in ("errorCode", "status", "tag", "context") if name in self.details]
        return " ".join([super().__str__()] + shown)


# -- talking to D-Bus ----------------------------------------------------------

def _call_bus(destination, path, interface, method, signature, values, reply_type, timeout_ms):
    """One synchronous D-Bus call on the session bus; returns the unpacked reply.
    Every failure becomes a BrokerError that says what went wrong."""
    try:
        from gi.repository import Gio, GLib
    except ImportError as error:
        raise BrokerError(f"PyGObject is not available: {error}", method) from error
    try:
        bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        reply = bus.call_sync(
            destination, path, interface, method,
            GLib.Variant(signature, values) if signature else None,
            GLib.VariantType(reply_type), Gio.DBusCallFlags.NONE, timeout_ms, None)
    except GLib.Error as error:
        raise BrokerError(error.message, method) from error
    return reply.unpack()


def _broker_is_present():
    """True if the broker is running or the bus can start it. This asks the bus
    only; it does not start the broker. A bus that cannot be reached is logged
    (it is not a normal "no broker"), a missing broker is not."""
    bus = ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus")
    try:
        running, = _call_bus(*bus, "NameHasOwner", "(s)", (BUS_NAME,), "(b)", _PROBE_TIMEOUT_MS)
        if running:
            return True
        startable, = _call_bus(*bus, "ListActivatableNames", None, (), "(as)", _PROBE_TIMEOUT_MS)
        return BUS_NAME in startable
    except BrokerError as error:
        log(f"cannot ask the session bus: {error}")
        return False


def _call_broker(method, request):
    """Send one request to the broker and return its answer as a dict."""
    values = (PROTOCOL_VERSION, str(uuid.uuid4()), json.dumps(request))
    answer, = _call_bus(BUS_NAME, OBJECT_PATH, INTERFACE, method, "(sss)", values, "(s)",
                        _CALL_TIMEOUT_MS)
    try:
        response = json.loads(answer)
    except ValueError as error:
        raise BrokerError(f"answer is not JSON: {error}", method) from error
    if not isinstance(response, dict):
        raise BrokerError("answer is not a JSON object", method)
    return response


# -- the broker client -----------------------------------------------------------

def _seconds_until_expiry(response, access_token):
    """How long the token stays valid. The token's own expiry is the most
    reliable source; the broker's ``expiresOn`` (epoch seconds or milliseconds)
    is the second; otherwise a short default."""
    expiry_times = []
    try:
        payload = access_token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        expiry_times.append(claims.get("exp"))
    except (IndexError, ValueError, AttributeError):
        pass   # not a readable JWT; the broker's own field is tried next
    expiry_times.append(response.get("expiresOn"))
    for value in expiry_times:
        try:
            expiry = float(value)
        except (TypeError, ValueError):
            continue
        if expiry > 1e11:   # milliseconds since 1970 rather than seconds
            expiry /= 1000
        if expiry > time.time():
            return int(expiry - time.time())
    return DEFAULT_EXPIRES_IN


def _error_from(response, method):
    """The BrokerError for an answer that holds no token or no account list."""
    result = response.get("brokerTokenResponse")
    details = result.get("error") if isinstance(result, dict) else None
    return BrokerError("broker returned no result", method,
                       details if isinstance(details, dict) else {})


def find_account(accounts, upn):
    """The broker account for this app account, or None.

    With a ``upn`` the account's user name must match it (ignoring case). With
    no ``upn`` (a new account is being added) the broker must hold exactly one
    account, otherwise we cannot tell which one the user means."""
    if not upn:
        return accounts[0] if len(accounts) == 1 else None
    for account in accounts:
        if str(account.get("username", "")).lower() == upn.lower():
            return account
    return None


class Broker:
    """The two broker calls the app needs. ``call`` and ``is_present`` can be
    replaced, which is how the tests run without a real broker."""

    def __init__(self, call=None, is_present=None):
        self.call = call or _call_broker
        self.is_present = is_present or _broker_is_present

    def accounts(self):
        """The accounts signed in to the broker, as the broker returned them."""
        response = self.call("getAccounts", {
            "clientId": config.CLIENT_ID, "redirectUri": config.REDIRECT})
        accounts = response.get("accounts")
        if not isinstance(accounts, list):
            raise _error_from(response, "getAccounts")
        return [account for account in accounts if isinstance(account, dict)]

    def acquire_feed_token(self, account):
        """Ask for the AVD feed token without any user interaction.

        Returns ``{'access_token', 'id_token', 'expires_in'}``. The app reads the
        tenant, object id and user name from the id_token. The broker's access
        token cannot serve for that: broker 3.0.2 returns it encrypted (five
        dot-separated parts), so only the separate ``idToken`` is readable. If a
        broker sends no ``idToken`` the access token is passed along as before;
        the caller then finds no identity in it and reports that."""
        # "organizations" is only our default for the browser sign-in; the
        # broker takes "common" for any work account.
        tenant = "common" if config.TENANT in ("organizations", "consumers") else config.TENANT
        request = {
            "account": account,
            "authParameters": {
                "account": account,
                "additionalQueryParametersForAuthorization": {},
                "authority": f"https://{config.AAD_LOGIN_HOST}/{tenant}",
                "authorizationType": AUTHORIZATION_TYPE_TOKEN,
                "clientId": config.CLIENT_ID,
                "redirectUri": config.REDIRECT,
                "requestedScopes": [config.RESOURCE_SCOPE],
                "username": account.get("username", ""),
                "uxContextHandle": -1,
            },
        }
        response = self.call("acquireTokenSilently", request)
        result = response.get("brokerTokenResponse")
        token = result.get("accessToken") if isinstance(result, dict) else None
        if not isinstance(token, str) or not token:
            raise _error_from(response, "acquireTokenSilently")
        id_token = result.get("idToken")
        if not isinstance(id_token, str) or not id_token:
            log("the broker sent no idToken; using the access token for the account identity")
            id_token = token
        return {"access_token": token, "id_token": id_token,
                "expires_in": _seconds_until_expiry(result, token)}


def acquire_feed_token(upn=None, broker=None):
    """The feed token from the broker for the app account ``upn``, or None.

    None means "sign in the regular way": the broker is switched off, not
    installed, holds no matching account, or failed (the reason is logged)."""
    if not enabled():
        return None
    broker = broker or Broker()
    if not broker.is_present():
        return None
    try:
        account = find_account(broker.accounts(), upn)
        if account is None:
            log("no broker account matches this account; signing in the regular way")
            return None
        token = broker.acquire_feed_token(account)
    except BrokerError as error:
        log(f"{error.method} failed, signing in the regular way: {error}")
        return None
    log(f"acquireTokenSilently succeeded (token valid for {token['expires_in']}s)")
    return token
