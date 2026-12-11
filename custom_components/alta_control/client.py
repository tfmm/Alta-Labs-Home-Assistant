"""The one seam between the integration and whatever controller it talks to.

Everything above this file (coordinator, entities) only ever sees the
`AltaClient` protocol. Two implementations live here: the cloud
controller (manage.alta.inc: Cognito SRP login, REST under /api/ with a
Token header, MQTT over wss for the pushy stuff) and the on-prem Alta
Control controller (same REST surface under its own /api/, self-signed
cert, local account auth instead of Cognito, its own mqtt broker at /mqtt).
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
import ssl
import string
import time
import urllib.parse
from collections.abc import Awaitable, Callable
from typing import Any, Protocol

import aiohttp

from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.aiohttp_client import async_create_clientsession, async_get_clientsession

from .const import (
    BASE_API_URL,
    CLIENT_ID,
    MQTT_BROKER,
    MQTT_PORT,
    USER_POOL_ID,
)

_LOGGER = logging.getLogger(__name__)

API_TIMEOUT = 30

# on-prem broker: devices only push stats when a viewer asks. each request
# buys LOCAL_STATS_DURATION seconds of one message per second per device.
LOCAL_MQTT_AUTHORIZER = "DeviceAuth-local"
LOCAL_MQTT_VERSION = "1411cce1"  # what the controller's web UI sends
LOCAL_MQTT_SUBPROTOCOL = "mqttv3.1"
LOCAL_MQTT_KEEPALIVE = 30  # the local broker drops the socket at 60s
LOCAL_STATS_REQUEST_INTERVAL = 60
LOCAL_STATS_DURATION = 5

_LZ4_FRAME_MAGIC = b"\x04\x22\x4d\x18"
_LZ4_MAX_SIZE = 1024 * 1024


class AltaAuthError(HomeAssistantError):
    """Bad credentials or an expired session we couldn't renew."""


class AltaTokenRejected(AltaAuthError):
    """The local controller answered 401 to an authed call: the session
    token is stale or revoked. Local client only (the cloud client handles
    staleness with its Cognito refresh-then-SRP dance). Kept narrow so the
    _api retry loop can tell "re-login and retry" apart from the 400/403
    bad-login and permission cases, which must never retry."""


class AltaConnectionError(HomeAssistantError):
    """Could not reach the controller."""


class AltaMFARequired(AltaAuthError):
    """Cognito paused the login for a second factor.

    Carries the challenge session (only the JSON-safe bits) and the challenge
    name so the config flow can finish the login with the user's code; the
    completion call is RespondToAuthChallenge, not another SRP round."""

    def __init__(self, message: str, challenge_name: str, mfa_tokens: dict[str, Any]) -> None:
        super().__init__(message)
        self.challenge_name = challenge_name
        self.mfa_tokens = mfa_tokens


class AltaClient(Protocol):
    """What the integration needs from a controller. Cloud impl below,
    local controller will implement the same thing."""

    async def async_login(self) -> None:
        """Authenticate, produce a token."""

    async def async_list_sites(self) -> list[dict[str, Any]]:
        """Sites this account can see."""

    async def async_fetch_site_data(self, site_id: str) -> dict[str, Any]:
        """The periodic poll payload for the slow stuff: site state,
        site list, ssids, filters. sites/stats is fetched separately
        (async_fetch_site_stats) on its own cadence."""

    async def async_fetch_site_stats(self, site_id: str) -> dict[str, Any]:
        """POST sites/stats: last 60s of live rows, on the coordinator's
        stats cadence - the one REST call worth polling separately."""
        ...

    async def async_set_ssid_enabled(self, ssid_id: str, enabled: bool) -> None:
        """Enable or disable an SSID."""

    async def async_set_port_poe(self, device_id: str, port_index: int, enabled: bool) -> None:
        """Enable or disable PoE on one switch port."""

    async def async_set_port_led_color(self, device_id: str, port_index: int, color: str | None) -> None:
        """Set the LED color of one switch port (None clears to default)."""

    async def async_install_firmware(self, device_id: str) -> None:
        """Kick off a firmware install on a device."""


def build_cloud_client(
    hass: HomeAssistant,
    email: str,
    password: str,
    refresh_token: str | None = None,
) -> AltaCloudClient:
    """Build the cloud controller client (manage.alta.inc)."""
    client = AltaCloudClient(hass, email, password)
    client.auth.set_refresh_token(refresh_token)
    return client


def build_local_client(
    hass: HomeAssistant,
    base_url: str,
    username: str,
    password: str,
) -> AltaLocalClient:
    """Build the on-prem controller client.

    `base_url` is whatever you put in the browser to reach the controller,
    with or without scheme, with or without trailing slash. We normalize
    to https://host:port and hang /api/ off it.
    """
    return AltaLocalClient(hass, _normalize_local_base_url(base_url), username, password)


def _normalize_local_base_url(base_url: str) -> str:
    """Accept bare host:port, http://, https://, trailing slashes; land on
    scheme://host[:port] with no trailing slash. Default scheme https since
    the controller serves https with a self-signed cert."""
    url = (base_url or "").strip().rstrip("/")
    if "://" not in url:
        url = f"https://{url}"
    return url


def _cognito_idp_call(target: str, body: dict[str, Any]) -> dict[str, Any]:
    """One raw JSON call to cognito-idp (urllib; no boto3 in our event loop).

    The vendor's app client has no secret, so both flows we use here
    (REFRESH_TOKEN_AUTH grant and RespondToAuthChallenge) need nothing but
    ClientId + body. Errors come back as HTTP 4xx with a JSON error name in
    the body; we surface that text so the caller's auth-error classification
    (NotAuthorized/expired wording) keeps working."""
    import urllib.error
    import urllib.request

    req = urllib.request.Request(
        f"https://cognito-idp.{USER_POOL_ID.split('_')[0]}.amazonaws.com/",
        data=json.dumps(body).encode(),
        headers={
            "Content-Type": "application/x-amz-json-1.1",
            "X-Amz-Target": f"AWSCognitoIdentityProviderService.{target}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as err:
        detail = err.read().decode("utf-8", "replace")[:200]
        raise RuntimeError(f"{target} failed: {detail}") from err


class _CognitoAuth:
    """Thin async wrapper around pycognito's SRP flow.

    pycognito is blocking (it does boto3 calls) so it runs in the executor.

    Token-rotation strategy:
    1. Try refresh-token renew first (cheap).
    2. If refresh fails with NotAuthorizedException (Cognito rotates refresh
       tokens every login), fall through to full SRP login with email+password,
       which returns a fresh refresh token + access token.
    3. After a refresh failure, set ``_refresh_token_disabled`` so subsequent
       renews skip straight to SRP (no 500ms latency tax per poll cycle).
    """

    def __init__(self, email: str, password: str, refresh_token: str | None = None) -> None:
        self._email = email
        self._password = password
        self._refresh_token = refresh_token
        self.id_token: str | None = None
        self.access_token: str | None = None
        self.new_refresh_token: str | None = None
        # Set True after NotAuthorizedException on refresh. Prevents
        # re-attempting the same broken refresh every poll.
        self._refresh_token_disabled = False
        # MFA state: challenge captured from the SRP attempt (as
        # AltaMFARequired) and handed back in once the flow has the code.
        self.mfa_session: dict[str, Any] | None = None
        self.mfa_challenge_name: str | None = None
        self.mfa_code: str | None = None

    def set_refresh_token(self, token: str | None) -> None:
        """Seed the persisted refresh token from a previous run. Only
        meaningful before the first renew attempt."""
        if token:
            self._refresh_token = token

    async def async_get_token(self, hass: HomeAssistant) -> str:
        """SRP login (or MFA answer, or refresh) and return the id token."""
        if self.mfa_session and self.mfa_code:
            # an armed challenge plus the user's code: the login finishes
            # with RespondToAuthChallenge, not another SRP round (Cognito
            # would just re-pause at the same challenge)
            try:
                return await hass.async_add_executor_job(self._complete_mfa)
            except AltaAuthError:
                raise
            except Exception as err:
                if self._is_auth_error(err):
                    # one attempt per armed session: a wrong or expired
                    # code needs a fresh SRP round to re-arm
                    self.mfa_session = None
                    raise AltaAuthError("mfa verification failed") from err
                raise AltaConnectionError(f"mfa verification failed: {err}") from err
        try:
            return await hass.async_add_executor_job(self._get_token)
        except Exception as err:
            if self._is_auth_error(err):
                raise AltaAuthError("authentication failed") from err
            raise AltaConnectionError(f"cognito login failed: {err}") from err

    def _get_token(self) -> str:
        from pycognito.aws_srp import AWSSRP  # imported here, it's heavy

        from pycognito.exceptions import (
            MFAChallengeException,
            SoftwareTokenMFAChallengeException,
            SMSMFAChallengeException,
        )

        srp = AWSSRP(
            username=self._email,
            password=self._password,
            pool_id=USER_POOL_ID,
            pool_region=USER_POOL_ID.split("_")[0],
            client_id=CLIENT_ID,
        )
        try:
            result = srp.authenticate_user()
        except (SoftwareTokenMFAChallengeException, SMSMFAChallengeException) as err:
            # Cognito paused at the second factor. Carry the challenge out of
            # the executor as AltaMFARequired (JSON-safe bits only) so the
            # config flow can ask for the code and finish the login.
            tokens: dict[str, Any] = {}
            if isinstance(err, MFAChallengeException):
                got = err.get_tokens()
                if isinstance(got, dict):
                    tokens = got
            challenge_name = (tokens or {}).get("ChallengeName") or (
                "SOFTWARE_TOKEN_MFA"
                if isinstance(err, SoftwareTokenMFAChallengeException)
                else "SMS_MFA"
            )
            mfa_tokens = {"Session": (tokens or {}).get("Session", "")}
            self.mfa_challenge = {"challenge_name": challenge_name, "session": mfa_tokens}
            raise AltaMFARequired("mfa required", challenge_name, mfa_tokens) from err

        auth = result.get("AuthenticationResult", {})
        self.id_token = auth.get("IdToken")
        self.access_token = auth.get("AccessToken")
        if auth.get("RefreshToken"):
            self._refresh_token = auth["RefreshToken"]
            self.new_refresh_token = auth["RefreshToken"]
        if not self.id_token:
            raise AltaAuthError("no id token in cognito response")
        # a fresh SRP grant is a new lease on the refresh chain: give the
        # refresh grant another chance after this, so one rotated-out
        # event doesn't chain into SRP-only renewals for the life of the
        # process
        self._refresh_token_disabled = False
        return self.id_token

    def arm_mfa(self, mfa_tokens: dict[str, Any], challenge_name: str) -> None:
        """Seed the challenge captured by a prior SRP attempt so the code
        answer can run as its own token grant."""
        self.mfa_session = mfa_tokens
        self.mfa_challenge_name = challenge_name

    async def async_login_with_mfa(self, hass: HomeAssistant, code: str) -> str:
        """Finish a login Cognito paused for a second factor."""
        self.mfa_code = (code or "").strip()
        if not self.mfa_code:
            raise AltaAuthError("empty mfa code")
        try:
            return await hass.async_add_executor_job(self._complete_mfa)
        except AltaAuthError:
            raise
        except Exception as err:
            if self._is_auth_error(err):
                # one attempt per armed session; a wrong or expired answer
                # requires a fresh SRP round to re-arm
                self.mfa_session = None
                raise AltaAuthError("mfa verification failed") from err
            raise AltaConnectionError(f"mfa verification failed: {err}") from err

    def _complete_mfa(self) -> str:
        """Answer the armed MFA challenge with the user's code (raw idp call,
        same idiom as the refresh grant above)."""
        challenge_name = self.mfa_challenge_name or "SOFTWARE_TOKEN_MFA"
        code_key = "SMS_MFA_CODE" if challenge_name == "SMS_MFA" else "SOFTWARE_TOKEN_MFA_CODE"
        body: dict[str, Any] = {
            "ChallengeName": challenge_name,
            "ClientId": CLIENT_ID,
            "Session": (self.mfa_session or {}).get("Session", ""),
            "ChallengeResponses": {
                "USERNAME": self._email,
                code_key: self.mfa_code,
            },
        }
        result = _cognito_idp_call("RespondToAuthChallenge", body)
        auth = result.get("AuthenticationResult") or {}
        id_token = auth.get("IdToken")
        if not id_token:
            # a 200 with no tokens means the session expired under us;
            # the wording keeps this in the auth-error family
            raise RuntimeError(
                "respond_to_auth_challenge failed: NotAuthorizedException: session expired"
            )
        self.id_token = id_token
        self.access_token = auth.get("AccessToken") or self.access_token
        rotated = auth.get("RefreshToken")
        if rotated:
            self._refresh_token = rotated
            self.new_refresh_token = rotated
        self._refresh_token_disabled = False
        self.mfa_session = None
        self.mfa_challenge_name = None
        self.mfa_code = None
        return self.id_token

    def _renew(self) -> str:
        """Refresh grant, keeping whatever Cognito hands back.

        pycognito's renew path was discarded here on purpose: the vendor's
        app client rotates one-time refresh tokens (every grant returns a
        NEW RefreshToken and kills the old one), and a renewal that throws
        the rotated token away chains straight into NotAuthorizedException
        an hour later - the hourly refresh-rejected + SRP pattern. This
        talks to cognito-idp directly and keeps the response's RefreshToken
        when one is issued, so the stored token always tracks the server.
        """
        result = _cognito_idp_call("InitiateAuth", {
            "AuthFlow": "REFRESH_TOKEN_AUTH",
            "ClientId": CLIENT_ID,
            "AuthParameters": {"REFRESH_TOKEN": self._refresh_token},
        })
        auth = result.get("AuthenticationResult") or {}
        id_token = auth.get("IdToken")
        if not id_token:
            # refresh silently disabled server-side: Cognito answers 200
            # with an empty ChallengeName rather than NotAuthorizedException
            raise RuntimeError("refresh grant returned no id token")
        self.id_token = id_token
        self.access_token = auth.get("AccessToken") or self.access_token
        rotated = auth.get("RefreshToken")
        if rotated and rotated != self._refresh_token:
            self._refresh_token = rotated
            self.new_refresh_token = rotated
        self._refresh_token_disabled = False
        return self.id_token

    async def async_renew(self, hass: HomeAssistant) -> str:
        """Renew access via the stored refresh token, or fall back to full SRP.

        Try refresh first; Cognito rotates the refresh token on every login,
        so a token minted for another login attempt elsewhere arrives here as
        NotAuthorizedException. Falling through to the full SRP login with
        email+password always works as long as the password is valid, and it
        gives us a fresh refresh token for next time.
        """
        # If a previous renew already proved refresh is broken, skip straight to SRP
        # (saves ~500ms per poll and avoids log spam).
        if self._refresh_token_disabled or not self._refresh_token:
            _LOGGER.debug(
                "alta_control: skipping refresh (disabled=%s, has_token=%s), using full SRP",
                self._refresh_token_disabled,
                bool(self._refresh_token),
            )
            return await self.async_get_token(hass)

        try:
            return await hass.async_add_executor_job(self._renew)
        except Exception as err:
            if self._is_auth_error(err):
                # Refresh token invalid/rotated. Disable future refresh attempts
                # and fall through to full SRP. The new SRP response will populate
                # a fresh refresh_token, which gets re-stored below.
                _LOGGER.warning(
                    "alta_control: refresh token rejected (%s); falling back to full SRP login",
                    err,
                )
                self._refresh_token_disabled = True
                return await self.async_get_token(hass)
            raise AltaConnectionError(f"token refresh failed: {err}") from err

    def async_renew_wrapper(self, hass: HomeAssistant) -> Callable[[], Awaitable[str]]:
        """Zero-arg callable the MQTT client can call to mint a fresh id token."""
        return lambda: self.async_renew(hass)

    @staticmethod
    def _is_auth_error(err: Exception) -> bool:
        name = type(err).__name__
        return name in (
            "WAFException",
            "ClientError",
        ) or "NotAuthorizedException" in str(err) or "expired" in str(err).lower()


class AltaCloudClient:
    """Cloud controller client: REST + MQTT, exactly what the dashboard does."""

    def __init__(self, hass: HomeAssistant, email: str, password: str,
                 refresh_token: str | None = None) -> None:
        self.hass = hass
        self._email = email
        self._auth = _CognitoAuth(email, password, refresh_token)
        self._token: str | None = None
        self._session: aiohttp.ClientSession | None = None
        # failure backoff: consecutive REST failures cool the client off
        # (5s, 30s, then 120s) so a struggling backend isn't pounded
        self._fail_streak: int = 0
        self._backoff_until: float = 0.0

    async def _honor_backoff(self) -> None:
        """Sleep out an unexpired cooling-off window from prior failures."""
        wait = self._backoff_until - time.monotonic()
        if wait > 0:
            _LOGGER.debug(
                "alta_control: backing off %.1fs before the next REST call",
                wait,
            )
            await asyncio.sleep(wait)

    def _record_rest_failure(self) -> None:
        """Extend the cooling-off window after a REST failure."""
        self._fail_streak += 1
        step = (5.0, 30.0, 120.0)[min(self._fail_streak - 1, 2)]
        self._backoff_until = time.monotonic() + step
        _LOGGER.warning(
            "alta_control: REST failure #%d - cooling off %.0fs before retrying",
            self._fail_streak, step,
        )

    def _record_rest_success(self) -> None:
        """A successful call clears the failure streak and the window."""
        self._fail_streak = 0
        self._backoff_until = 0.0

    # -- auth --

    async def async_login(self) -> None:
        """Token first: try the refresh grant (which falls back to a full
        SRP login by itself), so a restart/entry reload does not rotate a
        perfectly good refresh token with a fresh login."""
        self._token = await self._auth.async_renew(self.hass)

    async def async_login_with_mfa(
        self, code: str, mfa_tokens: dict[str, Any], challenge_name: str
    ) -> None:
        """Finish a login that Cognito paused for a second factor.

        The challenge session comes off the AltaMFARequired raised by the
        first attempt; the flow asks for the code and completes here."""
        self._auth.arm_mfa(mfa_tokens, challenge_name)
        self._token = await self._auth.async_login_with_mfa(self.hass, code)

    @property
    def token(self) -> str | None:
        return self._token

    @property
    def new_refresh_token(self) -> str | None:
        """Latest refresh token minted by the SRP fallback, if any."""
        return self._auth.new_refresh_token

    @property
    def auth(self) -> _CognitoAuth:
        return self._auth

    async def _ensure_token(self) -> str:
        if self._token is None:
            await self.async_login()
        return self._token

    # -- REST --

    def _session_or_new(self) -> aiohttp.ClientSession:
        if self._session is None:
            self._session = async_get_clientsession(self.hass)
        return self._session

    async def _api(self, method: str, path: str, **kwargs: Any) -> Any:
        """One authenticated REST call, retrying once on a stale token.

        Failures cool the client off (5s / 30s / 120s per consecutive
        failure) so a struggling cloud backend is not hammered while
        retries chase it; a successful response resets the streak."""
        await self._honor_backoff()
        token = await self._ensure_token()
        url = f"{BASE_API_URL}{path}"
        headers = {"Token": token}
        kwargs.pop("headers", None)

        for attempt in (1, 2):
            try:
                async with asyncio.timeout(API_TIMEOUT):
                    resp = await self._session_or_new().request(
                        method, url, headers=headers, **kwargs
                    )
            except (TimeoutError, aiohttp.ClientError) as err:
                self._record_rest_failure()
                raise AltaConnectionError(f"{method} {path} failed: {err}") from err

            if resp.status in (400, 401) and attempt == 1:
                # Token rejected. async_renew() tries the stored refresh token first and
                # falls through to full SRP login when Cognito rejects it,
                # so this recovers as long as the password is valid.
                _LOGGER.debug("got %s from %s, renewing token (refresh-then-SRP)", resp.status, path)
                self._token = await self._auth.async_renew(self.hass)
                headers = {"Token": self._token}
                continue

            if resp.status in (400, 401):
                body = await resp.text()
                self._record_rest_failure()
                raise AltaAuthError(
                    f"{method} {path} returned {resp.status} after refresh: {body[:160]}"
                )
            if resp.status == 204:
                self._record_rest_success()
                return None
            body = await resp.text()
            if resp.status >= 300:
                self._record_rest_failure()
                raise AltaConnectionError(f"{method} {path} returned {resp.status}: {body[:160]}")

            self._record_rest_success()
            if not body:
                return {}
            try:
                return json.loads(body)
            except ValueError:
                _LOGGER.warning("%s %s returned non-json body, ignoring", method, path)
                return {}

        self._record_rest_failure()
        raise AltaConnectionError(f"{method} {path}: unreachable")

    # -- reads the coordinator uses --

    async def async_list_sites(self) -> list[dict[str, Any]]:
        """List sites for the account."""
        data = await self._api("GET", "sites/list")
        if isinstance(data, list):
            return data
        return data.get("sites", []) if isinstance(data, dict) else []

    async def async_fetch_site_stats(self, site_id: str) -> dict[str, Any]:
        """POST /sites/stats: last 60s of per-device stats.

        This is the only REST surface that carries *live* client rows
        (mac + ip + ssid/port + which device they hang off). /site/state's
        clients array is config/policy rows, not presence.
        """
        stop = int(time.time())
        try:
            data = await self._api(
                "POST",
                "sites/stats",
                json={"siteid": site_id, "period": "seconds", "stop": stop, "start": stop - 60},
            )
        except AltaConnectionError as err:
            # stats is best effort; an outage here shouldn't fail the poll
            _LOGGER.debug("sites/stats unavailable: %s", err)
            return {}
        return data if isinstance(data, dict) else {}

    async def async_fetch_site_data(self, site_id: str) -> dict[str, Any]:
        """Poll the four slow REST reads in one shaped dict.

        sites/stats is deliberately NOT in here: it is the one
        time-sensitive read, and the coordinator polls it on its own
        cadence via async_fetch_site_stats().
        """
        state_task = asyncio.create_task(self._api("GET", f"site/state?id={site_id}"))
        sites_task = asyncio.create_task(self.async_list_sites())
        ssid_task = asyncio.create_task(self._api("GET", "wifi/ssid/list"))
        filter_task = asyncio.create_task(self._api("GET", "filter", params={"siteid": site_id}))

        state = await state_task
        sites = await sites_task
        all_ssids = await ssid_task
        filter_settings = await filter_task

        state = state if isinstance(state, dict) else {}

        site_name = next(
            (s.get("name", site_id) for s in sites if s.get("id") == site_id), site_id
        )

        # ssid/list returns {"ssids": [...], "templates": [...]} — iterate
        # the inner list (the raw response is a dict, a bare list would have
        # been iterated directly by the old code and worked by accident)
        raw_ssids = all_ssids.get("ssids") if isinstance(all_ssids, dict) else all_ssids
        ssids = [
            ssid
            for ssid in (raw_ssids if isinstance(raw_ssids, list) else [])
            if site_id in (ssid.get("sites") or [])
        ]

        devices = [d for d in state.get("devices", []) if isinstance(d, dict)]

        # Diagnostic: log a sample device dict once per poll so future
        # regressions surface visibly. The Alta cloud /site/state devices
        # list does not include a literal `uptime` field — uptime has to
        # be inferred from connectedTime/lastConnectedTime, whose meaning
        # shifts across firmware releases.
        if devices:
            sample = devices[0]
            _LOGGER.debug(
                "alta_control sample device uptime_keys=%s",
                {
                    k: sample.get(k)
                    for k in (
                        "uptime",
                        "connectedTime",
                        "lastConnectedTime",
                        "lastLink",
                        "pauseUntil",
                    )
                },
            )

        # Clients/devices currently carrying an FPN / AltaConnect VPN
        # service - this is the "Connected VPN Devices" surface. GET
        # /vpn-groups is retired (answers 400 Unsupported route), so
        # /site/state is the source: a device or client lists its VPN
        # service under services.vpn.
        vpns = [
            {
                "id": obj.get("id") or obj.get("mac"),
                "name": obj.get("name") or obj.get("hostname"),
                "mode": vpn.get("mode"),
                "ip": vpn.get("ip"),
            }
            for obj in devices
            + [c for c in (state.get("clients") or []) if isinstance(c, dict)]
            for vpn in (obj.get("services") or {}).get("vpn") or []
            if isinstance(vpn, dict)
        ]

        return {
            "site_id": site_id,
            "site_name": site_name,
            "devices": devices,
            # clients start empty, the mqtt feed owns presence. the tracker
            # platform persists known clients across restarts via the entry.
            "clients": state.get("clients", []) or [],
            "state": state,
            "ssids": ssids,
            "vpns": vpns,
            "site_config": state.get("site", {}) or {},
            "filter_settings": filter_settings if isinstance(filter_settings, dict) else {},
        }

    # -- writes the entities use --

    async def async_set_ssid_enabled(self, ssid_id: str, enabled: bool) -> None:
        """POST /wifi/ssid with the enabled flag."""
        await self._api("POST", "wifi/ssid", json={"config": {"id": ssid_id, "enabled": enabled}})

    async def async_set_port_poe(self, device_id: str, port_index: int, enabled: bool) -> None:
        """POST /device/edit flipping poe on one port. poe is a string here,
        that's what the API wants."""
        await self._api(
            "POST",
            "device/edit",
            json={
                "id": device_id,
                "portsCfg": {"ports": {str(port_index): {"poe": "on" if enabled else "off"}}},
            },
        )

    async def async_install_firmware(self, device_id: str) -> None:
        """POST /device/update, same endpoint the dashboard's update button hits."""
        await self._api("POST", "device/update", json={"mid": device_id, "now": True})

    async def async_set_port_led_color(self, device_id: str, port_index: int, color: str | None) -> None:
        """Set the LED color of ONE switch port.

        Alta models map each port to a color whose definition (vlan,
        firewall, QoS, speed) lives site-wide; assigning the color here
        restyles that port's LEDs to match. `None`/null clears to default.
        """
        value = color or None
        await self._api(
            "POST",
            "device/edit",
            json={
                "id": device_id,
                "portsCfg": {"ports": {str(port_index): {"color": value}}},
            },
        )

    # -- MQTT --

    async def async_start_mqtt(
        self,
        site_id: str,
        on_message: Callable[[str, dict | None], None],
    ) -> AltaMQTTClient:
        """Start the push connection and return it (caller keeps ownership)."""
        token = await self._ensure_token()
        mqtt = AltaMQTTClient(
            site_id,
            token,
            on_message,
            token_renew=self._auth.async_renew_wrapper(self.hass),
        )
        await mqtt.async_start(self.hass)
        return mqtt


def _strip_token_from_local_error(err: Exception, token: str | None) -> str:
    """The controller can echo the token back in an error body. It's a
    local-lifetime token but no reason to paste it into a log anyway."""
    text = str(err)
    if token:
        text = text.replace(token, "<redacted>")
    return text


class AltaLocalClient:
    """On-prem Alta Control controller client.

    The controller exposes the same /api/ surface as the cloud one, with
    three differences: you give it a base URL, it answers over https with
    a self-signed cert (so we hold our own session with ssl_verify off,
    never the shared HA session), and auth is the local account the
    controller created at setup. You log in with username + password, it
    hands back a token, same Token header from there. The box runs its
    own mqtt broker, and it is the only source of live client data: here
    sites/stats answers {} and site/state client rows are config only.
    """

    def __init__(
        self,
        hass: HomeAssistant,
        base_url: str,
        username: str,
        password: str,
    ) -> None:
        self.hass = hass
        self._base_url = base_url.rstrip("/")
        self._username = username
        self._password = password
        self._token: str | None = None
        self._session: aiohttp.ClientSession | None = None
        # opaque device mids from the last poll, the addresses for stats requests
        self._device_mids: list[str] = []

    # -- auth --

    async def async_login(self) -> None:
        """POST /api/account/login with the local account, keep the token."""
        body = await self._raw_api(
            "POST", "account/login", json={"email": self._username, "password": self._password}
        )
        if not isinstance(body, dict):
            raise AltaAuthError("local controller login returned no usable body")
        token = body.get("token") or body.get("id") or body.get("access_token")
        if not token:
            raise AltaAuthError("local controller login returned no token")
        self._token = token

    @property
    def token(self) -> str | None:
        return self._token

    async def _ensure_token(self) -> str:
        if self._token is None:
            await self.async_login()
        return self._token

    # -- REST --

    def _session_or_new(self) -> aiohttp.ClientSession:
        """The self-signed cert means we can't use the shared HA session;
        hold one per client instead, with cert verification off."""
        if self._session is None:
            self._session = async_create_clientsession(
                self.hass,
                verify_ssl=False,
            )
        return self._session

    async def async_close(self) -> None:
        """Drop our private session."""
        if self._session is not None:
            await self._session.close()
            self._session = None

    async def _raw_api(self, method: str, path: str, **kwargs: Any) -> Any:
        """One HTTP call against the controller, auth errors mapped.
        Shared by async_login (no token yet) and _api (with token)."""
        url = f"{self._base_url}/api/{path}"
        try:
            async with asyncio.timeout(API_TIMEOUT):
                resp = await self._session_or_new().request(method, url, **kwargs)
        except (TimeoutError, aiohttp.ClientError, OSError) as err:
            # OSError: bare socket errors when the box is unreachable
            raise AltaConnectionError(
                f"{method} {path} failed: {_strip_token_from_local_error(err, self._token)}"
            ) from err

        if resp.status == 401:
            # 401 to an authed call means the long-lived token was revoked
            # or replaced; to the login request itself it means bad
            # credentials. _api retries the former exactly once; nothing
            # retries the login path.
            raise AltaTokenRejected(f"local controller returned 401 for {path}")
        if resp.status in (400, 403):
            # the controller answers 400 on a bad login and 403 when the
            # account isn't allowed to do the thing; both are auth-shaped
            # but neither is recoverable by re-logging in, so they stay
            # plain AltaAuthError (never retried)
            raise AltaAuthError(f"local controller refused {path} ({resp.status})")
        if resp.status == 204:
            return {}
        if resp.status >= 300:
            raise AltaConnectionError(f"{method} {path} returned {resp.status}")

        body = await resp.text()
        if not body:
            return {}
        try:
            return json.loads(body)
        except ValueError:
            _LOGGER.warning("local controller %s returned non-json body, ignoring", path)
            return {}

    async def _api(self, method: str, path: str, **kwargs: Any) -> Any:
        """One authenticated REST call, re-logging in once on a stale token.

        The controller's tokens are long-lived but revocable (password
        changed / token rotated elsewhere). _raw_api marks that 401 case
        as AltaTokenRejected; 400/403 stay plain AltaAuthError so a bad
        login or a permissions problem never retries. The login request
        itself never retried: it rides _raw_api directly, not _api.
        A second 401 after the retry propagates."""
        had_token = self._token is not None
        token = await self._ensure_token()
        headers = {"Token": token}
        kwargs.pop("headers", None)

        try:
            return await self._raw_api(method, path, headers=headers, **kwargs)
        except AltaTokenRejected:
            if not had_token:
                # no token before this call: _ensure_token just logged in
                # with the saved credentials and the controller still said
                # 401 — bad credentials, not a stale token
                raise
            _LOGGER.info(
                "local controller rejected the token for %s; re-logging in and retrying once",
                path,
            )
            self._token = None
            await self.async_login()
            headers = {"Token": self._token}
            return await self._raw_api(method, path, headers=headers, **kwargs)

    # -- reads the coordinator uses --
    # (same surface as the cloud client; only the ssid filter differs,
    # the local controller already scopes its list to the box)

    async def async_list_sites(self) -> list[dict[str, Any]]:
        """List sites on the controller."""
        data = await self._api("GET", "sites/list")
        if isinstance(data, list):
            return data
        return data.get("sites", []) if isinstance(data, dict) else []

    async def async_fetch_site_stats(self, site_id: str) -> dict[str, Any]:
        """POST /sites/stats on the local controller (same shape as cloud)."""
        import time as _time

        stop = int(_time.time())
        try:
            data = await self._api(
                "POST",
                "sites/stats",
                json={"siteid": site_id, "period": "seconds", "stop": stop, "start": stop - 60},
            )
        except AltaConnectionError as err:
            _LOGGER.debug("sites/stats unavailable: %s", err)
            return {}
        return data if isinstance(data, dict) else {}

    async def async_fetch_site_data(self, site_id: str) -> dict[str, Any]:
        """Poll the four slow REST reads in one shaped dict.

        sites/stats is deliberately NOT in here: it is the one
        time-sensitive read, and the coordinator polls it on its own
        cadence via async_fetch_site_stats().
        """
        state_task = asyncio.create_task(self._api("GET", f"site/state?id={site_id}"))
        sites_task = asyncio.create_task(self.async_list_sites())
        ssid_task = asyncio.create_task(self._api("GET", "wifi/ssid/list"))
        filter_task = asyncio.create_task(self._api("GET", "filter", params={"siteid": site_id}))

        state = await state_task
        sites = await sites_task
        all_ssids = await ssid_task
        filter_settings = await filter_task

        state = state if isinstance(state, dict) else {}

        site_name = next(
            (s.get("name", site_id) for s in sites if s.get("id") == site_id), site_id
        )

        # the local controller scopes the ssid list to itself, but the
        # filter costs nothing and keeps cloud/local behavior identical
        raw_ssids = all_ssids.get("ssids") if isinstance(all_ssids, dict) else all_ssids
        ssids = [
            ssid
            for ssid in (raw_ssids if isinstance(raw_ssids, list) else [])
            if site_id in (ssid.get("sites") or [])
        ]

        devices = [d for d in state.get("devices", []) if isinstance(d, dict)]

        # Diagnostic: log a sample device dict once per poll so future
        # regressions surface visibly. The Alta cloud /site/state devices
        # list does not include a literal `uptime` field — uptime has to
        # be inferred from connectedTime/lastConnectedTime, whose meaning
        # shifts across firmware releases.
        if devices:
            sample = devices[0]
            _LOGGER.debug(
                "alta_control sample device uptime_keys=%s",
                {
                    k: sample.get(k)
                    for k in (
                        "uptime",
                        "connectedTime",
                        "lastConnectedTime",
                        "lastLink",
                        "pauseUntil",
                    )
                },
            )

        self._device_mids = [str(d["mid"]) for d in devices if d.get("mid")]

        return {
            "site_id": site_id,
            "site_name": site_name,
            "devices": devices,
            # config rows only; ip/signal/parent arrive over mqtt
            "clients": state.get("clients", []) or [],
            "state": state,
            "ssids": ssids,
            "site_config": state.get("site", {}) or {},
            "filter_settings": filter_settings if isinstance(filter_settings, dict) else {},
        }

    # -- writes the entities use --

    async def async_set_ssid_enabled(self, ssid_id: str, enabled: bool) -> None:
        """POST /wifi/ssid with the enabled flag."""
        await self._api("POST", "wifi/ssid", json={"config": {"id": ssid_id, "enabled": enabled}})

    async def async_set_port_poe(self, device_id: str, port_index: int, enabled: bool) -> None:
        """POST /device/edit flipping poe on one port. poe is a string here,
        that's what the API wants."""
        await self._api(
            "POST",
            "device/edit",
            json={
                "id": device_id,
                "portsCfg": {"ports": {str(port_index): {"poe": "on" if enabled else "off"}}},
            },
        )

    async def async_install_firmware(self, device_id: str) -> None:
        """POST /device/update, same endpoint the dashboard's update button hits."""
        await self._api("POST", "device/update", json={"mid": device_id, "now": True})

    async def async_set_port_led_color(self, device_id: str, port_index: int, color: str | None) -> None:
        """Set the LED color of ONE switch port on a local controller.

        Same /device/edit portsCfg shape as the cloud client; local
        controllers speak the same device API.
        """
        value = color or None
        await self._api(
            "POST",
            "device/edit",
            json={
                "id": device_id,
                "portsCfg": {"ports": {str(port_index): {"color": value}}},
            },
        )

    # -- push --

    async def async_start_mqtt(
        self,
        site_id: str,
        on_message: Callable[[str, dict | None], None],
    ) -> AltaMQTTClient:
        """Connect to the controller's own broker (same cert caveat as REST)."""
        token = await self._ensure_token()
        url = urllib.parse.urlsplit(self._base_url)
        secure = url.scheme == "https"
        mqtt = AltaMQTTClient(
            site_id,
            token,
            on_message,
            token_renew=self._async_new_token,
            host=url.hostname,
            port=url.port or (443 if secure else 80),
            path=f"{url.path}/mqtt",
            tls=secure,
            tls_verify=False,
            authorizer=LOCAL_MQTT_AUTHORIZER,
            version=LOCAL_MQTT_VERSION,
            subprotocol=LOCAL_MQTT_SUBPROTOCOL,
            keepalive=LOCAL_MQTT_KEEPALIVE,
            extra_topics=(f"site/{site_id}", f"stat/{site_id}/#", f"rx/{site_id}/#"),
            stats_targets=lambda: self._device_mids,
            # the firmware publish is only proven against the cloud;
            # on-prem installs stay on REST device/update
            publishes_firmware=False,
        )
        await mqtt.async_start(self.hass)
        return mqtt

    async def _async_new_token(self) -> str:
        """Fresh login, for when the broker refuses the current token."""
        await self.async_login()
        return self._token


def _unverified_ssl_context() -> ssl.SSLContext:
    """For the on-prem controller's self-signed cert."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _random_client_id() -> str:
    """21 random chars, close enough to what the dashboard generates."""
    return "".join(random.choices(string.ascii_letters + string.digits, k=21))


class AltaMQTTClient:
    """MQTT over websockets to the cloud or on-prem broker, for device push.

    Auth is via the token in the websocket URL (a custom authorizer), not
    the mqtt username/password. Messages are json, optionally ^-prefixed,
    or $-prefixed lz4 (blocks from the cloud, frames from on-prem). The
    keyword defaults are the cloud broker's.

    Reconnect/auth behavior (probed against the live broker Oct 2026):
    - The authorizer accepts the Cognito *id* token (rc=0) and rejects the
      access token (rc=5).
    - AWS closes idle WebSockets after ~60s and paho auto-reconnects with
      the path built at connect time. Id tokens expire after 1h, so every
      reconnect after that is refused with rc=5 until we mint a fresh id
      token and rebuild the websocket path. On rc=5 we trigger exactly
      that via the `token_renew` callback and reconnect.
    """

    def __init__(
        self,
        site_id: str,
        token: str,
        on_message: Callable[[str, dict | None], None],
        token_renew: Callable[[], Awaitable[str]] | None = None,
        *,
        host: str = MQTT_BROKER,
        port: int = MQTT_PORT,
        path: str = "/mqtt",
        tls: bool = True,
        tls_verify: bool = True,
        authorizer: str = "DeviceAuth-prod",
        version: str = "1.0",
        subprotocol: str | None = None,
        keepalive: int = 60,
        extra_topics: tuple[str, ...] = (),
        stats_targets: Callable[[], list[str]] | None = None,
        publishes_firmware: bool = True,
    ) -> None:
        self.site_id = site_id
        self._host = host
        self._port = port
        self._path = path
        self._tls = tls
        self._tls_verify = tls_verify
        self._authorizer = authorizer
        self._version = version
        self._subprotocol = subprotocol
        self._keepalive = keepalive
        self._extra_topics = extra_topics
        self._stats_targets = stats_targets
        self._stats_task: asyncio.Task | None = None
        self.publishes_firmware = publishes_firmware
        self._token = token
        self._on_message_cb = on_message
        self._token_renew = token_renew
        self.client_id = _random_client_id()
        self._client = None
        self._connected = False
        self._loop: asyncio.AbstractEventLoop | None = None
        self._seq = 0
        # guards against hammering Cognito when a renewal isn't the fix
        self._last_renew_ts: float = 0.0

    def _build_path(self) -> str:
        token = urllib.parse.quote(self._token, safe="")
        self._seq += 1
        return (
            f"{self._path}"
            f"?x-amz-customauthorizer-name={self._authorizer}"
            f"&token={token}"
            f"&site={self.site_id}"
            f"&fe=web"
            f"&version={self._version}"
            f"&ts={int(time.time() * 1000)}"
            f"&seq={self._seq}"
        )

    def _set_ws_options(self, client) -> None:
        """(Re)build the websocket path, keeping the subprotocol override."""
        options: dict[str, Any] = {"path": self._build_path()}
        if self._subprotocol:
            # paho's own header is spelled exactly this way; any other
            # casing would send both
            options["headers"] = {"Sec-Websocket-Protocol": self._subprotocol}
        client.ws_set_options(**options)

    async def async_start(self, hass: HomeAssistant) -> None:
        """Connect and subscribe. Best effort: mqtt problems shouldn't take
        the whole integration down, the REST poll still works."""
        try:
            import paho.mqtt.client as mqtt_module
        except ImportError:  # pragma: no cover - manifest pins paho-mqtt
            _LOGGER.error("paho-mqtt not available, no push updates")
            return

        self._loop = asyncio.get_running_loop()
        client = mqtt_module.Client(
            client_id=self.client_id,
            transport="websockets",
        )
        # placeholder username, real auth rides in the url. copied from the
        # dashboard, don't ask.
        client.username_pw_set("unilever", None)
        client.on_connect = self._on_connect
        client.on_disconnect = self._on_disconnect
        client.on_message = self._on_message
        self._set_ws_options(client)
        # paho's tls_set() loads the OS default CA bundle synchronously
        # (ssl.load_default_certs) and would block the event loop for the
        # full duration. Do it in the executor instead.
        if self._tls and self._tls_verify:
            await hass.async_add_executor_job(client.tls_set)
        elif self._tls:
            client.tls_set_context(
                await hass.async_add_executor_job(_unverified_ssl_context)
            )
        self._client = client

        try:
            await hass.async_add_executor_job(
                client.connect, self._host, self._port, self._keepalive
            )
            client.loop_start()
        except Exception as err:  # noqa: BLE001 - push is best effort
            _LOGGER.warning("mqtt connect failed, continuing without push: %s", err)

        if self._stats_targets is not None:
            self._stats_task = hass.async_create_background_task(
                self._async_stats_loop(), "alta_control stats requests"
            )

    async def _async_stats_loop(self) -> None:
        """Keep asking the devices for stats; they go quiet otherwise."""
        while True:
            await asyncio.sleep(LOCAL_STATS_REQUEST_INTERVAL)
            self.request_stats()

    def request_stats(self) -> None:
        """Ask each device for a short burst of stats, as the web UI does."""
        if self._stats_targets is None or not self.connected:
            return
        for mid in self._stats_targets():
            self._client.publish(
                f"site/{self.site_id}/{mid}",
                f'^{{"stats":{LOCAL_STATS_DURATION}}}',
            )

    async def async_stop(self) -> None:
        """Disconnect cleanly."""
        if self._stats_task is not None:
            self._stats_task.cancel()
            self._stats_task = None
        if self._client is None:
            return
        try:
            self._client.loop_stop()
            self._client.disconnect()
        except Exception:  # noqa: BLE001
            pass
        self._client = None
        self._connected = False

    async def async_update_token(self, token: str) -> None:
        """Swap in a fresh token and reconnect. paho websockets read the path
        at connect time so a reconnect picks it up."""
        self._token = token
        if self._client is not None:
            self._set_ws_options(self._client)
            self._client.reconnect()

    async def async_nudge_reconnect(self) -> None:
        """Force a reconnect with the current token; rate-limited.

        For the pathological broker state where paho still claims connected
        but nothing has arrived for MQTT_STALE_SECS: rebuild the websocket
        path (fresh ts/seq) and re-subscribe on connect.

        The cycle is a hard one, not client.reconnect(): while paho still
        believes it is connected (a half-open websocket the broker stopped
        serving), reconnect() is a documented no-op and the session stays
        wedged - which is exactly the state the watchdog exists for.
        disconnect() flips the client into its disconnected state, so the
        executor-run connect() below actually dials again.
        """
        if self._client is None:
            return
        now = time.monotonic()
        if now - self._last_renew_ts < 120:
            _LOGGER.debug("mqtt nudge rate-limited; last renewal recent")
            return
        self._last_renew_ts = now
        _LOGGER.warning("alta_control mqtt: broker silent, forcing reconnect")
        client = self._client
        try:
            self._set_ws_options(client)
            client.disconnect()
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(
                None,
                lambda: client.connect(self._host, self._port, self._keepalive),
            )
        except Exception as err:  # noqa: BLE001 - push is best effort
            _LOGGER.warning("mqtt force-reconnect failed: %s", err)

    def _on_connect(self, client, userdata, flags, rc, properties=None) -> None:
        if rc == 0:
            _LOGGER.info("mqtt connected")
            self._connected = True
            # broker rejects bare '#' but allows scoped ones under our own topics
            for topic in (
                f"viewer/{self.client_id}",
                f"site/{self.site_id}/{self.client_id}",
                f"site/{self.site_id}/{self.client_id}/#",
                *self._extra_topics,
            ):
                client.subscribe(topic)
            self.request_stats()
        elif rc == 5 and self._token_renew is not None:
            # id token expired; mint a fresh one and reconnect with a
            # rebuilt websocket path. Rate-limited to one renewal/60s so a
            # non-token problem can't turn into a Cognito hammer.
            if time.monotonic() - self._last_renew_ts < 60:
                _LOGGER.debug("mqtt rc=5 but renewed <60s ago; waiting for next retry")
                return
            self._last_renew_ts = time.monotonic()
            _LOGGER.info("mqtt rc=5 (stale id token): renewing and reconnecting")
            if self._loop is not None:
                self._loop.call_soon_threadsafe(self._schedule_renew)
        else:
            _LOGGER.warning("mqtt connect refused, rc=%s", rc)

    def _schedule_renew(self) -> None:
        """Runs on the HA event loop (from paho's thread)."""
        self.hass_loop_task = asyncio.get_running_loop().create_task(
            self._async_renew_and_reconnect()
        )

    async def _async_renew_and_reconnect(self) -> None:
        if self._token_renew is None:
            return
        try:
            token = await self._token_renew()
        except Exception as err:  # noqa: BLE001 - push is best effort
            _LOGGER.warning("mqtt token renew failed (%s); paho will retry", err)
            return
        if token:
            await self.async_update_token(token)

    def _on_disconnect(self, client, userdata, rc, properties=None) -> None:
        self._connected = False
        if rc != 0:
            _LOGGER.debug("mqtt dropped (rc=%s), paho will retry", rc)

    def _on_message(self, client, userdata, msg) -> None:
        """Parse a message and hand it to the callback (called from the paho
        thread). Handles the ^ command prefix and $ lz4 prefix."""
        payload = None
        data = msg.payload

        if data.startswith(b"^"):
            data = data[1:]
        if not data:
            return

        try:
            if data[0] == 0x24:  # lz4, common for stats payloads
                data = _lz4_decompress(data[1:])
            payload = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, ImportError):
            # chunked (%), binary frames, and lz4-compressed stats all
            # exist but we don't need them for presence. skip quietly.
            return

        if isinstance(payload, dict) and self._loop:
            self._loop.call_soon_threadsafe(self._on_message_cb, msg.topic, payload)

    @property
    def connected(self) -> bool:
        return bool(self._client and self._connected)

    def publish(self, topic: str, payload: dict) -> None:
        """Synchronous publish from the paho thread context.

        Messages to the device side use a leading `^` to mark the body as
        json (the same encoding the web client sends). The broker accepts
        both string and json bodies; json-as-string is the documented
        shape for upgrade/control pushes. No QoS specified -> broker default.
        """
        if not self._client or not self._connected:
            raise RuntimeError("mqtt not connected")
        body = "^" + json.dumps(payload, separators=(",", ":"))
        info = self._client.publish(topic, body)
        # `info` is a paho MQTTMessageInfo. We don't block on wait_for_publish
        # because the caller (the install button) is in the HA event loop.
        # If paho returned a synchronous error code, surface it now.
        if info.rc != 0:
            raise RuntimeError(f"mqtt publish rc={info.rc}")
def _lz4_expand_block(data: bytes, pos: int, out: bytearray, cap: int) -> int:
    """Expand one raw lz4 block starting at ``data[pos:`` into ``out``.

    Pure python, byte-wise overlap copies so a 1-byte offset repeats
    cleanly, and offsets may reach INTO ``out`` (linked frames lean on
    the previous block's history). Returns the position after the final
    sequence. Raises ValueError on junk or past ``cap``."""
    end = len(data)
    while pos < end:
        token = data[pos]
        pos += 1
        # literal length: 4-bit value, 15 means more 0xFF bytes follow
        lit_len = token >> 4
        if lit_len == 15:
            while True:
                if pos >= end:
                    raise ValueError("truncated lz4 literal length")
                extra = data[pos]
                pos += 1
                lit_len += extra
                if extra != 0xFF:
                    break
        if pos + lit_len > end:
            raise ValueError("truncated lz4 literals")
        for byte in data[pos:pos + lit_len]:
            out.append(byte)
        pos += lit_len
        if len(out) > cap:
            raise ValueError("lz4 output exceeds cap")
        if pos >= end:
            # last sequence of the block: literals only
            break
        # match: 2-byte little-endian offset, nonzero, within history
        if pos + 2 > end:
            raise ValueError("truncated lz4 match offset")
        offset = data[pos] | (data[pos + 1] << 8)
        pos += 2
        if offset == 0 or offset > len(out):
            raise ValueError("bad lz4 match offset")
        match_len = (token & 0x0F) + 4
        if token & 0x0F == 15:
            while True:
                if pos >= end:
                    raise ValueError("truncated lz4 match length")
                extra = data[pos]
                pos += 1
                match_len += extra
                if extra != 0xFF:
                    break
        start = len(out) - offset
        for _ in range(match_len):
            out.append(out[start])
            start += 1
        if len(out) > cap:
            raise ValueError("lz4 output exceeds cap")
    return pos


def _lz4_frame_expand(data: bytes, cap: int = _LZ4_MAX_SIZE) -> bytes:
    """Expand one lz4 frame (magic 0x184D2204), pure python.

    Blocks may be linked (matches reaching into previous blocks) - very
    common on real payloads - so a single running output holds history.
    Handles compressed and stored blocks, skipped block/content
    checksums (not verified - corruption surfaces as a bad decode),
    optional content size and dictionary id, and skippable frames.
    Raises ValueError on anything else."""
    # skippable frames (magic 0x184D2A50..5F): hop them, keep scanning
    while len(data) >= 4 and data[0] == 0x50 and data[1] == 0x2A and data[2] == 0x4D and 0x18 <= data[3] <= 0x18 + 15:
        # skippable header: magic (4) + declared payload size (4)
        size = int.from_bytes(data[4:8], "little")
        if 8 + size > len(data):
            raise ValueError("skippable frame larger than the message")
        data = data[8 + size:]
        if not data.startswith(_LZ4_FRAME_MAGIC):
            raise ValueError("skippable frame present, no data frame after it")
        data = data[4:]
    if data.startswith(_LZ4_FRAME_MAGIC):
        data = data[4:]
    else:
        raise ValueError("not an lz4 frame")
    if len(data) < 3:
        raise ValueError("truncated lz4 frame header")
    flg = data[0]
    if flg >> 6 != 0b01:
        raise ValueError("unsupported lz4 frame version")
    block_checksum = bool(flg & 0x10)
    content_size = bool(flg & 0x08)
    dict_id = bool(flg & 0x02)
    data = data[2:]  # BD byte: we ignore the declared max block size
    if content_size:
        if len(data) < 8:
            raise ValueError("truncated lz4 frame header")
        data = data[8:]
    if dict_id:
        if len(data) < 4:
            raise ValueError("truncated lz4 frame header")
        data = data[4:]
    if len(data) < 1:
        raise ValueError("truncated lz4 frame header")
    data = data[1:]  # header checksum (not verified)
    out = bytearray()
    while True:
        if len(data) < 4:
            raise ValueError("truncated lz4 frame block")
        blk = int.from_bytes(data[:4], "little")
        data = data[4:]
        if blk == 0:
            break  # end mark; a content checksum may follow - ignore it
        if blk & 0x8000_0000:
            raw_end = blk ^ 0x8000_0000
            if raw_end > len(data):
                raise ValueError("truncated lz4 stored block")
            out += data[:raw_end]
            data = data[raw_end:]
        else:
            if blk > len(data):
                raise ValueError("truncated lz4 block")
            _lz4_expand_block(data[:blk], 0, out, cap)
            data = data[blk:]
        if len(out) > cap:
            raise ValueError("lz4 output exceeds cap")
        if block_checksum:
            data = data[4:]
    return bytes(out)

def _lz4_decompress(data: bytes, allow_c: bool = True) -> bytes:
    """Inflate an lz4 frame (on-prem) or raw block (cloud), size-capped.

    Uses the C lz4 package when it is importable; otherwise a built-in
    pure-python decoder takes over, so alpine/musl installs - where lz4
    ships no wheel - still decode every payload. Raises ValueError on
    junk so the caller skips the message."""
    if data.startswith(_LZ4_FRAME_MAGIC):
        if allow_c:
            try:
                import lz4.frame

                decoded = lz4.frame.LZ4FrameDecompressor().decompress(
                    data, max_length=_LZ4_MAX_SIZE
                )
                # max_length truncates silently - a payload at the cap is
                # garbage for us (real rows are tiny), so treat it as one
                if len(decoded) >= _LZ4_MAX_SIZE:
                    raise ValueError("lz4 output exceeds cap")
                return decoded
            except ImportError:
                pass
            except ValueError:
                raise
            except Exception as err:  # noqa: BLE001 - lz4 raises its own types
                raise ValueError("bad lz4 payload") from err
        return _lz4_frame_expand(data)
    if allow_c:
        try:
            import lz4.block

            return lz4.block.decompress(data, uncompressed_size=_LZ4_MAX_SIZE)
        except ImportError:
            pass
        except Exception as err:  # noqa: BLE001 - lz4 raises its own types
            raise ValueError("bad lz4 payload") from err
    out = bytearray()
    _lz4_expand_block(data, 0, out, _LZ4_MAX_SIZE)
    return bytes(out)
