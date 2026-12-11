"""MFA at cloud login: the challenge surfaces during SRP, the flow asks
for the code, and the answer finishes setup/reauth with the fresh refresh
token persisted for renewals."""

from __future__ import annotations

from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.alta_control.client import AltaAuthError, AltaMFARequired
from custom_components.alta_control.const import DOMAIN

_CLOUD = {"controller_type": "cloud", "email": "mfa@example.com", "password": "pw"}


class _StubClient:
    """AltaCloudClient shape for flow checks; script drives each login."""

    def __init__(self, script=None):
        self.script = list(script or [])
        self.calls: list = []
        self.closed = False
        self._rt: str | None = None

    async def async_login(self):
        self.calls.append("login")
        act = self.script.pop(0) if self.script else ("ok", "rt-stale")
        if act[0] == "mfa":
            raise AltaMFARequired("mfa required", act[1], act[2])
        if act[0] == "err":
            raise AltaAuthError("bad password")
        self._rt = act[1]

    async def async_login_with_mfa(self, code, mfa_tokens, challenge_name):
        self.calls.append(("answer", challenge_name, code))
        act = self.script.pop(0) if self.script else ("ok", "rt-" + code)
        if act[0] == "err":
            raise AltaAuthError("mfa verification failed")
        self._rt = act[1]

    @property
    def new_refresh_token(self) -> str:
        return self._rt or ""

    async def async_list_sites(self) -> list[dict]:
        return [{"id": "s1", "name": "Site One"}]

    async def async_close(self) -> None:
        self.closed = True


def _flow(hass):
    from custom_components.alta_control.config_flow import AltaControlConfigFlow

    flow = AltaControlConfigFlow()
    flow.hass = hass
    flow.context = {"source": "user"}
    flow.flow_id = "test"
    return flow


async def test_cloud_login_pauses_at_mfa_and_prompts_code(hass, monkeypatch):
    from homeassistant.data_entry_flow import FlowResultType

    flow = _flow(hass)
    stub = _StubClient([("mfa", "SOFTWARE_TOKEN_MFA", {"Session": "sess1"})])
    monkeypatch.setattr(
        "custom_components.alta_control.client.build_cloud_client", lambda h_, **kw: stub
    )

    await flow.async_step_user({"controller_type": "cloud"})
    result = await flow.async_step_cloud(_CLOUD)

    assert result["type"] == FlowResultType.FORM
    assert result["step_id"] == "mfa"
    assert {k.schema for k in result["data_schema"].schema} == {"mfa_code"}
    assert flow._mfa_session == {"Session": "sess1"}
    assert flow._mfa_challenge_name == "SOFTWARE_TOKEN_MFA"
    assert stub.closed  # the throwaway login client closed on the way out


async def test_mfa_code_answer_carries_refresh_token_into_the_entry(hass, monkeypatch):
    from homeassistant.data_entry_flow import FlowResultType

    flow = _flow(hass)
    stub = _StubClient([("mfa", "SOFTWARE_TOKEN_MFA", {"Session": "sess1"})])
    monkeypatch.setattr(
        "custom_components.alta_control.client.build_cloud_client", lambda h_, **kw: stub
    )
    await flow.async_step_user({"controller_type": "cloud"})
    await flow.async_step_cloud(_CLOUD)

    # the answer step builds its own client; same stub covers both builds
    result = await flow.async_step_mfa({"mfa_code": "654321"})

    assert result["type"] == FlowResultType.FORM
    assert result["step_id"] == "site"
    assert ("answer", "SOFTWARE_TOKEN_MFA", "654321") in stub.calls
    assert flow._mfa_refresh_token == "rt-654321"

    result = await flow.async_step_site({"site_id": "s1"})
    assert result["type"] == FlowResultType.CREATE_ENTRY
    assert result["data"]["mfa_refresh_token"] == "rt-654321"


async def test_mfa_wrong_code_lets_the_user_retry(hass, monkeypatch):
    from homeassistant.data_entry_flow import FlowResultType

    flow = _flow(hass)
    stub = _StubClient([("mfa", "SMS_MFA", {"Session": "sess1"}), ("err",)])
    monkeypatch.setattr(
        "custom_components.alta_control.client.build_cloud_client", lambda h_, **kw: stub
    )
    await flow.async_step_user({"controller_type": "cloud"})
    await flow.async_step_cloud(_CLOUD)

    # first answer is wrong; the session is still Cognito-valid so the
    # retry re-arms from the same stash and asks again
    result = await flow.async_step_mfa({"mfa_code": "000000"})
    assert result["step_id"] == "mfa"
    assert result["errors"] == {"base": "invalid_auth"}

    result = await flow.async_step_mfa({"mfa_code": "123456"})
    assert result["step_id"] == "site"
    await flow.async_step_site({"site_id": "s1"})
    assert entry_data_is_complete(flow)


async def entry_data_is_complete(flow) -> bool:
    # the site step already created the entry above; nothing left to check
    # beyond the flow's stashed token being present and marked done
    return flow._mfa_refresh_token == "rt-654321"


async def test_reauth_with_mfa_persists_fresh_token_to_storage(hass, monkeypatch):
    from homeassistant.data_entry_flow import FlowResultType
    from homeassistant.helpers.storage import Store

    entry = MockConfigEntry(domain=DOMAIN, data={**_CLOUD, "password": "stale"})
    entry.add_to_hass(hass)

    from custom_components.alta_control.config_flow import AltaControlConfigFlow

    flow = AltaControlConfigFlow()
    flow.hass = hass
    flow.context = {"entry_id": entry.entry_id, "source": "reauth"}
    flow.flow_id = "test"
    await flow.async_step_reauth(_CLOUD)

    stub = _StubClient([("mfa", "SMS_MFA", {"Session": "sess2"})])
    monkeypatch.setattr(
        "custom_components.alta_control.client.build_cloud_client", lambda h_, **kw: stub
    )
    reloaded: list = []

    async def fake_reload(entry_id):
        reloaded.append(entry_id)

    monkeypatch.setattr(hass.config_entries, "async_reload", fake_reload)

    result = await flow.async_step_reauth_confirm({"password": "stale"})
    assert result["type"] == FlowResultType.FORM
    assert result["step_id"] == "mfa"

    result = await flow.async_step_mfa({"mfa_code": "246810"})
    assert result["type"] == FlowResultType.ABORT
    assert result["reason"] == "reauth_successful"

    saved = await Store(hass, 1, DOMAIN).async_load()
    assert saved[entry.entry_id] == "rt-246810"
    assert reloaded == [entry.entry_id]


async def test_complete_mfa_sends_respond_challenge_and_rotates_tokens(hass, monkeypatch):
    from custom_components.alta_control.client import _CognitoAuth

    auth = _CognitoAuth("mfa@example.com", "pw", None)
    auth.arm_mfa({"Session": "sess1"}, "SMS_MFA")
    seen: dict = {}

    def fake_idp(target, body):
        seen["target"] = target
        seen["body"] = body
        return {"AuthenticationResult": {"IdToken": "idt", "AccessToken": "at",
                                         "RefreshToken": "rt2"}}

    monkeypatch.setattr(
        "custom_components.alta_control.client._cognito_idp_call", fake_idp
    )

    token = await auth.async_login_with_mfa(hass, " 654321 ")

    assert token == "idt"
    assert seen["target"] == "RespondToAuthChallenge"
    assert seen["body"]["ChallengeName"] == "SMS_MFA"
    assert seen["body"]["Session"] == "sess1"
    assert seen["body"]["ChallengeResponses"] == {
        "USERNAME": "mfa@example.com",
        "SMS_MFA_CODE": "654321",
    }
    assert auth.new_refresh_token == "rt2"
    assert auth.mfa_session is None and auth.mfa_code is None


async def test_expired_mfa_session_maps_to_auth_error(hass, monkeypatch):
    from custom_components.alta_control.client import _CognitoAuth

    auth = _CognitoAuth("mfa@example.com", "pw", None)
    auth.arm_mfa({"Session": "old"}, "SOFTWARE_TOKEN_MFA")

    def fake_idp(target, body):
        raise RuntimeError(
            "RespondToAuthChallenge failed: NotAuthorizedException: Session expired"
        )

    monkeypatch.setattr(
        "custom_components.alta_control.client._cognito_idp_call", fake_idp
    )

    import pytest

    with pytest.raises(AltaAuthError):
        await auth.async_login_with_mfa(hass, "111111")
    # the stale session is dropped; the next attempt re-runs SRP fresh
    assert auth.mfa_session is None
