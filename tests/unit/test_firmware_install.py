"""Firmware install: mqtt push when the broker is live, REST device/update
otherwise (local controllers have no mqtt at all).
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from custom_components.alta_control.client import AltaAuthError, AltaConnectionError
DEVICE = {"id": "aabbccddee01", "name": "Lab S48-POE", "model": 13, "version": "1.1.0"}


class _MQTTStub:
    def __init__(self, connected=True):
        self._connected = connected
        self.client_id = "viewer-stub"
        self.published: list[tuple[str, dict]] = []

    @property
    def connected(self):
        return self._connected

    def publish(self, topic, payload):
        self.published.append((topic, payload))


class _RESTClient:
    """Client stub recording async_install_firmware calls."""

    def __init__(self, err=None):
        self.calls: list[str] = []
        self._err = err
        self.has_method = True

    async def async_install_firmware(self, device_id):
        self.calls.append(device_id)
        if self._err is not None:
            raise self._err


class _UpdateCoordinator:
    """Enough of AltaCoordinator (and entity lookups) for AltaDeviceUpdate."""

    def __init__(self, mqtt, client, entry_data=None, *, rx=None):
        self.data = {"devices": [DEVICE], "firmware": {"13": "1.2.3"}}
        self.site_id = "site123"
        self.entry = SimpleNamespace(data=entry_data if entry_data is not None else {"email": "user@example.com"})
        self._mqtt = mqtt
        self.client = client
        self.refreshes = 0
        # push liveness stamp matching the real coordinator's _mqtt_last_rx;
        # the install route gate reads mqtt_silent_secs
        self._mqtt_last_rx = rx if rx is not None else 0.0
        self._clock = lambda: self._mqtt_last_rx + 100.0

    @property
    def mqtt_silent_secs(self):
        return self._clock() - self._mqtt_last_rx

    async def async_request_refresh(self):
        self.refreshes += 1


def _update_entity(coordinator, client):
    from custom_components.alta_control.update import AltaDeviceUpdate

    return AltaDeviceUpdate(coordinator, DEVICE, client)


async def test_update_install_uses_mqtt_publish_when_connected(hass):
    coordinator = _UpdateCoordinator(_MQTTStub(connected=True), _RESTClient())
    ent = _update_entity(coordinator, coordinator.client)
    ent.hass = hass

    await ent.async_install()

    mqtt = coordinator._mqtt
    ((topic, payload),) = mqtt.published  # exactly one publish, no REST call
    assert topic == "site/site123/aabbccddee01"
    assert payload["upgrade"].endswith("13-1.2.3.bin")
    assert payload["version"] == "1.2.3"
    assert payload["viewer"] == mqtt.client_id
    # email is the login name source of last resort
    assert payload["username"] == "user"
    assert payload["useremail"] == "user@example.com"
    assert coordinator.client.calls == []
    assert coordinator.refreshes == 1


async def test_update_install_falls_back_to_rest_without_mqtt(hass):
    coordinator = _UpdateCoordinator(mqtt=None, client=_RESTClient())
    ent = _update_entity(coordinator, coordinator.client)
    ent.hass = hass

    await ent.async_install()

    assert coordinator.client.calls == ["aabbccddee01"]
    assert coordinator.refreshes == 1


async def test_update_install_rest_fallback_when_mqtt_disconnected(hass):
    """Present-but-disconnected mqtt must not hard-fail: REST carries it."""
    coordinator = _UpdateCoordinator(_MQTTStub(connected=False), _RESTClient())
    ent = _update_entity(coordinator, coordinator.client)
    ent.hass = hass

    await ent.async_install()

    assert coordinator.client.calls == ["aabbccddee01"]


async def test_update_install_raises_when_neither_route_exists(hass):
    """The old 'mqtt not connected' error only when there is no REST route."""
    from homeassistant.exceptions import HomeAssistantError

    class _NoMethod:
        pass

    coordinator = _UpdateCoordinator(_MQTTStub(connected=False), _NoMethod())
    ent = _update_entity(coordinator, coordinator.client)
    ent.hass = hass

    with pytest.raises(HomeAssistantError, match="cannot send upgrade"):
        await ent.async_install()
    assert coordinator.refreshes == 0


async def test_update_install_wraps_client_errors(hass):
    """REST failures surface as HomeAssistantError with the cause."""
    from homeassistant.exceptions import HomeAssistantError

    for err in (AltaAuthError("rejected"), AltaConnectionError("unreachable")):
        coordinator = _UpdateCoordinator(mqtt=None, client=_RESTClient(err=err))
        ent = _update_entity(coordinator, coordinator.client)
        ent.hass = hass
        with pytest.raises(HomeAssistantError):
            await ent.async_install()


async def test_update_install_preserves_email_prefix_fallback(hass):
    """No username in entry.data -> email local part becomes payload username."""
    coordinator = _UpdateCoordinator(_MQTTStub(connected=True), _RESTClient())
    coordinator.entry = SimpleNamespace(data={"email": "user@example.com"})
    ent = _update_entity(coordinator, coordinator.client)
    ent.hass = hass

    await ent.async_install()

    assert coordinator._mqtt.published[0][1]["username"] == "user"
