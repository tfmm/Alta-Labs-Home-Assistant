"""On-prem broker support: stat/ rows, lz4 frames, cloud defaults."""

from __future__ import annotations

import json
import os
from unittest.mock import MagicMock

import lz4.block
import lz4.frame
import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.alta_control import AltaCoordinator
from custom_components.alta_control.client import AltaMQTTClient
from custom_components.alta_control.const import CONF_SITE_ID, DOMAIN

AP_ID = "aa:bb:cc:dd:ee:02"
CLIENT_MAC = "11:22:33:44:55:66"
NORM_AP = "AABBCCDDEE02"


class FakeClient:
    token = "tok"

    async def async_fetch_site_data(self, site_id):
        return {
            "site_id": site_id,
            "devices": [{"id": AP_ID, "name": "AP6", "model": 2}],
            # a configured client, as site/state returns it: no live fields
            "clients": [{"id": CLIENT_MAC, "name": "phone", "wired": True}],
        }

    async def async_fetch_site_stats(self, site_id):
        return {}


class FakeMqtt:
    connected = True

    async def async_update_token(self, token):
        return None


@pytest.fixture
async def co(hass):
    entry = MockConfigEntry(domain=DOMAIN, data={CONF_SITE_ID: "site123"})
    coordinator = AltaCoordinator(hass, entry, FakeClient())
    coordinator._mqtt = FakeMqtt()

    async def _no_fetch() -> dict:
        return {}

    coordinator._async_fetch_firmware = _no_fetch
    coordinator._async_fetch_release_notes = _no_fetch
    await coordinator.async_refresh()
    yield coordinator
    await hass.async_block_till_done()
    await coordinator.async_shutdown()


def _row(period="seconds"):
    return {
        "id": AP_ID,
        "period": period,
        "ts": 1,
        "vaps": [{"ssid": "x", "stas": [{"id": CLIENT_MAC, "ip": "10.0.0.5", "sig": -55}]}],
        "wired": [],
        "ports": {},
    }


async def test_stat_row_fills_configured_client(co, hass):
    co._on_mqtt_message("stat/site123/mid1", _row())
    await hass.async_block_till_done()
    await co.async_refresh()

    (client,) = co.data["clients"]
    assert client["ip"] == "10.0.0.5"
    assert client["_sig"] == -55
    assert client["wired"] is False
    assert client["_parent_device_id"] == NORM_AP


async def test_rollup_rows_and_terminal_traffic_are_ignored(co):
    co._on_mqtt_message("stat/site123/mid1", _row(period="minutes"))
    co._on_mqtt_message("rx/site123/viewer/mid1", _row())
    assert co._last_stats_payload == {}


def _deliver(payload: bytes) -> list:
    got = []
    client = AltaMQTTClient("site123", "tok", lambda t, p: got.append(p))
    client._loop = MagicMock()
    client._loop.call_soon_threadsafe = lambda fn, *a: fn(*a)
    client._on_message(None, None, MagicMock(topic="stat/site123/m", payload=payload))
    return got


@pytest.mark.parametrize(
    "compress",
    [lz4.frame.compress, lambda b: lz4.block.compress(b, store_size=False)],
    ids=["frame", "block"],
)
def test_lz4_frame_and_block_decode(compress):
    assert _deliver(b"$" + compress(json.dumps({"a": 1}).encode())) == [{"a": 1}]


def test_bad_lz4_is_skipped():
    assert _deliver(b"$garbage") == []


def test_cloud_defaults_unchanged():
    client = AltaMQTTClient("site123", "tok", lambda t, p: None)
    path = client._build_path()
    assert path.startswith("/mqtt?x-amz-customauthorizer-name=DeviceAuth-prod&")
    assert "&version=1.0&" in path
    assert client.publishes_firmware is True
    mqtt = MagicMock()
    client._client = mqtt
    client._on_connect(mqtt, None, None, 0)
    assert mqtt.subscribe.call_count == 3
    mqtt.publish.assert_not_called()


def test_local_connect_subscribes_and_requests_stats():
    client = AltaMQTTClient(
        "site123",
        "tok",
        lambda t, p: None,
        extra_topics=("stat/site123/#",),
        stats_targets=lambda: ["mid1"],
    )
    mqtt = MagicMock()
    client._client = mqtt
    client._on_connect(mqtt, None, None, 0)
    mqtt.subscribe.assert_any_call("stat/site123/#")
    mqtt.publish.assert_called_once_with("site/site123/mid1", '^{"stats":5}')

def _fallback_decode(payload: bytes) -> bytes:
    """Decode with the pure-python path only (C module bypassed); the
    wire path strips the $ or ^ prefix before this sees it, so accept
    either shape here."""
    from custom_components.alta_control.client import _lz4_decompress

    body = payload[1:] if payload[:1] in (b"$", b"^") else payload
    return _lz4_decompress(body, allow_c=False)


async def test_pure_python_fallback_matches_the_c_module():
    import lz4.frame

    for blob in (json.dumps({"a": 1}).encode(), os.urandom(2000)):
        assert _fallback_decode(b"$" + lz4.frame.compress(blob)) == blob
        assert _fallback_decode(lz4.frame.compress(blob)) == blob


def test_pure_python_fallback_rejects_junk_and_bombs():
    import lz4.frame

    # frame-shaped junk must raise; plain block garbage that happens to
    # decode harmlessly is caught downstream by the json.loads check
    for junk in (b"$\x04\x22\x4d\x18", b"\x04\x22\x4d\x18",
                 b"$" + b"\x04\x22\x4d\x18" + os.urandom(12)):
        with pytest.raises(ValueError):
            _fallback_decode(junk)
    with pytest.raises(ValueError):
        _fallback_decode(lz4.frame.compress(os.urandom(1000) * 2200))
