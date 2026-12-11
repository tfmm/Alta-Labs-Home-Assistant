"""Tests for AltaCoordinator's merge/presence logic.

The coordinator is what makes tickets 1/3/4 work end to end: it unifies
config rows (site/state), live stats rows (sites/stats), MQTT presence and
persisted known_clients into one client list. Parsers are covered in
test_tickets.py; this file exercises the coordinator around them.
"""

from __future__ import annotations

import time

import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.alta_control import AltaCoordinator
from custom_components.alta_control.const import CONF_SITE_ID, DOMAIN


class FakeClient:
    """Client stub for the coordinator, shaped like the split polls:
    async_fetch_site_data carries the slow stuff, async_fetch_site_stats
    returns the payload's stats rows on their own cadence."""

    def __init__(self, payload):
        self.payload = payload
        self.calls = 0
        self.stats_calls = 0

    async def async_fetch_site_data(self, site_id):
        self.calls += 1
        assert site_id == "site123"
        return {k: v for k, v in self.payload.items() if k != "stats"}

    async def async_fetch_site_stats(self, site_id):
        self.stats_calls += 1
        return self.payload.get("stats", {})


@pytest.fixture
def make_co(hass):
    """Coordinator factory that kills the debounced persist timer on teardown.

    The timer fires 5s after any presence/poll change — fine in production,
    but HA's test harness fails a test that leaves a timer behind.
    """
    holder = {}

    def _make(options=None, payload=None, stub_firmware=True):
        entry = MockConfigEntry(
            domain=DOMAIN,
            data={CONF_SITE_ID: "site123"},
            options=options or {},
        )
        co = AltaCoordinator(hass, entry, FakeClient(payload or {}))
        if stub_firmware:
            # the real fetch off the wire is covered once (outage test);
            # everywhere else it would drag aiohttp's resolver (pycares)
            # into every test and trip the lingering-thread check
            async def _no_firmware() -> dict:
                return {}

            co._async_fetch_firmware = _no_firmware
        holder["co"] = co
        return co

    yield _make
    co = holder.get("co")
    if co is not None and co._persist_timer is not None:
        co._persist_timer.cancel()
        co._persist_timer = None


# ------------------------------------------------------------- mqtt presence
async def test_ingest_presence_uses_canonical_key(make_co):
    """Mqtt keys may be colon-form; known_clients must be flat+upper."""
    co = make_co()
    co._ingest_presence("t", {
        "id": "aa:bb:cc:dd:ee:01",
        "live": {"11:22:33:44:55:66": {"ip": "192.168.1.40", "name": "mac"}},
    })
    assert "112233445566" in co._known_clients
    known = co._known_clients["112233445566"]
    assert known["ip"] == "192.168.1.40"
    assert known["_parent_device_id"] == "aa:bb:cc:dd:ee:01"
    assert known["_disconnected"] is False


async def test_ingest_presence_maps_p_to_port(make_co):
    """Ports-bucket rows carry `p`; stats-derived rows use `_port`.

    The 'Connected via' sensor reads `_port` — without the mapping an
    mqtt-first client reports "<switch> WiFi" though it's wired on a port.
    The port is canonicalized to an int so it doesn't flip-flop against
    the stats rows (which use ints) on every fold.
    """
    co = make_co()
    co._ingest_presence("t", {
        "id": "aa:bb:cc:dd:ee:01",
        "ports": {"7": {"mac": "11:22:33:44:55:66", "ip": "192.168.1.40"}},
    })
    known = co._known_clients["112233445566"]
    assert known.get("_port") == 7
    assert known.get("_parent_device_id") == "AABBCCDDEE01"


async def test_mqtt_message_guard_rejects_junk(make_co):
    """_on_mqtt_message is the real entry from the paho thread."""
    co = make_co()
    co._on_mqtt_message("t", None)
    co._on_mqtt_message("t", "garbage")
    co._on_mqtt_message("t", {"id": "d", "live": {"not-a-mac": {"ip": "1.2.3.4"}}})
    assert co._known_clients == {}


# --------------------------------------------------------------- poll merge
def _stats_payload(**over):
    payload = {
        "site_id": "site123",
        "site_name": "Arcade",
        "devices": [{"id": "aabbccddee01", "name": "Lab S24-POE", "model": 5}],
        "clients": [{"id": "112233445566", "name": "config-row"}],
        "ssids": [],
        "stats": {
            "mid": {
                "id": "aabbccddee01",
                "historical": [{
                    "vaps": [],
                    "wired": [{"id": "112233445566", "p": 7, "ip": "192.168.1.40"}],
                    "ports": {},
                }],
            }
        },
        "state": {},
    }
    payload.update(over)
    return payload


async def test_update_data_unions_stats_with_config(make_co):
    """Config rows carry policy fields; the stats view supplies live ip,
    parent device + port. Both survive, config row keeps its name."""
    co = make_co(payload=_stats_payload())
    data = await co._async_update_data()
    row = next(c for c in data["clients"] if c["id"] == "112233445566")
    assert row["name"] == "config-row"
    assert row["_parent_device_id"] == "AABBCCDDEE01"
    assert row["_port"] == 7
    assert row["ip"] == "192.168.1.40"
    # and it's folded into known_clients so it survives restarts
    assert data["known_clients"].get("112233445566")


async def test_update_data_adds_stats_only_clients(make_co):
    """A client the config table never heard of (stats-only) still lands."""
    payload = _stats_payload()
    payload["clients"] = []
    payload["stats"] = {
        "mid": {
            "id": "aabbccddee01",
            "historical": [{
                "vaps": [{"ssid": "main", "stas": [{"id": "99:88:77:66:55:44", "ip": "192.168.1.9", "sig": -50}]}],
                "wired": [],
                "ports": {},
            }],
        }
    }
    co = make_co(payload=payload)
    data = await co._async_update_data()
    ids = {c["id"] for c in data["clients"]}
    assert "998877665544" in ids


async def test_update_data_keeps_away_known_clients(make_co):
    """Known clients that dropped off stay in the union, stamped away —
    the tracker shows 'away', not 'unknown'/'gone'."""
    co = make_co(
        options={"known_clients": {"AABBCCDDEEFF": {"id": "aabbccddeeff", "name": "Old Phone"}}},
        payload=_stats_payload(),
    )
    data = await co._async_update_data()
    row = next(c for c in data["clients"] if c["id"] == "aabbccddeeff")
    assert row["_disconnected"] is True
    assert row["_last_seen"] is not None
    # it's still in known_clients for persistence
    assert data["known_clients"]["AABBCCDDEEFF"]["_disconnected"] is True


async def test_update_data_tolerates_firmware_outage(make_co, monkeypatch):
    """Firmware metadata comes from off the wire; its absence must not
    fail the poll."""
    import aiohttp

    class DownSession:
        def get(self, *args, **kwargs):
            raise aiohttp.ClientConnectionError("distribution server down")

    # patch the helper, not ClientSession.get: building a session drags in
    # the pycares resolver thread, which outlives the test
    monkeypatch.setattr(
        "homeassistant.helpers.aiohttp_client.async_get_clientsession",
        lambda hass, *args, **kwargs: DownSession(),
    )
    co = make_co(payload=_stats_payload(), stub_firmware=False)
    data = await co._async_update_data()
    assert data["firmware"] == {}
    assert co.last_update_success is True


async def test_update_data_propagates_auth_error(hass):
    """Auth errors must surface as ConfigEntryAuthFailed, not a silent fail."""
    from homeassistant.exceptions import ConfigEntryAuthFailed

    from custom_components.alta_control.client import AltaAuthError

    class AuthFailClient:
        async def async_fetch_site_data(self, site_id):
            raise AltaAuthError("bad token")

    entry = MockConfigEntry(domain=DOMAIN, data={CONF_SITE_ID: "site123"})
    co = AltaCoordinator(hass, entry, AuthFailClient())
    with pytest.raises(ConfigEntryAuthFailed):
        await co._async_update_data()


# ------------------------------------------------------------------ retention
async def test_retention_prunes_stale_away_client(make_co):
    """Opt-in window: an away client unseen past it is dropped; a legacy
    away row with no stamp is stamped (not deleted); a connected client
    with a stale stamp is never touched. The data snapshot lands after
    the prune."""
    now = time.time()
    old = now - 9 * 86400
    co = make_co(
        options={
            "client_retention_days": 7,
            "known_clients": {
                "aabbccddeeff01": {
                    "id": "aabbccddeeff01",
                    "name": "gone",
                    "_disconnected": True,
                    "_last_seen": old,
                },
                "aabbccddeeff02": {
                    "id": "aabbccddeeff02",
                    "name": "legacy row, no stamp",
                    "_disconnected": True,
                },
                # connected (the payload's config row), stale stamp but live
                "112233445566": {
                    "id": "112233445566",
                    "name": "live again",
                    "_disconnected": False,
                    "_last_seen": old,
                },
            },
        },
        payload=_stats_payload(),
    )
    data = await co._async_update_data()

    # seen too long ago: gone from the coordinator's map AND the snapshot
    assert "aabbccddeeff01" not in co._known_clients
    assert "aabbccddeeff01" not in data["known_clients"]

    # pre-stamping legacy row: stamped to now instead of deleted
    stamped = data["known_clients"]["aabbccddeeff02"]
    assert stamped["_disconnected"] is True
    assert stamped["_last_seen"] >= now

    # connected: kept; a connected client is active by definition, so the
    # ingest re-stamps its last-seen to now (the user's stated semantics)
    live = data["known_clients"]["112233445566"]
    assert live["_disconnected"] is False
    assert live["_last_seen"] >= now


async def test_retention_zero_never_prunes(make_co):
    """Retention off (default): nothing dropped, nothing stamped, so
    today's behavior is bit-for-bit preserved."""
    old = time.time() - 365 * 86400
    co = make_co(
        options={
            "client_retention_days": 0,
            "known_clients": {
                "aabbccddeeff01": {
                    "id": "aabbccddeeff01",
                    "name": "ancient",
                    "_disconnected": True,
                    "_last_seen": old,
                },
                "aabbccddeeff02": {
                    "id": "aabbccddeeff02",
                    "name": "no stamp",
                    "_disconnected": True,
                },
            },
        },
        payload=_stats_payload(),
    )
    data = await co._async_update_data()
    known = data["known_clients"]
    assert known["aabbccddeeff01"]["_last_seen"] == old
    assert "_last_seen" not in known["aabbccddeeff02"]
    assert known["aabbccddeeff02"]["_disconnected"] is True


async def test_flapper_gets_fresh_stamp_not_pruned(make_co):
    """A client in use that just dropped off this poll: the away
    transition stamps _last_seen = now, so a flapping client can't
    accumulate a stale enough stamp to be pruned while still in use —
    it only counts its away streak from the moment it actually left."""
    co = make_co(
        options={
            "client_retention_days": 7,
            "known_clients": {
                # last "seen" long ago, but was live until this poll
                "aabbccddeeff01": {
                    "id": "aabbccddeeff01",
                    "name": "flapper",
                    "_disconnected": False,
                    "_last_seen": time.time() - 9 * 86400,
                },
            },
        },
        payload=_stats_payload(),
    )
    data = await co._async_update_data()
    row = data["known_clients"]["aabbccddeeff01"]
    assert row["_disconnected"] is True
    assert row["_last_seen"] > time.time() - 3600
    # and of course not pruned


async def test_retention_re_stamps_junk_last_seen(make_co):
    """A hand-edited non-numeric _last_seen must not crash the poll: it's
    treated like a missing stamp and re-stamped, not deleted."""
    co = make_co(
        options={
            "client_retention_days": 7,
            "known_clients": {
                "aabbccddeeff01": {
                    "id": "aabbccddeeff01",
                    "name": "junk stamp",
                    "_disconnected": True,
                    "_last_seen": "yesterday-ish",
                },
            },
        },
        payload=_stats_payload(),
    )
    data = await co._async_update_data()
    row = data["known_clients"]["aabbccddeeff01"]
    assert isinstance(row["_last_seen"], float)
