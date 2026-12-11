"""Alta Control: cloud or on-prem managed Alta Labs gear, the HA-native way."""

from __future__ import annotations

import asyncio
import logging
import re
import time
from datetime import timedelta
from html.parser import HTMLParser

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_EMAIL, CONF_PASSWORD, Platform
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryNotReady
from homeassistant.helpers.storage import Store
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util import dt as dt_util

from .client import (
    AltaAuthError,
    AltaConnectionError,
    AltaMQTTClient,
    build_cloud_client,
    build_local_client,
)
from .parsers import edge_ports_from_stats, extract_clients_from_stats
from .const import (
    CONF_CLIENT_RETENTION_DAYS,
    CONF_CONTROLLER_TYPE,
    CONF_LED_SELECTS,
    CONF_LOCAL_BASE_URL,
    CONF_MFA_REFRESH_TOKEN,
    CONF_POLL_INTERVAL,
    CONF_SITE_ID,
    CONF_STATS_INTERVAL,
    CONF_USERNAME,
    CONTROLLER_LOCAL,
    DEVICE_TYPE_AP,
    DOMAIN,
    MQTT_STALE_SECS,
    client_retention_from_options,
    device_type,
    led_selects_enabled,
    normalize_mac,
    poll_interval_from_options,
    poll_phase_offset,
    stats_interval_from_options,
)

_LOGGER = logging.getLogger(__name__)

PLATFORMS = [
    Platform.SENSOR,
    Platform.BINARY_SENSOR,
    Platform.SWITCH,
    Platform.SELECT,
    Platform.DEVICE_TRACKER,
    Platform.UPDATE,
]

# buckets a device stats push can carry (see _ingest_mqtt_stats); the
# same names the presence path reads, so one message feeds both paths
_STATS_BUCKETS = ("live", "wireless", "wired", "ports")


def _port_int(value) -> int | None:
    """int() or None - mqtt shapes carry port numbers as strings."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


class AltaData:
    """What platforms get from hass.data[DOMAIN][entry_id]."""

    def __init__(self, coordinator: AltaCoordinator, mqtt: AltaMQTTClient | None) -> None:
        self.coordinator = coordinator
        self.mqtt = mqtt


class AltaCoordinator(DataUpdateCoordinator[dict]):
    """Polls REST on a timer, folds in MQTT presence between polls.

    data is a plain dict shaped like the old coordinator's payload
    (devices, clients, ssids, site_config, ...) so entity code stays
    boring. known clients (mac -> client dict) live in options and
    survive restarts, disconnected ones just flip to away.
    """

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry, client) -> None:
        self.entry = entry
        self.client = client
        self.site_id = entry.data[CONF_SITE_ID]
        self._mqtt: AltaMQTTClient | None = None
        self._mqtt_token: str | None = None
        # push-channel liveness: stamped on every broker message and at
        # mqtt start. when the broker stops delivering while paho still
        # says connected, the poll gate below falls back to REST stats and
        # forces a reconnect (the "rc=0 but silent" dead-presence mode).
        self._mqtt_last_rx: float | None = None
        self._mqtt_nudged_at: float = 0.0
        # set once a stat/ row arrives (on-prem broker only). those rows
        # are the sole live source there, so they also own signal and
        # wired/wireless on configured clients.
        self._stat_feed = False
        # refresh-token persistence so a restart renews instead of SRP-
        # rotating a perfectly good token (rotations are what killed the
        # sibling-integration setup). the Store itself is created after
        # super().__init__ has bound self.hass.
        self._persisted_refresh_token: str | None = None
        self._token_store = None

        # options: poll cadence + stats cadence + stale-client retention
        # window. all re-validated here (the options flow schema enforces
        # the same bounds) so a hand-edited options blob falls back to
        # the default (UPDATE_INTERVAL via the DEFAULT_* constants)
        # instead of wedging us.
        self._poll_interval = poll_interval_from_options(entry.options)
        self._stats_interval = stats_interval_from_options(entry.options)
        self._retention_days = client_retention_from_options(entry.options)
        # what this setup applied; the options update listener compares
        # fresh option reads against it to tell a user save apart from a
        # runtime known_clients persist (no reload for the latter)
        self._applied_options: dict = {
            CONF_POLL_INTERVAL: self._poll_interval,
            CONF_STATS_INTERVAL: self._stats_interval,
            CONF_CLIENT_RETENTION_DAYS: self._retention_days,
            CONF_LED_SELECTS: led_selects_enabled(entry),
        }

        # the tick repeats at min(poll, stats): whichever cadence is
        # faster wins, the slower one just skips its pass. defaults are
        # both 5 minutes, so every tick is a full pass unless the user
        # shortens the stats interval.
        self._schedule_interval = min(self._poll_interval, self._stats_interval)
        super().__init__(
            hass,
            _LOGGER,
            name=DOMAIN,
            update_interval=timedelta(seconds=self._schedule_interval),
        )

        # HA jitters the refresh by a random fraction of a second so two
        # installs do not fire in the same millisecond. That is not enough
        # for us: the refresh time comes from int(loop.time()), a whole
        # number of seconds, so every install with the same interval still
        # reaches the controller on the same second of the minute. Add a
        # whole-second offset of our own, drawn once per install, so the
        # polls spread out across the minute. See _schedule_refresh.
        if getattr(self, "_phase_offset", None) is None:
            self._base_microsecond = self._microsecond
            self._phase_offset = poll_phase_offset(
                self._schedule_interval,
                (dt_util.utcnow().second + self._schedule_interval) % 60,
            )

        # seed known clients from whatever we persisted last time
        self._known_clients: dict[str, dict] = dict(entry.options.get("known_clients", {}))
        self._persist_timer: asyncio.TimerHandle | None = None
        # site topology from the last poll, used to keep mqtt port tables
        # from claiming clients that only transit through this device:
        # {device_mac: set(ports leading to another alta box)} and the
        # set of device macs (so an uplink neighbor's mac can't grow a
        # device tracker as if it were a client)
        self._stats_edge_ports: dict[str, set] = {}
        self._device_mac_ids: set = set()
        # split-poll bookkeeping: the schedule ticks at _schedule_interval
        # and each pass fetches only the cadence that is due. the last
        # full payload is carried forward so a stats-only tick has
        # devices/clients to merge its fresh rows into.
        self._last_poll: float | None = None
        self._last_stats: float | None = None
        self._poll_data: dict | None = None
        self._last_stats_payload: dict = {}
        self._last_firmware: dict[str, str] = {}
        self._last_notes: dict[str, dict] = {}
        # the clock the due checks read; a handle rather than a direct
        # call so the cadence tests can inject a controllable clock
        # (patching time.monotonic globally would collide with the event
        # loop's own scheduler)
        self._clock = time.monotonic
    @property
    def mqtt_silent_secs(self) -> float | None:
        """Seconds since the push channel last delivered anything (None
        if we have never heard from it). The firmware install route gate
        reads this to send updates through MQTT only while the channel is
        actually alive; a wedged-but-connected session falls to REST."""
        if self._mqtt_last_rx is None:
            return None
        return self._clock() - self._mqtt_last_rx

    def _schedule_refresh(self) -> None:
        """Schedule the next poll, with the phase moved.

        Home Assistant's own jitter is a fraction of a second, which keeps
        two installs from firing in the same millisecond but not from
        firing in the same SECOND of the minute - the refresh time comes
        from `int(loop.time())`, a whole number of seconds. We add a
        whole-second offset on top, drawn once per install and uniform
        over the poll interval, so each install lands at its own random
        point inside every interval and the controller does not see every
        install arrive together on the same second.

        HA adds the refresh time up as
        `int(loop.time()) + self._microsecond + update_interval`, so the
        offset has to ride on `_microsecond` for it to move the schedule.
        HA's own random fraction is kept as the base and only our offset
        is added to it.
        """
        base = getattr(self, "_base_microsecond", None)
        if base is None:
            # the first call happens inside DataUpdateCoordinator.__init__,
            # before we have had a chance to store anything
            base = self._microsecond
            self._base_microsecond = base
        offset = getattr(self, "_phase_offset", None)
        if offset is None:
            offset = poll_phase_offset(
                self._schedule_interval,
                (dt_util.utcnow().second + self._schedule_interval) % 60,
            )
            self._phase_offset = offset
        self._microsecond = base + offset
        super()._schedule_refresh()

    # -- mqtt --

    async def async_start_mqtt(self) -> AltaMQTTClient:
        """Start the push connection; presence lands via _on_presence."""
        self._mqtt = await self.client.async_start_mqtt(self.site_id, self._on_mqtt_message)
        self._mqtt_token = self.client.token
        # open the liveness window: connected counts as "heard from" at start
        self._mqtt_last_rx = self._clock()
        return self._mqtt

    async def async_stop_mqtt(self) -> None:
        if self._mqtt is not None:
            await self._mqtt.async_stop()
            self._mqtt = None

    def _on_mqtt_message(self, topic: str, payload: dict | None) -> None:
        """paho thread -> event loop. fold presence + stats, poke listeners."""
        if not payload or not isinstance(payload, dict):
            return
        self._mqtt_last_rx = self._clock()
        if topic.startswith("rx/"):  # remote terminal traffic, not ours
            return
        if topic.startswith("stat/"):
            if self._ingest_stat_row(payload):
                self.hass.async_create_task(self.async_request_refresh())
            return
        added = self._ingest_presence(topic, payload)
        stats_landed = self._ingest_mqtt_stats(topic, payload)
        if stats_landed:
            # fresh live rows beyond presence: rerun the merge so the
            # sensors and trackers see them without waiting for the next
            # poll tick. the debouncer batches a message burst into one
            # rerun and takes the coordinator's own lock, so a scheduled
            # tick and a push never merge concurrently.
            self.hass.async_create_task(self.async_request_refresh())
        if added:
            # push to listeners without waiting for the next poll
            self.async_update_listeners()

    def _ingest_presence(self, topic: str, payload: dict) -> int:
        """Fold a stats payload into known clients. Returns how many
        clients changed. Shape is whatever the devices actually emit:
        live/wireless keyed by mac, or ports with a mac inside."""
        changed = 0
        stats_list = payload.get("stats")
        if not isinstance(stats_list, list):
            stats_list = [payload]

        device_id = payload.get("id")
        dev_norm = normalize_mac(device_id) or device_id
        for entry_stats in stats_list:
            if not isinstance(entry_stats, dict):
                continue

            # wired clients show up in the device's port table as
            # {port: {mac: ..., ip: ...}} — but a forwarding device's port
            # table also sees macs that only TRANSIT through it (same
            # forwarding caveat as the REST stats parse). Ports that lead
            # to another known device (topology edges from the last poll)
            # record presence only; genuine access ports also refresh the
            # "Connected via" attribution, every sighting — a client that
            # moves ports or switches must not keep its first-port stamp.
            ports = entry_stats.get("ports")
            if isinstance(ports, dict):
                dev_edges = self._stats_edge_ports.get(dev_norm or "", set())
                for port_num, port_info in ports.items():
                    if not isinstance(port_info, dict):
                        continue
                    mac = port_info.get("mac") or port_info.get("client")
                    if not mac:
                        continue
                    nmac = normalize_mac(mac)
                    # known_clients feeds trackers, which are mac-keyed;
                    # anything that isn't a mac (lldp noise, placeholders)
                    # would just rot in the persisted map, and an uplink
                    # neighbor's mac is another alta box, not a client
                    if not nmac or nmac in self._device_mac_ids:
                        continue
                    try:
                        port_int = int(port_num)
                    except (TypeError, ValueError):
                        port_int = port_num
                    known = self._known_clients.setdefault(nmac, {})
                    known.update(
                        {k: v for k, v in port_info.items() if v is not None and k not in ("mac", "client", "p")}
                    )
                    known.setdefault("id", mac)
                    known.setdefault("mac", mac)
                    known["_disconnected"] = False
                    known["_last_seen"] = time.time()
                    known.pop("_seen_connecting", None)
                    if port_int not in dev_edges:
                        known["p"] = port_int
                        known["_port"] = port_int
                        known["_parent_device_id"] = dev_norm or device_id
                    changed += 1

            for key in ("live", "wireless", "wired"):
                bucket = entry_stats.get(key)
                if not isinstance(bucket, dict):
                    continue
                for mac, info in bucket.items():
                    if not isinstance(info, dict):
                        continue
                    known_key = self._make_known_key(mac)
                    if not normalize_mac(mac):
                        continue
                    known = self._known_clients.get(known_key, {})
                    known.update({k: v for k, v in info.items() if v is not None})
                    known.setdefault("id", mac)
                    known.setdefault("mac", mac)
                    known["_disconnected"] = False
                    known["_last_seen"] = time.time()
                    if device_id:
                        known.setdefault("_parent_device_id", device_id)
                    known.pop("_seen_connecting", None)
                    self._known_clients[known_key] = known
                    changed += 1
        if changed:
            _LOGGER.debug("mqtt presence: %d clients touched", changed)
            self._schedule_persist()
        return changed

    # -- mqtt stats feed --

    def _ingest_mqtt_stats(self, topic: str, payload: dict) -> bool:
        """Fold a push message into the live stats payload - the mqtt
        twin of the sites/stats poll.

        While the broker is up the devices keep the stats payload
        current themselves (client tables pushed per event), so the
        REST sites/stats POST can sit still. Each per-device message is
        converted into the same blob shape the REST poll returns
        ({key: {id, historical: [{ts, vaps, wired}]}}) and replaces
        every blob of that device - the REST poll keys blobs by the
        opaque mid, ours by the device mac, so the stale one has to go
        whatever key it hides under. A device that has not pushed yet
        keeps the rows the last REST poll gave it; a device that pushes
        drops its stale rows with the push. Everything downstream
        (extract_clients_from_stats, the edge-port derivation) already
        reads this shape.

        A message that carries no client rows at all folds nothing and
        clears nothing: a malformed or macless push must not wipe the
        device's previous table. An explicitly EMPTY bucket dict
        ({"live": {}}) is a genuine "no clients now" table and does
        replace.

        Read-only on the payload - _ingest_presence still gets it
        untouched afterwards. Returns True when the payload changed, so
        the message handler can request a (debounced) refresh.
        """
        dev_raw = payload.get("id")
        dev = normalize_mac(dev_raw) or dev_raw
        if not dev:
            return False
        entries = payload.get("stats")
        if not isinstance(entries, list):
            entries = [payload]
        hists = []
        for entry in entries:
            if not isinstance(entry, dict) or not any(
                k in entry for k in _STATS_BUCKETS
            ):
                continue
            hist = self._mqtt_entry_to_hist(dev, entry)
            if hist is not None:
                hists.append(hist)
        if not hists:
            return False
        self._replace_stats_blob(dev, hists)
        _LOGGER.debug("mqtt stats: folded device %s (%d tables)", dev, len(hists))
        return True

    def _ingest_stat_row(self, payload: dict) -> bool:
        """Fold one stat/<site>/<mid> message (on-prem broker).

        Unlike the cloud push, the body already is a sites/stats historical
        row ({id, period, ts, vaps: [...], wired: [...]}), so it only needs
        wrapping in a blob. Only the per-second rows are live; the broker
        also sends rollups for longer periods.
        """
        if payload.get("period") != "seconds":
            return False
        dev = normalize_mac(payload.get("id"))
        vaps = payload.get("vaps")
        wired = payload.get("wired")
        if not dev or not (isinstance(vaps, list) or isinstance(wired, list)):
            return False
        self._stat_feed = True
        self._replace_stats_blob(
            dev,
            [
                {
                    "ts": payload.get("ts"),
                    "vaps": vaps if isinstance(vaps, list) else [],
                    "wired": wired if isinstance(wired, list) else [],
                }
            ],
        )
        return True

    def _replace_stats_blob(self, dev: str, hists: list[dict]) -> None:
        """Swap in a device's rows, whatever key its old blob hides under."""
        for blob_key, blob in list(self._last_stats_payload.items()):
            if isinstance(blob, dict) and (
                normalize_mac(blob.get("id")) or blob.get("id")
            ) == dev:
                del self._last_stats_payload[blob_key]
        self._last_stats_payload[dev] = {"id": dev, "historical": hists}

    def _mqtt_entry_to_hist(self, dev: str, entry: dict) -> dict | None:
        """One mqtt per-device entry -> one sites/stats historical row
        (None when the entry carries neither a client row nor an empty
        client table).

        live/wireless (mac -> info) become vaps stas rows, wired
        (mac -> info) and ports (port -> mac inside) become wired rows -
        the two lists a REST stats window carries. A live row counts as
        wireless unless it carries an explicit port or its parent is a
        known port box: aps report their clients through live/wireless,
        a switch's live table is its wired client list. When nothing is
        known about the parent yet the row reads as wireless - that is
        the bucket's home turf.
        """
        stas: list[dict] = []
        wired: list[dict] = []
        models: dict = {
            (normalize_mac(d.get("id")) or d.get("id")): d.get("model")
            for d in (self._poll_data or {}).get("devices") or []
            if isinstance(d, dict)
        }
        parent_is_ap = device_type(models.get(dev)) == DEVICE_TYPE_AP
        parent_known = dev in models
        for key in ("live", "wireless"):
            bucket = entry.get(key)
            if not isinstance(bucket, dict):
                continue
            for mac, info in bucket.items():
                if not isinstance(info, dict) or not normalize_mac(mac):
                    continue
                row = {k: v for k, v in info.items() if k not in ("mac", "id")}
                if "p" in info or "port" in info or (parent_known and not parent_is_ap):
                    wrow = {"id": mac, **row, "p": _port_int(info.get("p", info.get("port")))}
                    if wrow["p"] is not None:
                        wired.append(wrow)
                    else:
                        wrow.pop("p")
                        wired.append(wrow)
                else:
                    stas.append({"id": mac, **row})
        bucket = entry.get("wired")
        if isinstance(bucket, dict):
            for mac, info in bucket.items():
                if not isinstance(info, dict) or not normalize_mac(mac):
                    continue
                row = {k: v for k, v in info.items() if k not in ("mac", "id")}
                wrow = {"id": mac, **row, "p": _port_int(info.get("p", info.get("port")))}
                if wrow["p"] is not None:
                    wired.append(wrow)
                else:
                    wrow.pop("p")
                    wired.append(wrow)
        bucket = entry.get("ports")
        if isinstance(bucket, dict):
            for port_num, info in bucket.items():
                if not isinstance(info, dict):
                    continue
                mac = info.get("mac") or info.get("client")
                if not normalize_mac(mac):
                    continue
                row = {
                    k: v for k, v in info.items() if k not in ("mac", "client", "p")
                }
                wired.append({"id": mac, **row, "p": _port_int(port_num)})
        # an all-junk / macless push (traffic tables, placeholders) must
        # not wipe the device's previous rows; an explicitly empty
        # bucket IS a client table - the empty one
        empty_table = any(
            isinstance(entry.get(k), dict) and not entry.get(k) for k in _STATS_BUCKETS
        )
        if not stas and not wired and not empty_table:
            return None
        return {
            "ts": entry.get("ts") or entry.get("timestamp") or int(time.time()),
            "vaps": [{"stas": stas}] if stas else [],
            "wired": wired,
        }

    # -- persistence --

    def _make_known_key(self, mac: str) -> str:
        """One canonical key per client: normalized mac (12-hex, no colons)."""
        return normalize_mac(mac) or str(mac)

    async def async_persist_clients(self) -> None:
        """Save known clients to entry options."""
        self.hass.config_entries.async_update_entry(
            self.entry,
            options={**self.entry.options, "known_clients": dict(self._known_clients)},
        )

    def _schedule_persist(self, delay: float = 5.0) -> None:
        """Debounce persistence so bursts of presence don't spam config entries."""
        if self._persist_timer is not None:
            self._persist_timer.cancel()

        async def _do_persist() -> None:
            self._persist_timer = None
            await self.async_persist_clients()

        self._persist_timer = self.hass.loop.call_later(delay, lambda: self.hass.async_create_task(_do_persist()))

    async def async_shutdown(self) -> None:
        """Cancel the debounced persist timer, then let the base class stop.

        The timer's callback would otherwise fire after unload and write
        options on a config entry that has nothing listening anymore — and
        HA's test harness counts a dangling timer as a failure.
        """
        if self._persist_timer is not None:
            self._persist_timer.cancel()
            self._persist_timer = None
        await super().async_shutdown()

    # -- retention --

    def _prune_stale_clients(self) -> bool:
        """Drop known clients unseen longer than the retention window.

        Opt-in via client_retention_days (0 = never forget, today's
        behavior). Only *away* rows are considered: a live client is
        never dropped, and every new away stretch re-stamps `_last_seen`
        at the transition (see the poll loop), so a client that flaps
        off/on can't drift far enough into the window to be pruned while
        still in use.

        Away rows with no `_last_seen` stamp (saved before stamping
        existed) are stamped to *now* instead of deleted, so enabling
        retention never mass-deletes legacy entries on its first poll.

        Returns True when anything changed, so the caller schedules a
        persist.
        """
        deadline = time.time() - self._retention_days * 86400
        now = time.time()
        changed = False
        for key, known in list(self._known_clients.items()):
            if not known.get("_disconnected"):
                continue
            last_seen = known.get("_last_seen")
            if last_seen is None or not isinstance(last_seen, (int, float)):
                # no stamp yet (rows saved before stamping existed) or a
                # hand-edited junk one: stamp to *now* instead of
                # deleting, so enabling retention never mass-deletes
                # legacy entries on its first poll
                known["_last_seen"] = now
                changed = True
            elif last_seen < deadline:
                del self._known_clients[key]
                changed = True
        return changed

    # -- poll --

    async def _async_update_data(self) -> dict:
        # two cadences on one repeating tick: the REST poll (site state,
        # site list, ssids, filters) and sites/stats. Both default to 5
        # minutes, so with defaults every tick is a full pass; shorten
        # the stats interval and the ticks in between refresh only the
        # live stats rows, carried into the last full payload.
        now = self._clock()
        due_poll = self._last_poll is None or now - self._last_poll >= self._poll_interval
        due_stats = (
            self._last_stats is None or now - self._last_stats >= self._stats_interval
        )
        # while the broker is connected it owns the live rows: the
        # devices push their client tables and _ingest_mqtt_stats folds
        # them into _last_stats_payload, so the REST sites/stats POST
        # only runs when the push channel cannot deliver - broker refused,
        # token no longer renewable, or a local controller (no mqtt at
        # all). the stamp keeps its last REST value while mqtt is up, so
        # the moment it drops the first due tick picks the REST cadence
        # back up.
        mqtt_up = self._mqtt is not None and self._mqtt.connected
        if mqtt_up and self._mqtt_last_rx is None:
            self._mqtt_last_rx = now
        if mqtt_up and self._mqtt_last_rx is not None:
            silent_for = now - self._mqtt_last_rx
            if silent_for > MQTT_STALE_SECS:
                # the broker claims to be connected but has delivered nothing
                # for MQTT_STALE_SECS: treat the push channel as down (REST
                # sites/stats resume) and force one reconnect per window; the
                # first successful message re-opens the channel in
                # _on_mqtt_message.
                _LOGGER.warning(
                    "alta_control: mqtt silent for %.0fs; REST stats fallback "
                    "on and forcing a reconnect",
                    silent_for,
                )
                mqtt_up = False
                if now - self._mqtt_nudged_at > MQTT_STALE_SECS / 2:
                    self._mqtt_nudged_at = now
                    await self._mqtt.async_nudge_reconnect()

        try:
            if due_poll:
                data = await self.client.async_fetch_site_data(self.site_id)
                self._last_poll = now
                # pristine shape, before the merge adds derived keys;
                # stats-only ticks copy this and merge into it
                self._poll_data = dict(data)
            elif self._poll_data is not None:
                data = dict(self._poll_data)
            else:  # pragma: no cover - min(poll, stats) always has one due
                data = {}

            if due_stats and not mqtt_up:
                self._last_stats_payload = await self.client.async_fetch_site_stats(
                    self.site_id
                )
                self._last_stats = now
            # a full pass with stats not due keeps the last stats rows
            # (the poll < stats-interval corner), a stats-only tick puts
            # fresh rows over the carried payload
            data["stats"] = self._last_stats_payload
        except AltaAuthError as err:
            raise ConfigEntryAuthFailed(str(err)) from err
        except AltaConnectionError as err:
            raise UpdateFailed(str(err)) from err

        # Diagnostic: surface what shape the poll arrived in. Once stable,
        # this is debug noise; keep it visible only as a debug entry.
        _LOGGER.debug(
            "alta_control poll: data keys=%s, devices=%d, clients=%d, known=%d",
            sorted(data.keys()) if isinstance(data, dict) else type(data).__name__,
            len(data.get("devices") or []) if isinstance(data, dict) else 0,
            len(data.get("clients") or []) if isinstance(data, dict) else 0,
            len(data.get("known_clients") or {}) if isinstance(data, dict) else 0,
        )

        # mark clients the poll still sees; anything mqtt-only or dropped
        # from the state response goes away
        live_macs = {normalize_mac(c.get("id") or c.get("mac")) for c in data.get("clients", [])}
        live_macs.discard(None)

        now = time.time()
        for mac, known in self._known_clients.items():
            flat = normalize_mac(mac) or mac
            if flat in live_macs:
                known["_disconnected"] = False
                # last ACTIVE moment: every sighting re-stamps, so the
                # sensor tracks when the client was last on the network,
                # not just when it dropped off
                known["_last_seen"] = now
            elif not known.get("_disconnected"):
                # first poll that lost them: that's the away moment, stamp
                # last_seen here and only here
                known["_disconnected"] = True
                known["_last_seen"] = now
            merged = next(
                (c for c in data["clients"] if (normalize_mac(c.get("id") or c.get("mac")) or c.get("id")) == flat),
                None,
            )
            if merged:
                merged.update({k: v for k, v in known.items() if k != "_disconnected"})

        # union: polled clients + known-but-away ones
        clients = list(data.get("clients", []))
        seen = {normalize_mac(c.get("id") or c.get("mac")) for c in clients}
        seen.discard(None)

        # live rows from /sites/stats: carries ip + which device each
        # client hangs off. merge into the config rows; config rows win
        # on policy fields, stats rows win on presence (ip, parent, live).
        stats_clients = extract_clients_from_stats(data.get("stats"), data.get("devices", []))
        data["stats_clients"] = stats_clients
        # refresh the site topology the mqtt port-table guard uses (see
        # _ingest_presence): which ports lead to another known device
        self._stats_edge_ports = edge_ports_from_stats(data.get("stats"), data.get("devices", []))
        self._device_mac_ids = {normalize_mac(d.get("id")) or d.get("id") for d in data.get("devices", [])}
        stats_by_mac = {normalize_mac(c.get("id") or c.get("mac")): c for c in stats_clients}
        for config_row in clients:
            norm = normalize_mac(config_row.get("id") or config_row.get("mac"))
            live = stats_by_mac.get(norm)
            if live:
                config_row["_live"] = True
                if live.get("_via_direct"):
                    # a direct sighting is the physical access port — stamp
                    # it. a forwarding-only sighting (the client seen from
                    # an upstream device on its transit port) would flap
                    # parent+port every poll with the server's blob order,
                    # so the last authoritative values survive
                    config_row["_parent_device_id"] = live.get("_parent_device_id")
                    if live.get("_port") is not None:
                        # which port the wired client hangs off —
                        # without this the "Connected via" sensor drops the
                        # port for every client the config table knows
                        config_row["_port"] = live["_port"]
                if self._stat_feed and live.get("_via_direct"):
                    config_row["wired"] = live["wired"]
                    if live["wired"]:
                        config_row.pop("_sig", None)
                    else:
                        config_row.pop("_port", None)
                        if live.get("_sig") is not None:
                            config_row["_sig"] = live["_sig"]
                if live.get("ip"):
                    config_row["ip"] = live["ip"]
                if live.get("name") and not config_row.get("name"):
                    config_row["name"] = live["name"]
        # stats-only clients (connected but never configured) are new
        # devices: add them so the device tracker picks them up. a
        # forwarding-only sighting has no trustworthy parent/port — track
        # the client, not the guess.
        for norm, live in stats_by_mac.items():
            if norm not in seen:
                row = dict(live)
                row.pop("_via_direct", None)
                if not live.get("_via_direct"):
                    row.pop("_parent_device_id", None)
                    row.pop("_port", None)
                clients.append(row)
                seen.add(norm)

        for mac, known in self._known_clients.items():
            if (normalize_mac(mac) or mac) not in seen:
                clients.append(dict(known))
        data["clients"] = clients

        # fold poll-seen clients into the known set so they persist across
        # restarts even when MQTT is down (previously only MQTT sightings
        # landed here, so with the broker refusing auth presence was lost).
        # Only persist when the fold actually changed something — the poll
        # runs every 60s and an unchanged fold would broadcast a config
        # entry update on every cycle.
        folded = 0
        for client in clients:
            mac = client.get("id") or client.get("mac")
            if not mac:
                continue
            key = self._make_known_key(mac)
            known = self._known_clients.get(key)
            if known is None:
                self._known_clients[key] = dict(client)
                folded += 1
                continue
            for k, v in client.items():
                if v is not None and known.get(k) != v:
                    known[k] = v
                    # the last-active stamp moves on every sighting: fold it
                    # in without counting it, or every poll would schedule a
                    # persist for a value that only the display reads
                    if k != "_last_seen":
                        folded += 1
            if known.get("_disconnected") and mac not in {c.get("id") if c.get("id") else c.get("mac") for c in data.get("clients", [])}:
                known.pop("_disconnected", None)
                folded += 1
        if folded:
            self._schedule_persist()

        # retention pass (opt-in): drop known clients unseen past the
        # window. after the fold (freshly folded clients are live and so
        # exempt) and BEFORE the snapshot below, so pruned entries don't
        # linger in the persisted/visible known set. a mid-session prune
        # leaves its per-client entities zombie (find_client -> None ->
        # away) until the next reload; entity cleanup on reload is how
        # they go away, no live unregistration here.
        if self._retention_days > 0 and self._prune_stale_clients():
            self._schedule_persist()

        # snapshot AFTER the fold — entities read data["known_clients"],
        # a pre-fold snapshot lags (empty) by a whole poll cycle
        data["known_clients"] = dict(self._known_clients)

        # firmware versions come from alta's distribution server, keyed by
        # model number. best effort, an outage here shouldn't fail the poll.
        # rides the poll cadence (slow stuff): a stats-only tick reuses the
        # last lookup instead of re-reading the CDN every minute.
        if due_poll:
            self._last_firmware = await self._async_fetch_firmware()
            self._last_notes = await self._async_fetch_release_notes()
        data["firmware"] = self._last_firmware
        data["release_notes"] = self._last_notes

        # If the REST poll renewed the token (refresh-then-SRP), push the fresh
        # token to the MQTT connection so it reconnects with valid auth instead
        # of silently keeping a dead websocket (was the rc=5 / dead-presence bug).
        if self._mqtt is not None:
            tok = self.client.token
            if tok and tok != self._mqtt_token:
                self._mqtt_token = tok
                _LOGGER.debug("token renewed, pushing to mqtt")
                try:
                    await self._mqtt.async_update_token(tok)
                except Exception:  # noqa: BLE001 - never let a poll fail over mqtt
                    _LOGGER.warning("mqtt token update failed", exc_info=True)

        # persist a refresh token minted by the SRP fallback, so the next
        # restart/reload renews with it instead of logging in again and
        # rotating it out from under anything else watching the account
        new_rt = getattr(self.client, "new_refresh_token", None)
        if new_rt and new_rt != self._persisted_refresh_token:
            self._persisted_refresh_token = new_rt
            self.hass.async_create_task(self._persist_refresh_token(new_rt))

        return data

    async def _persist_refresh_token(self, token: str) -> None:
        """Save the latest refresh token to .storage, keyed by entry id.

        Fire-and-forget from the poll; storage problems must never take
        the data flow down with them.
        """
        store = self._token_store
        if store is None:  # created lazily: self.hass only exists after super().__init__
            store = Store(self.hass, 1, DOMAIN)
            self._token_store = store
        try:
            saved = await store.async_load()
            if not isinstance(saved, dict):
                saved = {}
            saved[self.entry.entry_id] = token
            await store.async_save(saved)
            _LOGGER.debug("alta_control: refresh token persisted (entry %s)", self.entry.entry_id)
        except Exception:  # noqa: BLE001
            _LOGGER.warning("alta_control: could not persist refresh token", exc_info=True)

    @property
    def mqtt_silent_secs(self) -> float | None:
        """Seconds since the broker last delivered a message.

        None when push is off (local controller) or paho reports itself
        disconnected - anything else is the age of the newest delivery on
        the stamp the watchdog also uses. The update platform consults it
        before choosing the mqtt upgrade route: a wedged session reports
        connected while delivering nothing, and an upgrade published into
        it reaches no device.
        """
        if self._mqtt is None or not self._mqtt.connected:
            return None
        if self._mqtt_last_rx is None:
            return None
        return self._clock() - self._mqtt_last_rx

    async def _async_fetch_release_notes(self) -> dict[str, dict]:
        """Per-device-type release notes from the forum threads.

        Each thread's first post lists releases newest first under version
        headings; every section is converted to markdown (structure intact)
        keyed by version, so an update card can show the changelog of the
        exact release it is offering."""
        import aiohttp
        from homeassistant.helpers.aiohttp_client import async_get_clientsession

        from .const import RELEASE_NOTE_THREADS

        session = async_get_clientsession(self.hass)
        result: dict[str, dict] = {}
        try:
            async with asyncio.timeout(30):
                for group, thread in RELEASE_NOTE_THREADS.items():
                    url = thread.get("url") or ""
                    if not url:
                        continue
                    try:
                        payload = await _fetch_release_thread(
                            session, url, thread.get("fallback_id")
                        )
                        if not payload:
                            continue
                        posts = ((payload or {}).get("post_stream") or {}).get("posts") or []
                        if not posts:
                            continue
                        cooked = posts[0].get("cooked") or ""
                        if not cooked:
                            continue
                        heading_re = re.compile(r"<h[23][^>]*>(.*?)</h[23]>", re.DOTALL)
                        pieces = heading_re.split(cooked)
                        if len(pieces) < 3:
                            continue
                        sections: dict[str, str] = {}
                        for idx in range(1, len(pieces) - 1, 2):
                            heading = re.sub(r"<[^>]+>", "", pieces[idx]).strip()
                            version = heading.split(" ")[0].strip().lower()
                            body = _html_to_markdown(pieces[idx + 1])
                            if version and body:
                                sections[version] = body[:5000]
                        if not sections:
                            continue
                        latest = re.sub(r"<[^>]+>", "", pieces[1]).strip().split(" ")[0].lower()
                        result[group] = {
                            "latest_version": latest,
                            "sections": sections,
                            "url": url,
                        }
                    except Exception as err:  # noqa: BLE001 - one thread failing is fine
                        _LOGGER.debug("release notes for %s failed: %s", group, err)
        except asyncio.TimeoutError:
            pass
        return result


    async def _async_fetch_firmware(self) -> dict[str, str]:
        """Latest firmware per model from dl.alta.inc."""
        from homeassistant.helpers.aiohttp_client import async_get_clientsession

        from .const import FIRMWARE_DISTRIBUTION_URL

        import aiohttp

        result: dict[str, str] = {}
        try:
            async with asyncio.timeout(15):
                # reuse HA's shared session — a per-poll ClientSession spun
                # up a fresh connector (and resolver, pycares under aiodns)
                # every cycle for a one-shot metadata read
                session = async_get_clientsession(self.hass)
                resp = await session.get(
                    f"{FIRMWARE_DISTRIBUTION_URL}/public.json",
                    timeout=aiohttp.ClientTimeout(total=10),
                )
                if resp.status != 200:
                    return result
                distributions = (await resp.json(content_type=None)).get("distributions", [])
                for dist in distributions or ["ap", "switch", "router"]:
                    r = await session.get(
                        f"{FIRMWARE_DISTRIBUTION_URL}/{dist}.json",
                        timeout=aiohttp.ClientTimeout(total=10),
                    )
                    if r.status == 200:
                        models = (await r.json(content_type=None)).get("models", {})
                        result.update(models)
        except Exception as err:  # noqa: BLE001 - missing firmware info is fine
            _LOGGER.debug("firmware lookup failed: %s", err)
        return result




class _HtmlToMarkdown(HTMLParser):
    """Minimal discourse-HTML reader that keeps the post's structure as
    markdown: bullet/numbered lists keep their nesting and line breaks,
    bold/italic/code keep their markers, paragraphs survive. Formatting
    that vanishes into a text blob makes the release notes unreadable."""

    _BLOCKS = {"p", "div", "h1", "h2", "h3", "h4", "h5", "h6", "tr", "blockquote", "aside"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self._lists: list[str] = []
        self._counts: list[int] = []
        self._inline: str | None = None
        self._in_pre = False
        self._pad = 0
        self._at_marker = False  # a list marker was just emitted, text pending

    def _padnl(self, n: int) -> None:
        self._pad = max(self._pad, n)

    def _flush_pad(self) -> None:
        if self._at_marker:
            # a bullet marker waits for its text: a surrounding <p> must not
            # break the marker off onto its own line
            self._pad = 0
        if self._pad and self.out:
            self.out.append("\n" * self._pad)
        self._pad = 0

    def handle_starttag(self, tag, attrs):  # noqa: ARG002
        padnl = 1 if tag not in self._BLOCKS else 2
        if tag in ("ul", "ol"):
            self._lists.append(tag)
            self._counts.append(0)
            padnl = 0 if self._out_ends_with_marker() else 2
        elif tag == "li":
            padnl = 0 if self._out_ends_with_marker() else 1
        elif tag == "strong" or tag == "b":
            self._inline = self._inline if self._inline == "**" else "**"
        elif tag == "em" or tag == "i":
            self._inline = self._inline if self._inline == "*" else "*"
        elif tag in ("code", "kbd"):
            self._inline = self._inline if self._inline == "`" else "`"
        elif tag == "pre":
            self._in_pre = True
            padnl = 2
        elif tag == "br":
            self.out.append("" if self._lists else "\n")
            return
        self._padnl(padnl)

    def handle_endtag(self, tag):
        if tag in ("ul", "ol"):
            if self._lists:
                self._lists.pop()
                self._counts.pop()
            self._padnl(1)
        elif tag == "li":
            self._padnl(0 if self._at_marker else 1)
        elif tag in ("strong", "b") and self._inline == "**":
            self._inline = None
        elif tag in ("em", "i") and self._inline == "*":
            self._inline = None
        elif tag in ("code", "kbd") and self._inline == "`":
            self._inline = None
        elif tag == "pre":
            self._in_pre = False
            self._padnl(2)
        elif tag in self._BLOCKS:
            self._padnl(2)

    def handle_data(self, data):
        if not data.strip() and not self._in_pre:
            data = " " if data.strip() == "" and data.strip("\n") == "" else ""
        text = data
        if self._inline:
            text = f"{self._inline}{text.strip()}{self._inline}" if text.strip() else text
        if not text.strip() and not self._in_pre:
            return
        self._flush_pad()
        if self._lists and (not self.out or self.out[-1].endswith("\n") or self._at_marker):
            indent = "  " * max(len(self._lists) - 1, 0)
            if self._lists[-1] == "ol":
                self._counts[-1] += 1
                marker = f"{self._counts[-1]}. "
            else:
                marker = "- "
            self.out.append(indent + marker)
            self._at_marker = True
        self.out.append(text)
        self._at_marker = False

    def _out_ends_with_marker(self) -> bool:
        return bool(self.out) and self.out[-1] in ("- ", "1. ") or self._at_marker

    def markdown(self) -> str:
        raw = "".join(self.out)
        lines = [ln.rstrip() for ln in raw.splitlines()]
        md, blank = [], 0
        for ln in lines:
            if ln.strip():
                blank = 0
                md.append(ln)
            else:
                blank += 1
                if blank == 1 and md:
                    md.append("")
        return "\n".join(md).strip() + "\n"


def _html_to_markdown(cooked: str) -> str:
    """Discourse cooked-HTML to markdown, preserving list/bold/italic/code
    structure (the release notes are bullet-heavy; flattening them into one
    run-on sentence is what the first cut did and it read badly)."""
    import html as html_mod

    parser = _HtmlToMarkdown()
    try:
        parser.feed(cooked)
        parser.close()
    except Exception:  # noqa: BLE001 - a malformed post still produces something
        return re.sub(r"<[^>]+>", " ", cooked).strip()
    return html_mod.unescape(parser.markdown())


async def _fetch_release_thread(session, url: str, fallback_id: int | None = None):
    """Read a release-notes topic json, trying the human slug url first and
    the numeric topic id second (slug reads 404 for anonymous clients even
    when the topic is public)."""
    import aiohttp

    candidates = [f"{url}.json"]
    if fallback_id:
        candidates.append(f"{url.rsplit('/t/', 1)[0]}/t/{fallback_id}.json")
    for candidate in candidates:
        try:
            # no follows/allow_redirects flag on purpose: aiohttp renamed it
            # across versions and neither spelling is portable inside HA —
            # the direct .json reads do not redirect, and slug 404s fall
            # through to the numeric topic id candidate
            resp = await session.get(
                candidate,
                timeout=aiohttp.ClientTimeout(total=12),
            )
            if resp.status == 200:
                return await resp.json(content_type=None)
        except Exception as err:  # noqa: BLE001 - the next candidate runs regardless
            _LOGGER.debug("release-thread read failed for %s: %s", candidate, err)
    return None


async def _update_listener(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Options changed: reload the entry.

    Retention and platform-level gating (select.py's LED toggle) take
    effect during coordinator/platform setup, so a reload is how they
    apply mid-session. The reload is safe for known_clients:
    async_unload_entry persists the coordinator's map into options
    first, and options survive a reload — that's the point of keeping
    this data in options at all.

    Skip when no set-up-relevant option moved: the debounced
    known_clients persist rides the same async_update_entry fire path,
    and without this check every client blip that persists options
    would tear all platforms + mqtt down and re-setup them.
    """
    data: AltaData | None = hass.data.get(DOMAIN, {}).get(entry.entry_id)
    if data is not None:
        tuned_now = {
            CONF_POLL_INTERVAL: poll_interval_from_options(entry.options),
            CONF_STATS_INTERVAL: stats_interval_from_options(entry.options),
            CONF_CLIENT_RETENTION_DAYS: client_retention_from_options(entry.options),
            CONF_LED_SELECTS: led_selects_enabled(entry),
        }
        if tuned_now == data.coordinator._applied_options:
            # only runtime state (known_clients) moved
            _LOGGER.debug("no tuned option changed; not reloading %s", entry.entry_id)
            return
    hass.async_create_task(hass.config_entries.async_reload(entry.entry_id))


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up Alta Control from a config entry."""
    if entry.data.get(CONF_CONTROLLER_TYPE) == CONTROLLER_LOCAL:
        client = build_local_client(
            hass,
            base_url=entry.data[CONF_LOCAL_BASE_URL],
            username=entry.data[CONF_USERNAME],
            password=entry.data[CONF_PASSWORD],
        )
    else:
        # seed the persisted refresh token (if any) so setup renews instead
        # of always rotating with a fresh SRP login
        token_store = Store(hass, 1, DOMAIN)
        saved_tokens = await token_store.async_load()
        if not isinstance(saved_tokens, dict):
            saved_tokens = {}
        # boot-time hygiene: scrub tokens for entry ids that no longer exist
        # (a deleted entry can no longer reach its async_remove_entry scrub,
        # and a live Cognito-refreshable token keyed to a dead id must not
        # keep sitting on disk)
        live_ids = {e.entry_id for e in hass.config_entries.async_entries(DOMAIN)}
        stale = [k for k in saved_tokens if k not in live_ids]
        if stale:
            for k in stale:
                saved_tokens.pop(k, None)
            await token_store.async_save(saved_tokens)
        refresh_seed = saved_tokens.get(entry.entry_id) or entry.data.get(
            CONF_MFA_REFRESH_TOKEN
        )
        client = build_cloud_client(
            hass,
            email=entry.data[CONF_EMAIL],
            password=entry.data[CONF_PASSWORD],
            refresh_token=refresh_seed,
        )
        if refresh_seed and not saved_tokens.get(entry.entry_id):
            # token minted by an MFA login in the config flow: file it for
            # this entry so renewals never need another code
            saved_tokens[entry.entry_id] = refresh_seed
            await token_store.async_save(saved_tokens)

    try:
        await client.async_login()
    except AltaAuthError as err:
        raise ConfigEntryAuthFailed(str(err)) from err
    except AltaConnectionError as err:
        raise ConfigEntryNotReady(str(err)) from err

    coordinator = AltaCoordinator(hass, entry, client)
    await coordinator.async_config_entry_first_refresh()

    # Note: site/AP/client devices use the deprecated `via_device=(DOMAIN,
    # id)` tuple form. HA's `async_get_or_create` resolves that identifier
    # set against an already-registered device in the same config entry
    # (preferring same-domain, then any). The first entity to register
    # becomes the "hub" automatically, and subsequent entities link to
    # its resolved device id.

    data = AltaData(coordinator, None)
    hass.data.setdefault(DOMAIN, {})[entry.entry_id] = data

    # standard options-reload hook: a saved options flow runs
    # _update_listener, which reloads so the new options apply
    entry.async_on_unload(entry.add_update_listener(_update_listener))

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)

    # mqtt after platforms so trackers exist to receive the first pushes.
    # local controllers have no push channel; their start returns None and
    # the coordinator just stays poll-only.
    data.mqtt = await coordinator.async_start_mqtt()

    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok:
        data: AltaData = hass.data[DOMAIN].pop(entry.entry_id)
        # shutdown cancels a pending debounced persist; the final save below
        # is still wanted, that's the last known-client state to keep
        await data.coordinator.async_shutdown()
        await data.coordinator.async_stop_mqtt()
        await data.coordinator.async_persist_clients()
    return unload_ok


async def async_remove_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Drop the entry's persisted refresh token from the shared .storage file.

    Leaving it behind would keep a live (Cognito-refreshable) token scoped to a
    deleted entry id on disk; the next entry to reuse that id would inherit a
    working cloud session it never authenticated for.
    """
    store = Store(hass, 1, DOMAIN)
    tokens = await store.async_load()
    if isinstance(tokens, dict) and entry.entry_id in tokens:
        tokens.pop(entry.entry_id, None)
        await store.async_save(tokens)
