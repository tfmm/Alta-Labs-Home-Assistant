"""Constants for the Alta Control integration."""

import random

DOMAIN = "alta_control"

MANUFACTURER = "Alta Labs"

# cloud controller (manage.alta.inc) or on-prem Alta Control controller
CONTROLLER_CLOUD = "cloud"
CONTROLLER_LOCAL = "local"

CONF_SITE_ID = "site_id"
CONF_CONTROLLER_TYPE = "controller_type"
CONF_LOCAL_BASE_URL = "local_base_url"
CONF_USERNAME = "username"  # same key name homeassistant.const uses

# secondfactor flow: the config form key for the login code, and the entry
# data key that carries the refresh token minted by an MFA login from the
# config flow into async_setup_entry (setup persists it into .storage and
# seeds the client from it, so the hosted first login is never re-asked)
CONF_MFA_CODE = "mfa_code"
CONF_MFA_REFRESH_TOKEN = "mfa_refresh_token"

# polling interval for the REST side. presence moves via mqtt push;
# the poll is the slow stuff (site state, site list, ssids, filters).
# sites/stats - the only REST call that is actually time sensitive (the
# live per-device client rows) - rides its own CONF_STATS_INTERVAL
# cadence alongside it.
UPDATE_INTERVAL = 300

# per-entry options (options flow): rest poll cadence, sites/stats
# cadence, how long to keep known clients that drop off the network, and
# whether per-port LED color selects get created at all
CONF_POLL_INTERVAL = "poll_interval"
CONF_STATS_INTERVAL = "stats_interval"
CONF_CLIENT_RETENTION_DAYS = "client_retention_days"
CONF_LED_SELECTS = "led_selects"

DEFAULT_POLL_INTERVAL = UPDATE_INTERVAL
DEFAULT_STATS_INTERVAL = UPDATE_INTERVAL
DEFAULT_CLIENT_RETENTION_DAYS = 0  # 0 = never forget (today's behavior)
DEFAULT_LED_SELECTS = True

# bounds for CONF_POLL_INTERVAL, enforced by the options flow schema;
# the coordinator re-validates so a hand-edited options blob can't
# wedge the timer
POLL_INTERVAL_MIN = 10
POLL_INTERVAL_MAX = 600

# CONF_STATS_INTERVAL floor (same schema-bound shape as the poll
# interval, same POLL_INTERVAL_MAX cap). The stats POST returns a row
# per device for the trailing 60s; asking faster than every minute
# hammers the controller without buying fresher data.
STATS_INTERVAL_MIN = 60

USER_POOL_ID = "us-east-1_4QbA7N3Uy"
CLIENT_ID = "24bk8l088t5bf31nuceoqb503q"

BASE_API_URL = "https://manage.alta.inc/api/"
MQTT_BROKER = "manage.alta.inc"
MQTT_PORT = 443

# How long the push channel may stay silent (no broker message at all) while
# paho still reports connected before the coordinator treats it as dead:
# REST sites/stats polling resumes and one forced reconnect is attempted per
# window. AWS closes idle websockets after ~60s and paho reconnects, so a
# healthy channel sees traffic well inside this window.
MQTT_STALE_SECS = 1200

# where alta publishes firmware metadata per device class
FIRMWARE_DISTRIBUTION_URL = "https://dl.alta.inc/do-not-distribute/fw"

DEVICE_TYPE_AP = "ap"
DEVICE_TYPE_SWITCH = "sw"
DEVICE_TYPE_ROUTER = "router"

# model number -> what kind of box it is. the API only gives a numeric
# model on devices.
DEVICE_MODEL_TYPES = {
    1: DEVICE_TYPE_AP,
    2: DEVICE_TYPE_AP,
    3: DEVICE_TYPE_SWITCH,
    4: DEVICE_TYPE_SWITCH,
    5: DEVICE_TYPE_SWITCH,
    6: DEVICE_TYPE_AP,
    7: DEVICE_TYPE_AP,
    8: "controller",
    9: "controller",
    10: DEVICE_TYPE_ROUTER,
    11: DEVICE_TYPE_AP,
    12: DEVICE_TYPE_SWITCH,
    13: DEVICE_TYPE_SWITCH,
    14: DEVICE_TYPE_AP,
}

# Friendly model names per Alta's device table, as the alta.com web
# client renders them. Used for device cards and the firmware upgrade
# publish URL. Model 14 was added in a later FW rev and has no public
# name yet, so it falls back to "Model {n}".
DEVICE_MODEL_NAMES: dict[int, str] = {
    1: "AP6-Pro",
    2: "AP6",
    3: "S8-POE",
    4: "S16-POE",
    5: "S24-POE",
    6: "AP6-Pro-Outdoor",
    7: "Summit A6",
    10: "Route10",
    11: "AP6W",
    12: "S12",
    13: "S48-APOE",
}


def model_name(model) -> str | None:
    """Human-readable model name. Returns None for unknown / controller ids."""
    if model is None:
        return None
    try:
        n = int(model)
    except (ValueError, TypeError):
        return None
    if n in (8, 9):
        return None  # controllers, not network devices
    return DEVICE_MODEL_NAMES.get(n) or f"Model {n}"


# Forum release-note threads per device type, fed to the update cards.
# release_url is the human-facing link the forum pages provide; when the
# slug form refuses anonymous .json reads (the switch and control threads
# do, while their numeric topic ids answer), the fetcher falls back to the
# fallback_id. The control thread only answers for logged-in members, so
# control boxes get no notes card with an anonymous fetch.
RELEASE_NOTE_THREADS: dict[str, dict] = {
    "router": {"url": "https://forum.alta.inc/t/route10-release-notes"},
    "ap": {"url": "https://forum.alta.inc/t/ap-release-notes"},
    # "sw" is what device_type() returns for switches per DEVICE_TYPE_SWITCH
    "sw": {"url": "https://forum.alta.inc/t/switch-release-notes", "fallback_id": 839},
    "control": {"url": "https://forum.alta.inc/t/control-release-notes"},
}

def firmware_filename(model, version: str) -> str:
    """Build the FW filename Alta's CDN serves. The CDN exposes one
    binary per (model, version) tuple, named `{model}-{version}.bin`.
    `model` is the integer Alta reports; `version` is the value from
    ap.json/sw.json/router.json (`firmwares[device.model]`)."""
    return f"{int(model)}-{version}.bin"

SWITCH_MODEL_PORT_COUNTS = {
    3: 8,   # S8-POE
    4: 16,  # S16-POE
    5: 24,  # S24-POE
    12: 12, # S12 (no poe)
    13: 48, # S48-POE
}

POE_CAPABLE_MODELS = {3, 4, 5, 13}


def device_type(model) -> str | None:
    """Map a numeric device model to a type string."""
    if model is None:
        return None
    try:
        return DEVICE_MODEL_TYPES.get(int(model))
    except (ValueError, TypeError):
        return None


def normalize_mac(mac: str | None) -> str | None:
    """Normalize a MAC to 12 uppercase hex chars, or None if it isn't one."""
    if not mac:
        return None
    clean = str(mac).replace(":", "").replace("-", "").replace(".", "").upper()
    if len(clean) == 12 and all(c in "0123456789ABCDEF" for c in clean):
        return clean
    return None


def poll_interval_from_options(options: dict | None) -> int:
    """Validated poll interval (seconds) from entry options.

    The options flow's schema enforces POLL_INTERVAL_MIN..MAX already;
    this re-validates so junk (a hand-edited options blob) or an
    out-of-range value falls back to the default instead of wedging the
    coordinator timer.
    """
    try:
        val = int((options or {}).get(CONF_POLL_INTERVAL, DEFAULT_POLL_INTERVAL))
    except (TypeError, ValueError):
        return DEFAULT_POLL_INTERVAL
    if POLL_INTERVAL_MIN <= val <= POLL_INTERVAL_MAX:
        return val
    return DEFAULT_POLL_INTERVAL


def stats_interval_from_options(options: dict | None) -> int:
    """Validated sites/stats interval (seconds) from entry options.

    Same re-validation as poll_interval_from_options: the options flow
    schema enforces STATS_INTERVAL_MIN..POLL_INTERVAL_MAX, this keeps a
    hand-edited junk blob from wedging the timer. The floor is 60, not
    10 - stats is the time-sensitive poll, but the POST answers with a
    row per device for the trailing 60s, so faster than that only buys
    request volume.
    """
    try:
        val = int((options or {}).get(CONF_STATS_INTERVAL, DEFAULT_STATS_INTERVAL))
    except (TypeError, ValueError):
        return DEFAULT_STATS_INTERVAL
    if STATS_INTERVAL_MIN <= val <= POLL_INTERVAL_MAX:
        return val
    return DEFAULT_STATS_INTERVAL


def poll_phase_offset(interval: int, anchor_second: int) -> float:
    """Whole seconds to shift a poll by, so installs do not line up.

    Home Assistant already jitters the refresh by a random fraction of a
    second (update_coordinator.py: `self._microsecond`) so two installs
    that start in the same second do not fire in the same millisecond.
    That is not enough for us: the next refresh is computed as
    `int(loop.time()) + self._microsecond + update_interval`, and
    `int(loop.time())` is a whole number of seconds. So every install
    whose poll stays under a second reaches the controller on the SAME
    second of the minute - 10:00:17 for one install is 10:05:17 for the
    next one, and for every other install that started near it too.

    The offset is uniform over the poll interval, so each install lands at
    its own random point inside every interval and the cadence does not
    drift - only the phase moves. The offset that would put the poll on
    second 0 of a minute is skipped: that is the second everybody would
    otherwise pick.

    `anchor_second` is the second of the minute the poll would land on
    without an offset.
    """
    interval = max(int(interval), 1)
    for _ in range(8):
        offset = random.randrange(0, interval)
        if (anchor_second + offset) % 60:
            return float(offset)
    # every candidate landed on second 0 (only possible with a tiny
    # interval) - take something that is not
    return float(random.randrange(1, max(interval, 2)))


def client_retention_from_options(options: dict | None) -> int:
    """Known-client retention window (days) from entry options.

    0 (the default) = never forget, which preserves today's behavior;
    a positive value opts into dropping known clients unseen longer
    than the window. Negative or junk falls back to the default.
    """
    try:
        val = int(
            (options or {}).get(CONF_CLIENT_RETENTION_DAYS, DEFAULT_CLIENT_RETENTION_DAYS)
        )
    except (TypeError, ValueError):
        return DEFAULT_CLIENT_RETENTION_DAYS
    if val >= 0:
        return val
    return DEFAULT_CLIENT_RETENTION_DAYS


def led_selects_enabled(entry) -> bool:
    """Per-port LED color selects on for this entry? Options toggle.

    Off spares a big PoE switch the 1-select-per-port entity flood
    (48 on an S48-POE, alongside its 48 PoE toggles); the options
    save's reload drops previously-created select entities.
    """
    return bool(
        (getattr(entry, "options", None) or {}).get(CONF_LED_SELECTS, DEFAULT_LED_SELECTS)
    )
