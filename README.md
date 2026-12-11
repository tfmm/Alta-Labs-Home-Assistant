# Alta Labs for Home Assistant

<p align="center">
  <img src="assets/brands/icon.png" width="180" alt="Alta Control">
</p>

[![ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/E4L72ADLEP)

A Home Assistant integration for Alta Labs network gear. It covers access
points, switches and routers. It also tracks every client connected
through them.

It talks to the Alta cloud at `manage.alta.inc`, or to an on-prem Alta
Control controller. Devices and clients come in as normal Home Assistant
entities. A client that leaves the network goes Away and keeps its
device card.

Unofficial. Not affiliated with, sponsored by, or endorsed by Alta Labs /
Alta Networks. The Alta Labs logo above only identifies what this
integration connects to. It is provided by and for the community and
does not imply partnership. All integration code here is the work of
this project's contributors.

The integration talks to the same controller the web dashboard uses.
When the API changes, the integration needs an update too.

## Features

- Works against the Alta cloud or an on-prem Alta Control controller.
  Both support reauth.
- Mirrors the controller layout: site, network devices, clients. All
  are linked, so device cards roll up correctly.
- Known clients persist across restarts. A client that drops off the
  network goes Away and keeps its device card. An optional retention
  window drops clients unseen for N days. Off by default.
- Per-port PoE switches only appear on ports that can carry power.
  Per-port LED color selects are optional. WiFi SSIDs have on/off
  switches.
- Every device gets a firmware update entity. Install pushes the same
  message the dashboard's update button does.

### Entities

| Platform | What you get |
|----------|--------------|
| `sensor` | Status, uptime, firmware per device; connection, IP, signal strength, last seen, "connected via" per client; site totals (clients, SSIDs, VLANs, VPN devices, content filter) |
| `binary_sensor` | Connectivity per device |
| `device_tracker` | One tracker per known client, home/away |
| `switch` | WiFi SSIDs on/off; PoE per switch port |
| `select` | LED color per switch port (optional, on by default) |
| `update` | Firmware per device |

## Installation

### HACS

[![hacs-badge](https://img.shields.io/badge/HACS-Custom-41BDF5.svg)](https://github.com/hacs/integration)

1. Install [HACS](https://hacs.xyz).
2. The button below adds the repository to Home Assistant in one click:

   [![Open your Home Assistant instance and add this repository to your
   HACS.](https://my.home-assistant.io/badges/marketplace_repository.svg)](https://my.home-assistant.io/redirect/marketplace_repository/?owner=MadDucks&repository=Alta-Labs-Home-Assistant&category=Integration)

   HACS → Integrations → ⋮ → Custom repositories

   The button does not work for everyone right now. Use the manual path
   in step 3 if it fails.
3. Manual path: HACS → Integrations → ⋮ → Custom repositories.
   Repository: `https://github.com/MadDucks/Alta-Labs-Home-Assistant`.
   Category: `Integration`.
4. Install Alta Control and restart Home Assistant when prompted.

### Manual

Copy `custom_components/alta_control/` from this repository into your
config's `custom_components/` directory. Then restart Home Assistant.

## Configuration

### Create a dashboard account for Home Assistant

Before you pair the integration, create a dedicated user in your Alta
site. Go to <https://manage.alta.inc>, open Users, and add a user for
Home Assistant. Set a password for it.

Do not reuse your main account. Google sign-in will not work here. The
integration logs in with a username and password, so the account needs
a real password. If something goes wrong later, you can remove that one
user without touching your own dashboard login.

1. Settings → Devices & Services → Add Integration → Alta Control
2. Pick Alta Labs cloud or Local controller.
   - Cloud: the dedicated user's email and password. That is the same
     login `manage.alta.inc` uses. Google sign-in is not supported.
   - Local: the controller address, for example `https://192.168.1.1`.
     The self-signed certificate is accepted by default. Use the local
     account you made during controller setup.
3. Pick the site.

Alta rotates its auth tokens. When a token comes back rejected, the
integration re-runs the full login on its own. You should not have to
re-auth.

### Options

Settings → Alta Control → Configure:

| Option | Default | What it does |
|--------|---------|--------------|
| Poll interval | 300 s | REST poll cadence (10–600 s): site state, site list, SSIDs, filters. |
| Sites stats interval | 300 s | `sites/stats` poll cadence, floor 60 s. This is the one REST call that carries live client rows. While the cloud MQTT feed is connected, the devices push these rows themselves and the call is skipped. On-prem controllers get the same rows from their own MQTT broker. The cadence only governs the fallback when the broker is down. |
| Forget clients unseen for N days | 0 (never) | Drops away-clients whose last-seen is older than the window. |
| Per-port LED color selects | on | Turn it off to skip the one-select-per-port flood on big switches. |

## Troubleshooting

- Diagnostics are per entry and heavily redacted. MACs, IPs, names and
  credentials are scrubbed.
- Client trackers need the MQTT push feed for realtime presence.
  Without it, presence follows the REST poll. Still correct, just
  choppier. The push connection uses `paho-mqtt`, which ships with the
  integration. LZ4-compressed stats frames only parse if `lz4` is
  installed in the container. Without it the frames are skipped and
  presence runs on the REST poll.
- For poll and token detail, set the logger to debug for
  `custom_components.alta_control` (`configuration.yaml`):

```yaml
logger:
  default: warning
  logs:
    custom_components.alta_control: debug
```

## Developing

```bash
python -m venv .venv
. .venv/bin/activate
pip install homeassistant pytest-homeassistant-custom-component
python -m pytest
```

The test suite is 98 tests against coordinator fakes. No live
controller needed. `docs/MQTT.md` covers the broker wire protocol and
the reconnect rules, for anyone extending the push side.

## Trademarks

Alta Labs and the Alta mark are trademarks of Alta Networks. The logo
here identifies the hardware this project integrates with. That use is
not sanctioned or endorsed by Alta Networks. If you represent Alta
Networks and want the branding changed, open an issue.

## License

[MIT](LICENSE)
