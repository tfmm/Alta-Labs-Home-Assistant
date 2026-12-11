# MQTT: how it works

How `alta_control` talks to the Alta Labs cloud broker over MQTT — what
the wire protocol is, how auth survives, and what our client does about it.
Everything below was verified against the live broker (Oct 2026).

## 1. Transport and endpoint

- Broker: `manage.alta.inc`, **port 443**, MQTT tunneled over **WebSockets**
  with TLS (`wss://`). The TLS termination is the AWS IoT endpoint behind
  the dashboard's domain.
- paho is constructed with `transport="websockets"` and the WS path is set
  with `client.ws_set_options(path=...)`.
- The TLS setup (`client.tls_set()`) synchronously loads the OS default CA
  bundle and must run in an executor — never directly on the HA event loop.
  Same for the initial `client.connect()` (60s keepalive).
- Placeholder username: `username_pw_set("unilever", None)`. **Real auth
  does not use MQTT username/password at all** — it rides in the WS URL
  (see below). Do not set the token via `username_pw_set`; the broker
  rejects that with rc=5.

## 2. Auth: the id token in the URL

The client authenticates via an **AWS IoT custom authorizer** that
captures the Cognito *id* token from a query parameter:

```
/mqtt?x-amz-customauthorizer-name=DeviceAuth-prod
     &token=<urlquoted Cognito id token>
     &site=<site_id>&fe=web&version=1.0&ts=<epoch ms>&seq=<n>
```

Rules (probed against the live broker):

- The authorizer accepts the **id token** (rc=0) and rejects the **access
  token** (rc=5, not authorized). Only the id token goes in the URL.
- The id token expires after **1 hour** (Cognito default).
- paho websockets read the path **at connect time**. A paho auto-reconnect
  reuses the path that was baked in when the socket was first built.

That combination is what causes the classic failure:

> AWS closes idle WebSockets after ~60s → paho auto-reconnects with the
> old path → the id token in it is >1h old → broker refuses rc=5 every
> reconnect until a fresh token exists.

## 3. Reconnect survival (our fix)

`AltaMQTTClient` takes a `token_renew` async callback (wired to
`_CognitoAuth.async_renew_wrapper(hass)`). On connect it:

- rc=0 → logs "mqtt connected", subscribes to:
  - `viewer/<client_id>`
  - `site/<site_id>/<client_id>`
  - `site/<site_id>/<client_id>/#`
- rc=5 → schedules (via `loop.call_soon_threadsafe`, since the callback
  runs on paho's thread) `async_renew_and_reconnect()`:
  1. call `token_renew()` → fresh Cognito id token
  2. `self._token = token`
  3. `ws_set_options(path=self._build_path())` — rebuild path with new ts/seq
  4. `client.reconnect()`

The renewal is rate-limited to one per 60 seconds
(`_last_renew_ts`) so a non-token problem can't turn into a Cognito
hammer. MQTT is best-effort: a connect failure logs a warning and the
integration continues on REST polling.

## 4. Wire format of messages

Payloads are JSON with a leading byte marking the body type:

- `^` (0x5E) prefix → body is **JSON**. Used for commands **to** devices
  (e.g. firmware upgrade requests) and most small device→cloud messages.
- `$` (0x24) prefix (binary) → body is an **lz4 block**, common for large
  stats payloads. `_lz4_decompress` inflates it (1 MiB budget).
- chunked (`%`) and raw binary frames also occur in streams from the
  dashboard; the message handler dechunks them before passing upstream.

Client → device direction mirrors the dashboard web client's behavior.
Firmware install is the one command with a REST alternative —
POST `/device/update` `{"mid": <device_id>, "now": true}` — which is what
the original deployed build used and the only channel an on-prem
controller has. Whether the cloud still answers `device/update` today is
unverified (it sat as dead code for four weeks); the update entity
therefore prefers the MQTT publish and falls back to REST only when no
live mqtt channel exists.

## 5. Firmware upgrade publish (AltaDeviceUpdate)

When the cloud broker is connected, clicking *Install* on a device's
Update entity publishes:

```
topic:   site/<site_id>/<device_id>
payload: ^ + JSON({
    "upgrade":   "https://dl.alta.inc/do-not-distribute/fw/<model>-<version>.bin",
    "now":       <epoch ms>,
    "viewer":    <our mqtt client_id>,
    "version":   <target firmware version>,
    "username":  <dashboard login name>,
    "useremail": <dashboard login email>,
})
```

The device pulls the firmware binary from the CDN URL itself. The target
version comes from the coordinator's `firmware` map (model → latest
version). The publish runs in the executor (paho's `publish` is sync).

## 6. Operational facts

- Subscriptions are scoped under our own client id / site topics; the
  broker rejects a bare `#` but allows the scoped ones.
- Presence: devices flip `home`/`not_home` on pushed state messages, no
  manual polls needed.
- Every connect has a fresh `ts` + `seq` in the URL, so AWS IoT's
  replay-protection doesn't bounce a rebuilt session.
- Idle sockets die ~60s; frequent paho reconnects are *normal* and cheap,
  as long as each one carries a valid token path.
- Anything rc≠0 on connect that isn't 5 is logged and left alone — don't
  renew for those; the token isn't the problem.
## 7. On-prem controller broker

The on-prem controller serves its own broker at `wss://<controller>/mqtt`
(self-signed cert). It is the only source of live client data there:
`POST sites/stats` returns `{}` and `site/state` client rows are config only.

Differences from the cloud:

| | Cloud | On-prem |
|---|---|---|
| Authorizer | `DeviceAuth-prod` | `DeviceAuth-local` |
| `token` param | Cognito id token | token from `POST /api/account/login` |
| WS subprotocol | `mqtt` | `mqttv3.1` (as the web UI sends) |
| lz4 | block | frame (the C package is used when importable; a built-in
  pure-python decoder covers musl/alpine installs where no wheel exists) |
| Extra topics | none | `site/<site>`, `stat/<site>/#`, `rx/<site>/#` |

Devices push nothing until asked. Publishing `^{"stats":N}` to
`site/<site>/<device mid>` makes that device send one message per second for
N seconds on `stat/<site>/<mid>`. The client asks for 5s every 60s.

Each message is `$` + an lz4 frame of JSON shaped like a `sites/stats`
historical row: `id`, `period`, `ts`, `vaps[].stas[]` (`id`, `ip`, `sig`),
`wired[]` (`id`, `p`, `ip`, `uplink`). Rows with `period` other than
`seconds` are rollups and are ignored.

`site/<site>` carries a config snapshot that includes secrets (RADIUS and VPN
keys), so never log raw payloads.

Firmware installs stay on REST for on-prem controllers.
