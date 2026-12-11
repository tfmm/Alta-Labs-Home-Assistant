"""Update entities: firmware-per-device.

Firmware entity (AltaDeviceUpdate): installed vs available firmware per
device; installs via the mqtt upgrade message while the cloud broker is
connected, falling back to the REST device/update route otherwise
(always the one an on-prem controller uses).
"""

from __future__ import annotations

import logging
import time
from typing import Any

from homeassistant.components.update import UpdateDeviceClass, UpdateEntity, UpdateEntityFeature
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import AltaData
from .client import AltaAuthError, AltaConnectionError
from .const import DOMAIN
from .const import (
    FIRMWARE_DISTRIBUTION_URL,
    MQTT_STALE_SECS,
    firmware_filename,
)
from .entity import AltaEntity, network_device_info

_LOGGER = logging.getLogger(__name__)


class AltaDeviceUpdate(AltaEntity, UpdateEntity):
    """Firmware update for one device."""

    _attr_has_entity_name = True
    _attr_device_class = UpdateDeviceClass.FIRMWARE
    _attr_supported_features = UpdateEntityFeature.INSTALL
    _attr_title = "Firmware update"

    def __init__(self, coordinator, device: dict, client) -> None:
        super().__init__(coordinator)
        self._device_id = device.get("id")
        self._client = client
        self._attr_unique_id = f"{self._device_id}-firmware-update"
        self._attr_device_info = network_device_info(coordinator, device)

    @property
    def device(self) -> dict | None:
        from .entity import find_device

        return find_device(self.coordinator, self._device_id)

    @property
    def installed_version(self) -> str | None:
        device = self.device or {}
        return device.get("version") or device.get("firmware")

    @property
    def latest_version(self) -> str | None:
        """Available version for this model from the firmware metadata."""
        device = self.device or {}
        model = device.get("model")
        if model is None:
            return self.installed_version
        firmware_map = self.coordinator.data.get("firmware") or {}
        available = firmware_map.get(str(model))
        if available is None and self.installed_version:
            # don't know better, claim current so we don't nag
            return self.installed_version
        return available or self.installed_version

    @property
    def in_progress(self) -> bool:
        device = self.device or {}
        return bool(device.get("updating"))

    # -- release notes (the forum changelog per product line) --

    def _release_notes(self) -> dict:
        from .const import device_type

        device = self.device or {}
        group = device_type(device.get("model")) or ""
        return (self.coordinator.data.get("release_notes") or {}).get(group) or {}

    def _release_text(self) -> str | None:
        """Changelog section for the version the card is offering."""
        notes = self._release_notes()
        if not notes:
            return None
        device = self.device or {}
        available = (self.coordinator.data.get("firmware") or {}).get(str(device.get("model")))
        target = available or self.installed_version
        sections = notes.get("sections") or {}
        text = sections.get(str(target or "").lower()) or sections.get(
            notes.get("latest_version")
        )
        if text:
            return text
        # nothing matched the heading pattern: keep the raw post head
        return None

    @property
    def release_url(self) -> str | None:
        return self._release_notes().get("url")

    @property
    def release_summary(self) -> str | None:
        text = self._release_text()
        if not text:
            return None
        return text[:252] + ("…" if len(text) > 252 else "")

    async def async_extra_state_attributes(self) -> dict[str, Any]:
        text = self._release_text()
        if not text:
            return {}
        notes = self._release_notes()
        return {
            "release_notes": text[:1800],
            "notes_version": notes.get("latest_version"),
        }

    async def async_install(self, version: str | None = None, backup: bool = False, **kwargs) -> None:
        """Tell the controller to push firmware now.

        HA calls this positionally as (version, backup): accept both so the
        update coordinator's invocation lands, and honor a caller-specified
        version when the firmware metadata map cannot resolve one.

        Two routes, picked by what this connection offers:

        - MQTT push (cloud, while the broker is connected): the web
          client publishes an upgrade message and the broker routes it
          to the device. This is the path verified against the live
          cloud broker):

              topic:   site/<site_id>/<device_id>
              payload: ^ + JSON({ upgrade, now, viewer, version, username, useremail })

          The `^` prefix marks the body as json.

        - REST fallback (`async_install_firmware`): POST device/update
          {"mid": <device_id>, "now": true} on whichever client we hold.
          The only route an on-prem controller has — local has no MQTT
          channel. The cloud dashboard's update button pushes over MQTT,
          so whether the cloud still answers device/update is unverified;
          MQTT-first keeps the proven path in front.

        On-prem controllers always take the REST route; cloud takes MQTT
        while connected and REST when not.
        """
        device = self.device or {}
        device_id = device.get("id")
        model = device.get("model")
        firmware_map = self.coordinator.data.get("firmware") or {}
        target_version = firmware_map.get(str(model)) or version
        if not (device_id and model and target_version):
            raise HomeAssistantError(
                f"missing upgrade metadata (model={model}, target={target_version});"
                " the dl.alta.inc firmware feed could not be read this cycle"
            )

        mqtt = self.coordinator._mqtt  # noqa: SLF001 - update is the only caller
        # the push channel only counts as a route when it is actually
        # delivering: a wedged session claims connected while silently
        # dropping everything, and an upgrade message published into it
        # never reaches the device. Stale (or absent) push -> REST route.
        silent = self.coordinator.mqtt_silent_secs
        published = None
        if (
            mqtt is not None
            and mqtt.connected
            and getattr(mqtt, "publishes_firmware", True)
            and (silent is None or silent <= MQTT_STALE_SECS)
        ):
            published = await self._async_install_mqtt(device_id, model, target_version, mqtt)
        if published is not True:
            await self._async_install_rest(device, target_version)
        await self.coordinator.async_request_refresh()

    async def _async_install_mqtt(self, device_id, model, target_version, mqtt) -> bool:
        """The proven cloud path: publish the upgrade message.

        Returns True only when paho accepted the publish (rc 0); anything
        else lets the caller fall through to the REST route."""
        url = f"{FIRMWARE_DISTRIBUTION_URL}/{firmware_filename(model, target_version)}"
        # Use the integration's runtime config (entry.data has the
        # login email; entry.options carries the original loginName when
        # available, fall back to email-prefix).
        username = self.coordinator.entry.data.get("username") or self.coordinator.entry.data.get(
            "email", ""
        ).split("@", 1)[0]
        useremail = self.coordinator.entry.data.get("email", "")
        payload = {
            "upgrade": url,
            "now": int(time.time() * 1000),
            "viewer": mqtt.client_id,
            "version": target_version,
            "username": username,
            "useremail": useremail,
        }
        topic = f"site/{self.coordinator.site_id}/{device_id}"
        # mqtt.publish is synchronous inside paho's thread context;
        # run it in the executor so we don't block the HA event loop.
        info = await self.hass.async_add_executor_job(mqtt.publish, topic, payload)
        rc = getattr(info, "rc", None)
        if rc and rc != 0:
            _LOGGER.info(
                "upgrade publish for %s failed (paho rc %s); falling back to REST",
                device_id, rc,
            )
            return False
        _LOGGER.info(
            "upgrade published via mqtt for %s -> %s (version %s)",
            device_id, url, target_version,
        )
        return True

    async def _async_install_rest(self, device: dict, target_version) -> None:
        """Fallback path: POST device/update. Used when there is no live
        mqtt channel — on-prem always, cloud only when the broker is down.

        The cloud indexes devices here by the opaque `mid`, NOT the mac
        `id` of the site-state rows: a payload keyed by id answers
        `400 "No such device"` (verified against the live cloud 2026-12-02),
        while the mid form returns 200 and the vendor resolves the latest
        firmware URL itself."""
        install_rest = getattr(self._client, "async_install_firmware", None)
        if install_rest is None:
            raise HomeAssistantError(
                "mqtt not connected and this client has no REST firmware "
                "install; cannot send upgrade"
            )
        device_id = device.get("mid") or device.get("id")
        _LOGGER.info(
            "upgrade requested via REST device/update for %s (version %s)",
            device_id, target_version,
        )
        try:
            await install_rest(device_id)
        except AltaAuthError as err:
            raise HomeAssistantError(f"firmware install rejected: {err}") from err
        except AltaConnectionError as err:
            raise HomeAssistantError(f"firmware install failed: {err}") from err


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """One firmware-update entity per device."""
    data: AltaData = hass.data[DOMAIN][entry.entry_id]
    coordinator = data.coordinator
    client = data.coordinator.client

    entities: list[UpdateEntity] = [
        AltaDeviceUpdate(coordinator, device, client)
        for device in coordinator.data.get("devices", [])
        if device.get("id")
    ]
    async_add_entities(entities)

    # devices the first refresh did not have yet (auth fallback races, slow
    # sites read, stats-only boot): keep re-creating until they show up,
    # the same way the switch platform listens for late arrivals
    seen: set[str] = {
        str(d["id"])
        for d in coordinator.data.get("devices", []) or []
        if d.get("id")
    }

    @callback
    def _async_sync_update_entities() -> None:
        """Add firmware entities for devices discovered after setup."""
        fresh: list[UpdateEntity] = []
        for device in coordinator.data.get("devices", []) or []:
            device_id = device.get("id")
            if not device_id or device_id in seen:
                continue
            seen.add(str(device_id))
            fresh.append(AltaDeviceUpdate(coordinator, device, client))
        if fresh:
            async_add_entities(fresh)

    coordinator.async_add_listener(_async_sync_update_entities)