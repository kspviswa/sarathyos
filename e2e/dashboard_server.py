#!/usr/bin/env python3
"""Serve the dashboard with a seeded SC fleet, for the screenshot pass.

This is the *real* dashboard server — :class:`DashboardChannel` from
``sarathy.channels.dashboard.server`` — bound to a loopback port, with the real
``/api/sc/*`` routes mounted on it. Nothing about the request path is faked:

* the fleet is written through :meth:`NodeRegistry.add` / :meth:`touch`, the same
  code path ``sarathy sc node add`` uses;
* health badges are computed by the gateway from ``last_seen`` and the watchdog
  grace, not asserted into the payload;
* the browser fetches over HTTP with a real pairing token.

What this file adds is the *seed*: a spread of nodes whose ``last_seen`` values
are chosen so all three health bands are on screen at once, and one endpoint the
screenshot harness uses to clear the registry for the empty-state shot. Both are
fixture data and fixture lifecycle — the components under test are unmodified.

One extra route is added that the shipped server does not have:
``POST /__harness/clear-nodes``. It is namespaced away from ``/api`` so it cannot
collide with a real endpoint, and it only ever runs when this harness is the
process — i.e. never in production.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import time
from pathlib import Path
from unittest.mock import MagicMock

from aiohttp import web
from loguru import logger

from sarathy.bus.queue import MessageBus
from sarathy.channels.dashboard.auth import DeviceRegistry
from sarathy.channels.dashboard.server import DashboardChannel
from sarathy.config.schema import DashboardConfig
from sarathy.sc.approvals import ApprovalRouter
from sarathy.sc.ledger import JobLedger
from sarathy.sc.registry import NodeRegistry

#: Watchdog grace the seeded fleet is scored against (spec section 9).
GRACE = 90.0

#: A capability set that looks like a real node: read-only plus one ask.
CAPS_READ = [
    {
        "name": "files.read",
        "version": "1.0.0",
        "kind": "tool",
        "risk": "auto",
        "schema": {},
        "state": "enabled",
        "scopes": ["/Users/viswa/ws"],
        "title": "Read a file",
    },
    {
        "name": "sys.info",
        "version": "1.0.0",
        "kind": "tool",
        "risk": "auto",
        "schema": {},
        "state": "enabled",
        "scopes": [],
        "title": "Host information",
    },
]
CAPS_ASK = CAPS_READ + [
    {
        "name": "files.write",
        "version": "1.0.0",
        "kind": "tool",
        "risk": "ask",
        "schema": {},
        "state": "enabled",
        "scopes": ["/Users/viswa/ws"],
        "title": "Write a file",
    }
]

#: (id, name, platform, arch, age_s, caps, grants, services, state)
SEED: list[tuple] = [
    (
        "home-mac",
        "home mac",
        "darwin",
        "arm64",
        4.0,                                  # online
        CAPS_ASK,
        [{"capability": "files.write", "mode": "session", "source": "telegram"}],
        [{"name": "searxng", "port": 8888, "type": "http", "registered": True, "running": True}],
        "online",
    ),
    (
        "pi-kitchen",
        "pi kitchen",
        "linux",
        "arm64",
        200.0,                                # stale: past the grace, inside 3x
        CAPS_READ,
        [],
        [{"name": "node_exporter", "port": 9100, "type": "http", "registered": False, "running": False}],
        "online",
    ),
    (
        "rpi-basement",
        "rpi basement",
        "linux",
        "arm64",
        9000.0,                               # offline: past 3x the grace
        CAPS_READ,
        [],
        [],
        "offline",
    ),
    (
        "studio-mac",
        "studio mac",
        "darwin",
        "arm64",
        2.0,                                  # online, but no capabilities yet
        [],
        [],
        [],
        "online",
    ),
]


def seed(registry: NodeRegistry) -> None:
    for node_id, name, platform, arch, age, caps, grants, services, state in SEED:
        registry.add(node_id, name=name, pairing_key=f"seed-{node_id}", note="seeded by the screenshot harness")
        registry.mark_paired(node_id, f"tok-{node_id}")
        node = registry.touch(
            node_id,
            platform=platform,
            arch=arch,
            version="0.1.0",
            capabilities_hash="sha256:" + node_id.ljust(8, "0")[:8] * 8,
            capabilities=caps,
            grants=grants,
            services=services,
        )
        # Age the node into its health band. Done by writing last_seen rather than
        # by lying about health, so the badge the UI renders is the gateway's own
        # computation from this timestamp.
        node.last_seen = time.time() - age
        registry._write(node)  # noqa: SLF001 — same-process fixture write
        if state == "offline":
            registry.mark_offline(node_id)


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=int(os.environ.get("SC_DASHBOARD_PORT", 18080)))
    parser.add_argument("--db", default=os.environ.get("SC_SEED_DB", "/tmp/sc-dash-nodes.db"))
    parser.add_argument("--pairing-key", default=os.environ.get("SC_DASHBOARD_PAIRING_KEY", "sara-shot"))
    args = parser.parse_args()

    workdir = Path(args.db).parent
    workdir.mkdir(parents=True, exist_ok=True)

    # The dashboard validates pairing keys against the on-disk config
    # (channels.dashboard.auth.load_pairing_keys reads the file, so a key added by
    # the CLI is honoured without a restart). A harness that skipped this would be
    # pairing against an in-memory value the real gateway never consults, so the
    # config is written exactly as `sarathy dashboard key add` would leave it.
    config_path = workdir / "config.json"
    config_path.write_text(
        json.dumps(
            {
                "channels": {
                    "dashboard": {
                        "enabled": True,
                        "host": "127.0.0.1",
                        "port": args.port,
                        "pairingKeys": [args.pairing_key],
                    }
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    config = DashboardConfig(
        enabled=True,
        host="127.0.0.1",
        port=args.port,
        streaming=False,
        pairing_keys=[args.pairing_key],
        # Empty, not None: the field is a list, and an empty allow-list means
        # "no source restriction", which is what a loopback harness wants.
        allow_from=[],
    )
    channel = DashboardChannel(
        config=config,
        bus=MagicMock(spec=MessageBus),
        session_manager=None,
        config_path=config_path,
        devices_path=workdir / "devices.json",
        runtime=None,
    )
    # The channel opens the real node DB through the sc module's default path; point
    # that at the scratch file so the harness never touches ~/.sarathy.
    os.environ["SC_REGISTRY_DB"] = args.db

    app = channel._build_app()  # noqa: SLF001 — the app the gateway serves

    registry: NodeRegistry = channel._sc_registry  # type: ignore[attr-defined]
    ledger = JobLedger(registry)
    registry._sc_ledger = ledger  # noqa: SLF001
    registry._sc_approvals_router = ApprovalRouter()  # noqa: SLF001
    # The listener lives on the channel, not the registry: the channel owns the
    # app and therefore the listener the SC nodes dial out to.
    channel._sc_listener.watchdog_grace_s = GRACE  # type: ignore[attr-defined]

    seed(registry)
    # A revoked node too: it is the one state with no revoke affordance, and a view
    # that mishandles it (a live-looking row, or a revoke button on a dead node)
    # would be a real defect.
    registry.add("old-thinkpad", name="old thinkpad", pairing_key="seed-thinkpad", note="retired")
    registry.mark_paired("old-thinkpad", "tok-thinkpad")
    registry.revoke("old-thinkpad")

    ledger.submit("job-sdd-042", "home-mac", "sdd", workspace="/Users/viswa/ws/decode")
    ledger.add_approval(
        {
            "id": "appr-demo-1",
            "node": "home-mac",
            "capability": "files.write",
            "scope": "/Users/viswa/ws/decode/spec.md",
            "reason": "files.write is risk=ask and has no active grant",
            "grant": {"capability": "files.write", "mode": "one"},
        }
    )

    # Screenshot-harness-only: clear the registry so the empty state can be shot.
    # Namespaced under /__harness/ so it cannot shadow a real route, and it only
    # exists because this process exists.
    async def clear_nodes(_request: web.Request) -> web.Response:
        for node in registry.list_nodes():
            registry.delete(node.id)
        return web.json_response({"ok": True, "remaining": len(registry.list_nodes())})

    app.router.add_post("/__harness/clear-nodes", clear_nodes)

    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", args.port)
    await site.start()

    fleet = registry.fleet_summary(GRACE)
    logger.info(
        "dashboard screenshot server on http://127.0.0.1:{} — fleet {} ({} online, {} stale, {} offline, {} revoked)",
        args.port, json.dumps(fleet), fleet["online"], fleet["stale"], fleet["offline"], fleet["revoked"],
    )
    print(f"[dash-ui] serving http://127.0.0.1:{args.port}", flush=True)
    print(f"[dash-ui] fleet: {json.dumps(fleet)}", flush=True)

    stop = asyncio.Event()
    try:
        await stop.wait()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await site.stop()
        await runner.cleanup()
        registry.close()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        raise SystemExit(0)
