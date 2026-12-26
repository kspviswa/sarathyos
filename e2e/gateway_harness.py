#!/usr/bin/env python3
"""E2E gateway harness — the gateway half of the namespace end-to-end run.

Starts a real :class:`SCListener` on a loopback port, then exposes a small control
API on a second port so ``e2e/run_e2e.sh`` can drive the checks and read the
registry. Every gateway-side path under test is the production one: the same
listener, the same registry, the same schema validation.

The one thing this harness changes is the **approver**. Instead of a human on
Telegram it is :meth:`SCListener.set_auto_approve`, which short-circuits the
*wait* while still building the same grant document and relaying the same
``approval.response`` frame to the node (spec section 11, job spec section D
step 3). So the automated run proves the elevation pipeline, and only the human
decision itself is simulated — which is the one part a CI box must not fake.

Control API (all GET/POST, JSON):

======================  ====================================================
``GET  /state``         registry rows, fleet summary, listener sessions
``POST /call``          ``{capability, arguments, node?, timeout_s?, await_approval?}``
``POST /wait``          ``{node, expect: last_seen|paired, timeout_s}``
``POST /revoke``        ``{node}`` → revoke through the registry
``POST /reconnect``     close the node's socket so it must dial back in
``POST /submit``        ``{job_id, type, workspace, node?}`` → job.submit
``POST /cancel``        ``{job_id, node?}`` → job.cancel
``GET /job/{job_id}``   the ledger's row and timeline for one job
``GET  /approvals``     the approval queue
``GET  /health``        liveness of the harness itself
======================  ====================================================
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any

from aiohttp import web

from sarathy.sc import dashboard_api, schemas
from sarathy.sc.approvals import ApprovalRouter, MemoryApprovalTransport, RouterConfig
from sarathy.sc.ledger import JobLedger
from sarathy.sc.registry import DEFAULT_WATCHDOG_GRACE_S, NodeRegistry
from sarathy.sc.ws import create_listener


def log(message: str) -> None:
    """Line-buffered, flushed logging so the shell script can wait on markers."""
    print(f"[gateway] {message}", flush=True)


class Harness:
    def __init__(self, db_path: Path, port: int = 0, control_port: int = 0, grace: float = DEFAULT_WATCHDOG_GRACE_S):
        self.registry = NodeRegistry(db_path)
        self.ledger = JobLedger(self.registry)
        self.registry._sc_ledger = self.ledger  # noqa: SLF001
        self.router = ApprovalRouter(config=RouterConfig(transport=MemoryApprovalTransport()))
        self.registry._sc_approvals_router = self.router  # noqa: SLF001
        self.listener = create_listener(
            self.registry, ledger=self.ledger, approvals=self.router, watchdog_grace_s=grace
        )
        # The only simulated part of the run: approvals resolve without a human.
        self.listener.set_auto_approve(lambda _approval_id: True)
        self.node_address = ""
        self.control_address = ""
        self._control_site: web.TCPSite | None = None
        self._runner: web.AppRunner | None = None

    # -------------------------------------------------------------- lifecycle

    async def start(self) -> None:
        self.node_address = await self.listener.start("127.0.0.1", 0)
        app = web.Application()
        dashboard_api.attach_listener(self.listener)
        dashboard_api.attach_ledger(self.registry, self.ledger)
        dashboard_api.attach_approvals(self.registry, self.router)
        dashboard_api.routes(app, self.registry)
        self.listener.routes(app)
        app.router.add_get("/harness/health", self.control_health)
        app.router.add_get("/harness/state", self.control_state)
        app.router.add_post("/harness/call", self.control_call)
        app.router.add_post("/harness/wait", self.control_wait)
        app.router.add_post("/harness/revoke", self.control_revoke)
        app.router.add_post("/harness/reconnect", self.control_reconnect)
        app.router.add_post("/harness/submit", self.control_submit)
        app.router.add_post("/harness/cancel", self.control_cancel)
        app.router.add_get("/harness/job/{job_id}", self.control_job)
        app.router.add_get("/harness/approvals", self.control_approvals)
        self._runner = web.AppRunner(app, access_log=None)
        await self._runner.setup()
        self._control_site = web.TCPSite(self._runner, "127.0.0.1", 0)
        await self._control_site.start()
        host, port = self._control_site._server.sockets[0].getsockname()[:2]  # noqa: SLF001
        self.control_address = f"{host}:{port}"
        log(f"node listener ws://{self.node_address}/sc")
        log(f"control API   http://{self.control_address}/harness/*")
        log(f"registry      {self.registry.path}")

    async def stop(self) -> None:
        await self.listener.stop()
        if self._control_site is not None:
            await self._control_site.stop()
        if self._runner is not None:
            await self._runner.cleanup()
        self.registry.close()

    # --------------------------------------------------------------- controls

    async def control_health(self, _request: web.Request) -> web.Response:
        return web.json_response(
            {
                "ok": True,
                "node_address": self.node_address,
                "control_address": self.control_address,
                "registry_version": schemas.cached_registry().version,
                "protos": str(schemas.cached_registry().directory),
            }
        )

    async def control_state(self, _request: web.Request) -> web.Response:
        grace = self.listener.watchdog_grace_s
        self.registry.sweep(grace)
        return web.json_response(
            {
                "nodes": [n.document(grace) for n in self.registry.list_nodes()],
                "summary": self.registry.fleet_summary(grace),
                "sessions": [s.document() for s in self.listener.sessions.values()],
                "approvals_pending": len(self.ledger.list_approvals(status="pending")),
                "approvals_auto": len(self.ledger.list_approvals(status="auto_approved")),
            }
        )

    async def control_approvals(self, _request: web.Request) -> web.Response:
        return web.json_response({"approvals": self.ledger.list_approvals(status=None)})

    async def control_call(self, request: web.Request) -> web.Response:
        body = await request.json()
        node = body.get("node") or next(iter(self.listener.sessions), "")
        capability = body["capability"]
        arguments = body.get("arguments") or {}
        timeout = float(body.get("timeout_s", 30.0))
        # await_approval defaults to True: the check must observe the *resumed*
        # result, not the needs_approval that started the elevation.
        await_approval = bool(body.get("await_approval", True))
        try:
            result = await self.listener.call_tool(
                node, capability, arguments, timeout_s=timeout, await_approval=await_approval
            )
        except TimeoutError:
            return web.json_response(
                {"error": f"no tool.result for {capability} within {timeout}s", "timeout": True}, status=504
            )
        except ConnectionError as exc:
            return web.json_response({"error": str(exc)}, status=409)
        except Exception as exc:  # pragma: no cover - harness surface
            return web.json_response({"error": f"{type(exc).__name__}: {exc}"}, status=500)
        return web.json_response({"node": node, "capability": capability, "result": result})

    async def control_wait(self, request: web.Request) -> web.Response:
        """Poll the registry until a condition holds, or time out.

        Polling rather than eventing because the thing being waited for (a
        heartbeat landing in the registry) is a *consequence* of the node's own
        timer, and a test that waits on its own instrumentation proves nothing.
        """
        body = await request.json()
        node = body["node"]
        expect = body.get("expect", "last_seen")
        timeout = float(body.get("timeout_s", 20.0))
        deadline = time.time() + timeout
        baseline = None
        while time.time() < deadline:
            record = self.registry.get(node)
            if record is not None:
                if expect == "paired":
                    if record.paired_at:
                        return web.json_response({"ok": True, "node": record.document()})
                elif expect == "capabilities":
                    if record.capabilities:
                        return web.json_response({"ok": True, "node": record.document()})
                elif expect == "heartbeat" and record.last_seen:
                    if baseline is None:
                        baseline = record.last_seen
                    elif record.last_seen > baseline:
                        return web.json_response({"ok": True, "node": record.document()})
            await asyncio.sleep(0.1)
        record = self.registry.get(node)
        return web.json_response(
            {
                "error": f"timed out after {timeout}s waiting for {expect} on {node}",
                "node": record.document() if record else None,
            },
            status=504,
        )

    async def control_revoke(self, request: web.Request) -> web.Response:
        body = await request.json()
        node = self.registry.revoke(body["node"])
        session = self.listener.sessions.get(body["node"])
        closed = False
        if session is not None:
            await self.listener._close(session, code=4003, message="node revoked")  # noqa: SLF001
            closed = True
        return web.json_response({"ok": True, "node": node.document(), "session_closed": closed})

    async def control_submit(self, request: web.Request) -> web.Response:
        """Send a typed job.submit. Exercises the Jobs screen with real rows."""
        body = await request.json()
        node = body.get("node") or next(iter(self.listener.sessions), "")
        job_id = body["job_id"]
        job_type = body.get("type", "sdd")
        workspace = body.get("workspace", "/ws")
        sent = await self.listener.submit_job(
            node, job_id, job_type, workspace, body.get("spec") or {"goal": body.get("goal", "demo")}
        )
        return web.json_response({"ok": sent, "node": node, "job_id": job_id})

    async def control_job(self, request: web.Request) -> web.Response:
        """One ledger row and its timeline: what the gateway believes, not the node."""
        job_id = request.match_info["job_id"]
        job = self.ledger.get(job_id)
        return web.json_response(
            {
                "job": job.document() if job else None,
                "timeline": self.ledger.timeline(job_id) if job else [],
            }
        )

    async def control_cancel(self, request: web.Request) -> web.Response:
        """Send a job.cancel, so the ledger shows a terminal state too."""
        body = await request.json()
        node = body.get("node") or next(iter(self.listener.sessions), "")
        sent = await self.listener.send(
            node, schemas.JOB_CANCEL, f"harness-{body['job_id']}", {"job_id": body["job_id"]}
        )
        return web.json_response({"ok": sent, "node": node, "job_id": body["job_id"]})

    async def control_reconnect(self, request: web.Request) -> web.Response:
        """Drop a node's socket so its reconnect-with-backoff path is exercised."""
        body = await request.json()
        session = self.listener.sessions.get(body["node"])
        if session is None:
            return web.json_response({"error": f"{body['node']} is not connected"}, status=409)
        await self.listener._close(session, code=1012, message="harness asked for a reconnect")  # noqa: SLF001
        return web.json_response({"ok": True})


async def amain() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, help="path to the scratch node database")
    parser.add_argument("--portfile", required=True, help="file to write the listen/control addresses to")
    parser.add_argument("--heartbeat", type=float, default=3.0, help="node heartbeat cadence for the run")
    args = parser.parse_args()

    # The node heartbeats every 30s in production (spec 5.3). An E2E run should not
    # take 30s per heartbeat assertion, so the harness suggests a faster cadence
    # and the node's config honours it. The protocol frame is identical.
    os.environ["SC_E2E_HEARTBEAT"] = str(args.heartbeat)

    harness = Harness(Path(args.db))
    await harness.start()

    payload = {
        "node_address": harness.node_address,
        "control_address": harness.control_address,
        "pid": os.getpid(),
    }
    Path(args.portfile).write_text(json.dumps(payload), encoding="utf-8")
    log(f"ready {json.dumps(payload)}")

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    try:
        await stop.wait()
    finally:
        await harness.stop()
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(amain()))
