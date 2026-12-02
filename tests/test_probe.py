"""Acceptance tests for the loopback UDP echo reachability probes.

Covers the wire codec and, over the real engine on loopback UDP:

* direct vs cross-subnet reachability decision from the OFFER address/mask
* both networks probing the SAME remote test IP, each with its own marker
* gateway mismatch: only the cross-subnet probe is refused, direct still works
* echo timeout, immediate retry, and the stale echo never crediting the retry
* a slow probe never blocks concurrent probes
* per-sample echo delay adjustment and the HTTP surface
"""

from __future__ import annotations

import json
import sys
import threading
import time
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dhcplab import probe  # noqa: E402
from dhcplab.engine import Engine  # noqa: E402
from dhcplab.server import Handler, load_config  # noqa: E402

CONFIG = ROOT / "config" / "lab.json"


class ProbeCodecTests(unittest.TestCase):
    def test_request_reply_round_trip(self):
        pid = bytes(range(16))
        request = probe.encode_request(pid, "192.0.2.10")
        dgram = probe.decode(request)
        self.assertEqual(dgram.ptype, probe.ECHO_REQUEST)
        self.assertEqual(dgram.probe_id, pid)
        self.assertEqual(dgram.target_ip, "192.0.2.10")

        reply = probe.encode_reply(pid, "192.0.2.10", "LAN1-REMOTE", "LAN1")
        out = probe.decode(reply)
        self.assertEqual(out.ptype, probe.ECHO_REPLY)
        self.assertEqual(out.marker, "LAN1-REMOTE")
        self.assertEqual(out.net_id, "LAN1")
        self.assertEqual(out.target_ip, "192.0.2.10")

    def test_rejects_bad_probe_datagrams(self):
        with self.assertRaises(probe.ProbeCodecError):
            probe.decode(b"\x00" * 8)
        bad_magic = b"XXXX" + bytes([probe.ECHO_REQUEST, 0]) + bytes(16) + bytes([0])
        with self.assertRaises(probe.ProbeCodecError):
            probe.decode(bad_magic)

    def test_distinct_attempt_ids(self):
        # Every attempt (retry included) gets a fresh 16-byte id.
        import uuid

        self.assertNotEqual(uuid.uuid4().bytes, uuid.uuid4().bytes)
        self.assertEqual(len(uuid.uuid4().bytes), probe.PROBE_ID_LEN)


class ProbeEngineTests(unittest.TestCase):
    def setUp(self):
        self.engine = Engine(load_config(str(CONFIG)))
        self.engine.start()

    def tearDown(self):
        self.engine.stop()

    def _offer(self, net_id, client_id=None):
        cid = client_id or f"c-{net_id}-{id(self)}"
        self.engine.submit_request(
            {"xid": None, "client_id": cid, "networks": [net_id]}
        )
        self._wait(lambda: not self.engine.pending)
        snap = self.engine.snapshot()
        txn = next(t for t in snap["transactions"] if t["network"] == net_id and t["offer"])
        return txn["id"], txn["offer"]

    def _wait(self, cond, timeout=4.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if cond():
                return
            time.sleep(0.03)
        self.fail("condition not met before timeout")

    def _wait_probes_settled(self):
        self._wait(lambda: self.engine.snapshot()["probes_pending"] == 0)

    def test_direct_and_cross_subnet_paths(self):
        tid, offer = self._offer("LAN1")
        self.engine.submit_probe({"network": "LAN1", "txn": tid, "target": "direct"})
        self.engine.submit_probe({"network": "LAN1", "txn": tid, "target": "remote"})
        self._wait_probes_settled()
        probes = {p["target_id"]: p for p in self.engine.snapshot()["probes"]}
        direct = probes["direct"]
        remote = probes["remote"]
        self.assertEqual(direct["state"], "success")
        self.assertEqual(direct["scope"], "direct")
        self.assertEqual(direct["reply_marker"], "LAN1-DIRECT")
        self.assertEqual(remote["state"], "success")
        self.assertEqual(remote["scope"], "cross")
        self.assertEqual(remote["reply_marker"], "LAN1-REMOTE")
        # The cross-subnet path traverses the gateway; the direct one never does.
        hops = {h["hop"] for h in remote["path"]}
        self.assertIn("gateway_fwd", hops)
        self.assertIn("gateway_back", hops)
        self.assertNotIn("gateway_fwd", {h["hop"] for h in direct["path"]})

    def test_both_networks_probe_same_remote_ip_distinct_markers(self):
        t1, _ = self._offer("LAN1", "shared-cid")
        t2, _ = self._offer("LAN2", "shared-cid")
        self.engine.submit_probe({"network": "LAN1", "txn": t1, "target": "remote"})
        self.engine.submit_probe({"network": "LAN2", "txn": t2, "target": "remote"})
        self._wait_probes_settled()
        probes = self.engine.snapshot()["probes"]
        self.assertEqual(len(probes), 2)
        for p in probes:
            self.assertEqual(p["target_ip"], "192.0.2.10")
            self.assertEqual(p["scope"], "cross")
            self.assertEqual(p["state"], "success")
        markers = {p["network"]: p["reply_marker"] for p in probes}
        self.assertEqual(markers, {"LAN1": "LAN1-REMOTE", "LAN2": "LAN2-REMOTE"})

    def test_gateway_mismatch_blocks_only_cross_subnet(self):
        self.engine.switch_route({"network": "LAN1", "upstream": "C"})
        tid, offer = self._offer("LAN1", "gw-mismatch")
        # Upstream C hands out the relay address as the gateway.
        self.assertEqual(offer["router"], ["10.0.1.1"])
        self.assertNotEqual(offer["router"][0], self.engine.networks["LAN1"].gateway_ip)
        cross = self.engine.submit_probe(
            {"network": "LAN1", "txn": tid, "target": "remote"}
        )
        direct = self.engine.submit_probe(
            {"network": "LAN1", "txn": tid, "target": "direct"}
        )
        self._wait_probes_settled()
        probes = {p["id"]: p for p in self.engine.snapshot()["probes"]}
        self.assertEqual(probes[cross["probe"]]["state"], "gateway_unavailable")
        self.assertIn("不一致", probes[cross["probe"]]["gateway_reason"])
        # No packet ever reaches the gateway: this is a terminal decision.
        self.assertEqual(probes[direct["probe"]]["state"], "success")
        net = self.engine.networks["LAN1"]
        self.assertEqual(net.gateway.stats["forwarded"], 0)
        self.assertEqual(net.gateway.stats["rejected"], 0)
        self.assertGreaterEqual(net.stats["probes_gw_unavailable"], 1)

    def test_timeout_retry_and_stale_echo_never_credits_retry(self):
        tid, _ = self._offer("LAN1", "timeout-cid")
        self.engine.set_probe_delay(
            {"network": "LAN1", "target": "remote", "delay_ms": 1500}
        )
        first = self.engine.submit_probe(
            {"network": "LAN1", "txn": tid, "target": "remote", "timeout_ms": 400}
        )
        self._wait(
            lambda: self.engine.snapshot()["probes"][-1]["state"] == "timeout",
            timeout=2.0,
        )
        # Speed the sample up, then retry immediately with a brand new probe id.
        self.engine.set_probe_delay(
            {"network": "LAN1", "target": "remote", "delay_ms": 30}
        )
        retry = self.engine.retry_probe({"probe": first["probe"]})
        self.assertNotEqual(retry["probe"], first["probe"])
        self._wait_probes_settled()
        snap = self.engine.snapshot()
        by_id = {p["id"]: p for p in snap["probes"]}
        self.assertEqual(by_id[retry["probe"]]["state"], "success")
        self.assertEqual(by_id[retry["probe"]]["retry_of"], first["probe"])
        # Let the original attempt's slow (1.5s) echo arrive late.
        time.sleep(1.4)
        snap = self.engine.snapshot()
        by_id = {p["id"]: p for p in snap["probes"]}
        self.assertEqual(by_id[first["probe"]]["state"], "timeout")
        self.assertGreaterEqual(by_id[first["probe"]]["late_discards"], 1)
        # The retry stays successful and is never tainted by the stale echo.
        self.assertEqual(by_id[retry["probe"]]["state"], "success")
        self.assertEqual(by_id[retry["probe"]]["late_discards"], 0)
        net = next(n for n in snap["networks"] if n["id"] == "LAN1")
        self.assertGreaterEqual(net["stats"]["probes_late_dropped"], 1)

    def test_slow_probe_does_not_block_other_probes(self):
        t1, _ = self._offer("LAN1", "slow-cid")
        t2, _ = self._offer("LAN2", "slow-cid")
        self.engine.set_probe_delay(
            {"network": "LAN1", "target": "remote", "delay_ms": 1500}
        )
        start = time.time()
        self.engine.submit_probe(
            {"network": "LAN1", "txn": t1, "target": "remote", "timeout_ms": 4000}
        )
        self.engine.submit_probe({"network": "LAN1", "txn": t1, "target": "direct"})
        self.engine.submit_probe({"network": "LAN2", "txn": t2, "target": "direct"})
        self.engine.submit_probe({"network": "LAN2", "txn": t2, "target": "remote"})
        self._wait_probes_settled()
        wall = time.time() - start
        probes = self.engine.snapshot()["probes"]
        self.assertTrue(all(p["state"] == "success" for p in probes))
        fast = [p for p in probes if p["id"] != "P1"]
        # Fast probes complete on their own schedule, well before the slow one.
        self.assertTrue(all(p["latency_ms"] < 400 for p in fast))
        slow = next(p for p in probes if p["network"] == "LAN1" and p["target_id"] == "remote")
        self.assertGreaterEqual(slow["latency_ms"], 1400)
        self.assertGreater(wall, 1.0)

    def test_probe_delay_is_per_sample(self):
        tid, _ = self._offer("LAN1", "delay-cid")
        self.engine.set_probe_delay(
            {"network": "LAN1", "target": "direct", "delay_ms": 600}
        )
        self.engine.submit_probe({"network": "LAN1", "txn": tid, "target": "direct"})
        self._wait_probes_settled()
        p = self.engine.snapshot()["probes"][0]
        self.assertEqual(p["state"], "success")
        self.assertGreaterEqual(p["latency_ms"], 550)

    def test_retry_requires_timeout(self):
        tid, _ = self._offer("LAN1", "retry-guard")
        r = self.engine.submit_probe({"network": "LAN1", "txn": tid, "target": "direct"})
        self._wait_probes_settled()
        with self.assertRaises(ValueError):
            self.engine.retry_probe({"probe": r["probe"]})

    def test_probe_requires_an_offer(self):
        with self.assertRaises(ValueError):
            self.engine.submit_probe(
                {"network": "LAN1", "txn": "T-nope", "target": "direct"}
            )


class ProbeHTTPTests(unittest.TestCase):
    """Exercise the probe API through the real HTTP server."""

    @classmethod
    def setUpClass(cls):
        cls.engine = Engine(load_config(str(CONFIG)))
        cls.engine.start()
        handler_cls = type("BoundHandler", (Handler,), {"engine": cls.engine})
        from http.server import ThreadingHTTPServer

        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        cls.httpd.daemon_threads = True
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.engine.stop()

    def post(self, path, payload):
        req = urllib.request.Request(
            self.base + path,
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read())

    def get(self, path):
        with urllib.request.urlopen(self.base + path, timeout=10) as resp:
            return json.loads(resp.read())

    def test_http_probe_lifecycle(self):
        self.post("/api/reset", {})
        self.post(
            "/api/request",
            {"xid": "0x9001", "client_id": "http-probe", "networks": "both"},
        )
        time.sleep(0.9)
        snap = self.get("/api/state")
        t1 = next(t["id"] for t in snap["transactions"] if t["network"] == "LAN1")
        t2 = next(t["id"] for t in snap["transactions"] if t["network"] == "LAN2")
        self.post("/api/probe", {"network": "LAN1", "txn": t1, "target": "remote"})
        self.post("/api/probe", {"network": "LAN2", "txn": t2, "target": "remote"})
        deadline = time.time() + 4
        while time.time() < deadline:
            snap = self.get("/api/state")
            if snap["probes_pending"] == 0:
                break
            time.sleep(0.1)
        self.assertEqual(len(snap["probes"]), 2)
        self.assertTrue(all(p["state"] == "success" for p in snap["probes"]))
        # Snapshot exposes gateway/target metadata the console renders.
        net = next(n for n in snap["networks"] if n["id"] == "LAN1")
        self.assertEqual(net["gateway_ip"], "10.0.1.254")
        self.assertEqual({t["kind"] for t in net["targets"]}, {"direct", "remote"})
        self.assertIn("probe_timeout_ms", snap["defaults"])

    def test_http_probe_validation(self):
        import urllib.error

        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.post("/api/probe", {"network": "LAN1", "txn": "T-x", "target": "remote"})
        self.assertEqual(ctx.exception.code, 400)


if __name__ == "__main__":
    unittest.main()
