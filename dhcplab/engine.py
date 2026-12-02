"""DHCP relay lab engine.

Traffic is real UDP over loopback, but shaped like two isolated networks:

    client socket (per net)  ->  relay socket (per net)  ->  upstream server
    client socket (per net)  <-  relay socket (per net)  <-  upstream server

The relay adds ``giaddr`` (its logical gateway address); the shared upstream
server selects a scope by ``giaddr`` and replies to the relay's source address.
The relay forwards only while the transaction is pending, which is what makes
late OFFERs get dropped once a transaction completed or timed out.

Everything is driven by one asyncio loop in a background thread.  The HTTP
layer talks to it through ``run_coroutine_threadsafe``.
"""

from __future__ import annotations

import asyncio
import copy
import datetime
import ipaddress
import random
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable

from . import dhcp, probe

DEFAULT_TIMEOUT_MS = 1500
MAX_TIMEOUT_MS = 20000
MAX_DELAY_MS = 10000
DEFAULT_PROBE_TIMEOUT_MS = 800
MAX_PROBE_TIMEOUT_MS = 10000
MAX_PROBE_DELAY_MS = 5000
MAX_EVENTS = 1200
MAX_TXNS = 400
MAX_PROBES = 400


class ConfigError(ValueError):
    """Raised when the lab configuration is inconsistent."""


@dataclass
class Scope:
    net_id: str
    pool: list[str]
    router: list[str]
    dns: list[str]
    lease_time: int
    renewal_time: int


@dataclass
class ServerRuntime:
    id: str
    label: str
    host: str
    port: int
    server_ip: str
    delay_ms: int
    initial_delay_ms: int
    scopes: dict[str, Scope] = field(default_factory=dict)
    transport: asyncio.DatagramTransport | None = None
    lease_ips: dict[tuple[str, str], str] = field(default_factory=dict)
    cursor: int = 0
    stats: dict[str, int] = field(
        default_factory=lambda: {"received": 0, "offered": 0, "dropped": 0}
    )

    @property
    def endpoint(self) -> str:
        return f"{self.host}:{self.port}"


@dataclass
class EchoTargetRuntime:
    """One loopback UDP echo sample (direct or remote) for a network."""

    id: str
    label: str
    kind: str  # "direct" | "remote"
    test_ip: str
    host: str
    port: int
    initial_port: int
    marker: str
    delay_ms: int
    initial_delay_ms: int
    net_id: str
    transport: asyncio.DatagramTransport | None = None
    stats: dict[str, int] = field(
        default_factory=lambda: {"received": 0, "replied": 0}
    )

    @property
    def endpoint(self) -> str:
        return f"{self.host}:{self.port}"


@dataclass
class GatewayRuntime:
    """The per-network lab gateway: forwards only cross-subnet probe traffic."""

    net_id: str
    gateway_ip: str
    host: str
    port: int
    initial_port: int
    transport: asyncio.DatagramTransport | None = None
    stats: dict[str, int] = field(
        default_factory=lambda: {"forwarded": 0, "replied": 0, "rejected": 0}
    )

    @property
    def endpoint(self) -> str:
        return f"{self.host}:{self.port}"


@dataclass
class NetworkRuntime:
    id: str
    label: str
    subnet: str
    relay_ip: str
    relay_host: str
    relay_port: int
    client_host: str
    upstream_id: str
    initial_upstream_id: str
    gateway_ip: str = ""
    relay_transport: asyncio.DatagramTransport | None = None
    client_transport: asyncio.DatagramTransport | None = None
    probe_transport: asyncio.DatagramTransport | None = None
    gateway: GatewayRuntime | None = None
    targets: dict[str, EchoTargetRuntime] = field(default_factory=dict)
    client_port: int = 0
    probe_port: int = 0
    initial_probe_port: int = 0
    stats: dict[str, int] = field(
        default_factory=lambda: {
            "submitted": 0,
            "offered": 0,
            "timed_out": 0,
            "late_dropped": 0,
            "wrong_subnet": 0,
            "probes_submitted": 0,
            "probes_succeeded": 0,
            "probes_timeout": 0,
            "probes_gw_unavailable": 0,
            "probes_late_dropped": 0,
        }
    )

    @property
    def relay_endpoint(self) -> str:
        return f"{self.relay_host}:{self.relay_port}"

    @property
    def client_endpoint(self) -> str:
        return f"{self.client_host}:{self.client_port}"

    @property
    def subnet_mask(self) -> str:
        return str(ipaddress.ip_network(self.subnet).netmask)


def _parse_ip_list(value: Any) -> list[str]:
    if not value:
        return []
    if isinstance(value, str):
        value = [value]
    out = []
    for item in value:
        try:
            out.append(str(ipaddress.IPv4Address(str(item))))
        except ValueError as exc:
            raise ConfigError(f"invalid IPv4 address {item!r}") from exc
    return out


def _parse_pool(value: Any) -> list[str]:
    if isinstance(value, str) and "-" in value:
        start_s, end_s = [p.strip() for p in value.split("-", 1)]
        try:
            start = int(ipaddress.IPv4Address(start_s))
            end = int(ipaddress.IPv4Address(end_s))
        except ValueError as exc:
            raise ConfigError(f"invalid address pool {value!r}") from exc
        if end < start:
            raise ConfigError(f"address pool runs backwards: {value!r}")
        if end - start + 1 > 256:
            raise ConfigError("address pool larger than 256 addresses")
        return [str(ipaddress.IPv4Address(n)) for n in range(start, end + 1)]
    if isinstance(value, list):
        return [str(ipaddress.IPv4Address(str(item))) for item in value]
    raise ConfigError(f"invalid address pool {value!r}")


def _parse_mac(text: str) -> bytes:
    cleaned = text.strip().replace("-", ":").replace(".", ":")
    parts = cleaned.split(":")
    if len(parts) == 1 and len(cleaned) == 12:
        parts = [cleaned[i : i + 2] for i in range(0, 12, 2)]
    if len(parts) != 6 or any(len(p) != 2 for p in parts):
        raise ValueError(f"MAC 地址格式无效：{text!r}（示例 02:00:00:00:00:01）")
    try:
        return bytes(int(p, 16) for p in parts)
    except ValueError as exc:
        raise ValueError(f"MAC 地址格式无效：{text!r}") from exc


def parse_xid(value: Any) -> int:
    if value is None or value == "":
        return random.randint(1, 0xFFFFFFFF)
    if isinstance(value, bool):
        raise ValueError("事务号无效")
    if isinstance(value, int):
        xid = value
    else:
        text = str(value).strip()
        try:
            xid = int(text, 16) if text.lower().startswith("0x") else int(text, 10)
        except ValueError:
            try:
                xid = int(text, 16)
            except ValueError as exc:
                raise ValueError(f"事务号无效：{value!r}") from exc
    if not 1 <= xid <= 0xFFFFFFFF:
        raise ValueError("事务号必须在 1..4294967295 之间")
    return xid


def _now_ms() -> int:
    return int(time.time() * 1000)


def _clock() -> str:
    return datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]


class Engine:
    def __init__(self, config: dict[str, Any]):
        self._config = copy.deepcopy(config)
        self.lab = dict(self._config.get("lab") or {})
        self.default_timeout_ms = int(self.lab.get("default_timeout_ms", DEFAULT_TIMEOUT_MS))
        self.max_timeout_ms = int(self.lab.get("max_timeout_ms", MAX_TIMEOUT_MS))
        self.max_delay_ms = int(self.lab.get("max_delay_ms", MAX_DELAY_MS))
        self.probe_default_timeout_ms = int(
            self.lab.get("probe_default_timeout_ms", DEFAULT_PROBE_TIMEOUT_MS)
        )
        self.probe_max_timeout_ms = int(
            self.lab.get("probe_max_timeout_ms", MAX_PROBE_TIMEOUT_MS)
        )
        self.probe_max_delay_ms = int(self.lab.get("probe_max_delay_ms", MAX_PROBE_DELAY_MS))
        self.default_client_id = str(self.lab.get("default_client_id", "lab-client-01"))
        self.default_mac = str(self.lab.get("default_mac", "02:00:00:00:00:01"))
        try:
            _parse_mac(self.default_mac)
        except ValueError as exc:
            raise ConfigError(str(exc)) from exc

        if not 1 <= self.default_timeout_ms <= self.max_timeout_ms:
            raise ConfigError("default_timeout_ms outside 1..max_timeout_ms")
        if not 1 <= self.probe_default_timeout_ms <= self.probe_max_timeout_ms:
            raise ConfigError("probe_default_timeout_ms outside 1..probe_max_timeout_ms")

        self.upstreams: dict[str, ServerRuntime] = {}
        self.networks: dict[str, NetworkRuntime] = {}
        self.giaddr_to_net: dict[str, str] = {}
        self.server_by_port: dict[int, ServerRuntime] = {}

        # Event/transaction bookkeeping must exist before _parse(), which may
        # emit configuration warnings.
        self.events: list[dict[str, Any]] = []
        self.txns: dict[str, dict[str, Any]] = {}
        self.pending: dict[tuple[str, tuple[int, bytes]], str] = {}
        self.by_key: dict[tuple[str, tuple[int, bytes]], str] = {}
        self.probes: dict[str, dict[str, Any]] = {}
        self.probe_by_id: dict[bytes, str] = {}
        # probe_id -> probe id for attempts that already finished: lets a late
        # echo reply be attributed to the original attempt instead of vanishing.
        self.probe_history: dict[bytes, str] = {}
        # echo socket port -> (network id, target id); gateway checks this map
        # before forwarding any probe, and the terminal uses it on replies.
        self.echo_by_port: dict[int, tuple[str, str]] = {}
        self.gateway_by_port: dict[int, str] = {}
        self._timers: set[asyncio.TimerHandle] = set()
        self._seq = 0
        self._batch_no = 0
        self._txn_no = 0
        self._probe_no = 0
        self.epoch = 0

        self.loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._start_error: BaseException | None = None

        self._parse(config)

    @property
    def raw_config(self) -> dict[str, Any]:
        return copy.deepcopy(self._config)

    # ---------------------------------------------------------------- config
    def _parse(self, config: dict[str, Any]) -> None:
        raw_upstreams = config.get("upstreams")
        raw_networks = config.get("networks")
        if not isinstance(raw_upstreams, list) or not raw_upstreams:
            raise ConfigError("配置缺少 upstreams")
        if not isinstance(raw_networks, list) or not raw_networks:
            raise ConfigError("配置缺少 networks")

        for raw in raw_upstreams:
            uid = str(raw.get("id") or "")
            if not uid or uid in self.upstreams:
                raise ConfigError(f"上游 id 缺失或重复：{uid!r}")
            try:
                server_ip = str(ipaddress.IPv4Address(str(raw.get("server_ip"))))
            except ValueError as exc:
                raise ConfigError(f"上游 {uid} 的 server_ip 无效") from exc
            delay = int(raw.get("delay_ms", 400))
            if not 0 <= delay <= self.max_delay_ms:
                raise ConfigError(f"上游 {uid} 的 delay_ms 超出 0..{self.max_delay_ms}")
            scopes: dict[str, Scope] = {}
            for net_id, raw_scope in (raw.get("scopes") or {}).items():
                scope = self._parse_scope(str(net_id), raw_scope)
                scopes[str(net_id)] = scope
            self.upstreams[uid] = ServerRuntime(
                id=uid,
                label=str(raw.get("label") or uid),
                host=str(raw.get("listen_host") or "127.0.0.1"),
                port=int(raw.get("listen_port") or 0),
                server_ip=server_ip,
                delay_ms=delay,
                initial_delay_ms=delay,
                scopes=scopes,
            )

        for raw in raw_networks:
            nid = str(raw.get("id") or "")
            if not nid or nid in self.networks:
                raise ConfigError(f"网络 id 缺失或重复：{nid!r}")
            try:
                net = ipaddress.ip_network(str(raw.get("subnet")), strict=True)
            except ValueError as exc:
                raise ConfigError(f"网络 {nid} 的 subnet 无效") from exc
            if net.version != 4:
                raise ConfigError(f"网络 {nid} 仅支持 IPv4")
            try:
                relay_ip = str(ipaddress.IPv4Address(str(raw.get("relay_ip"))))
            except ValueError as exc:
                raise ConfigError(f"网络 {nid} 的 relay_ip 无效") from exc
            if ipaddress.IPv4Address(relay_ip) not in net:
                raise ConfigError(f"网络 {nid} 的 relay_ip 不在 subnet 内")
            upstream_id = str(raw.get("upstream") or "")
            if upstream_id not in self.upstreams:
                raise ConfigError(f"网络 {nid} 引用了不存在的上游 {upstream_id!r}")
            try:
                gateway_ip = str(ipaddress.IPv4Address(str(raw.get("gateway_ip"))))
            except ValueError as exc:
                raise ConfigError(f"网络 {nid} 的 gateway_ip 无效") from exc
            if ipaddress.IPv4Address(gateway_ip) not in net:
                raise ConfigError(f"网络 {nid} 的 gateway_ip 不在 subnet 内")
            runtime = NetworkRuntime(
                id=nid,
                label=str(raw.get("label") or nid),
                subnet=str(net),
                relay_ip=relay_ip,
                relay_host=str(raw.get("listen_host") or "127.0.0.1"),
                relay_port=int(raw.get("listen_port") or 0),
                client_host=str(raw.get("client_host") or raw.get("listen_host") or "127.0.0.1"),
                upstream_id=upstream_id,
                initial_upstream_id=upstream_id,
                gateway_ip=gateway_ip,
                probe_port=int(raw.get("probe_port") or 0),
                initial_probe_port=int(raw.get("probe_port") or 0),
            )
            runtime.gateway = GatewayRuntime(
                net_id=nid,
                gateway_ip=gateway_ip,
                host=runtime.relay_host,
                port=int(raw.get("gateway_port") or 0),
                initial_port=int(raw.get("gateway_port") or 0),
            )
            self._parse_targets(nid, runtime, raw.get("targets") or [])
            self.networks[nid] = runtime
            if relay_ip in self.giaddr_to_net:
                raise ConfigError(f"relay_ip 重复：{relay_ip}")
            self.giaddr_to_net[relay_ip] = nid

        self._cross_validate_targets()

        # Cross-check scopes: every scope must belong to a known network and
        # the pool must fit inside that network's subnet.
        for server in self.upstreams.values():
            for net_id, scope in server.scopes.items():
                net = self.networks.get(net_id)
                if net is None:
                    raise ConfigError(f"上游 {server.id} 配置了未知网络作用域 {net_id!r}")
                cidr = ipaddress.ip_network(net.subnet)
                for ip in scope.pool:
                    if ipaddress.IPv4Address(ip) not in cidr:
                        raise ConfigError(f"上游 {server.id} 的作用域 {net_id} 地址池越界：{ip}")

        # Both example servers should serve both scopes for a seamless move.
        for server in self.upstreams.values():
            missing = [nid for nid in self.networks if nid not in server.scopes]
            if missing:
                self._emit(
                    "config",
                    "warn",
                    f"上游 {server.label} 未配置这些网络的作用域：{', '.join(missing)}；"
                    "切到该上游后相应网络将无人应答",
                    upstream=server,
                )

    def _parse_scope(self, net_id: str, raw: Any) -> Scope:
        if not isinstance(raw, dict):
            raise ConfigError(f"网络 {net_id} 的作用域必须是对象")
        pool = _parse_pool(raw.get("pool"))
        if not pool:
            raise ConfigError(f"网络 {net_id} 的作用域地址池为空")
        router = _parse_ip_list(raw.get("router"))
        dns = _parse_ip_list(raw.get("dns"))
        lease_time = int(raw.get("lease_time", 600))
        renewal_time = int(raw.get("renewal_time", max(1, lease_time // 2)))
        return Scope(
            net_id=net_id,
            pool=pool,
            router=router,
            dns=dns,
            lease_time=lease_time,
            renewal_time=renewal_time,
        )

    def _parse_targets(self, net_id: str, net: NetworkRuntime, raw_targets: Any) -> None:
        if not isinstance(raw_targets, list) or not raw_targets:
            raise ConfigError(f"网络 {net_id} 缺少 targets 回显样例配置")
        cidr = ipaddress.ip_network(net.subnet)
        seen_ids: set[str] = set()
        for raw in raw_targets:
            if not isinstance(raw, dict):
                raise ConfigError(f"网络 {net_id} 的 target 必须是对象")
            tid = str(raw.get("id") or "")
            if not tid or tid in seen_ids:
                raise ConfigError(f"网络 {net_id} 的 target id 缺失或重复：{tid!r}")
            seen_ids.add(tid)
            kind = str(raw.get("kind") or "")
            if kind not in ("direct", "remote"):
                raise ConfigError(f"网络 {net_id} 的 target {tid} kind 必须是 direct/remote")
            try:
                test_ip = str(ipaddress.IPv4Address(str(raw.get("test_ip"))))
            except ValueError as exc:
                raise ConfigError(f"网络 {net_id} 的 target {tid} test_ip 无效") from exc
            in_subnet = ipaddress.IPv4Address(test_ip) in cidr
            if kind == "direct" and not in_subnet:
                raise ConfigError(
                    f"网络 {net_id} 的直连样例 {tid} 测试地址 {test_ip} 不在 {net.subnet} 内"
                )
            if kind == "remote" and in_subnet:
                raise ConfigError(
                    f"网络 {net_id} 的远端样例 {tid} 测试地址 {test_ip} 与本网同子网，"
                    "无法演示跨网转发"
                )
            marker = str(raw.get("marker") or "").strip()
            if not marker:
                raise ConfigError(f"网络 {net_id} 的 target {tid} 缺少 marker")
            try:
                marker.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ConfigError(f"网络 {net_id} 的 target {tid} marker 编码无效") from exc
            delay = int(raw.get("delay_ms", 0))
            if not 0 <= delay <= self.probe_max_delay_ms:
                raise ConfigError(
                    f"网络 {net_id} 的 target {tid} delay_ms 超出 0..{self.probe_max_delay_ms}"
                )
            port = int(raw.get("listen_port") or 0)
            net.targets[tid] = EchoTargetRuntime(
                id=tid,
                label=str(raw.get("label") or tid),
                kind=kind,
                test_ip=test_ip,
                host=net.relay_host,
                port=port,
                initial_port=port,
                marker=marker,
                delay_ms=delay,
                initial_delay_ms=delay,
                net_id=net_id,
            )
        for required in ("direct", "remote"):
            if required not in net.targets:
                raise ConfigError(f"网络 {net_id} 必须同时提供 direct 与 remote 两个回显样例")

    def _cross_validate_targets(self) -> None:
        # Every long-lived lab socket gets an explicit port so the kernel never
        # auto-binds an unconnected socket onto another role's listening port
        # (a loopback UDP source-port collision would silently swallow replies).
        claimed: dict[int, str] = {}

        def claim(port: int, owner: str) -> None:
            if not port:
                return  # 0 = ephemeral; only the DHCP transaction terminal may
            if port in claimed:
                raise ConfigError(
                    f"监听端口 {port} 同时被 {claimed[port]} 与 {owner} 使用，必须唯一"
                )
            claimed[port] = owner

        for server in self.upstreams.values():
            claim(server.port, f"上游 {server.id}")
        for net in self.networks.values():
            claim(net.relay_port, f"{net.label} 中转")
            claim(net.probe_port, f"{net.label} 探测终端")
            assert net.gateway is not None
            claim(net.gateway.port, f"{net.label} 网关")
            for target in net.targets.values():
                claim(target.port, f"{net.label} {target.id} 回显样例")

        # Remote samples on different networks must share one test IP so the
        # demonstration "both nets probe the same remote IP" is real.
        remote_ips = {
            net.targets["remote"].test_ip for net in self.networks.values()
        }
        if len(remote_ips) > 1:
            raise ConfigError(f"各网远端样例必须使用同一个测试 IP，当前为：{sorted(remote_ips)}")
        # Markers identify which network's sample answered; they must be unique.
        all_markers = [
            t.marker for net in self.networks.values() for t in net.targets.values()
        ]
        if len(set(all_markers)) != len(all_markers):
            raise ConfigError("各回显样例的 marker 必须全局唯一")

    # ------------------------------------------------------------- lifecycle
    def start(self, wait_seconds: float = 10.0) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._ready.clear()
        self._start_error = None
        self._thread = threading.Thread(target=self._thread_main, name="dhcplab-engine", daemon=True)
        self._thread.start()
        if not self._ready.wait(wait_seconds):
            raise RuntimeError("DHCP 引擎启动超时")
        if self._start_error:
            raise self._start_error

    def _thread_main(self) -> None:
        loop = asyncio.new_event_loop()
        self.loop = loop
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(self._async_init())
        except BaseException as exc:  # noqa: BLE001 - forwarded to start()
            self._start_error = exc
            self._ready.set()
            loop.close()
            return
        self._ready.set()
        try:
            loop.run_forever()
        finally:
            try:
                loop.run_until_complete(self._async_stop())
            finally:
                loop.close()

    async def _async_init(self) -> None:
        for server in self.upstreams.values():
            transport, _ = await self.loop.create_datagram_endpoint(  # type: ignore[union-attr]
                lambda s=server: ServerProtocol(self, s),
                local_addr=(server.host, server.port),
            )
            server.transport = transport  # type: ignore[assignment]
            server.port = transport.get_extra_info("sockname")[1]
            self.server_by_port[server.port] = server

        for net in self.networks.values():
            transport, _ = await self.loop.create_datagram_endpoint(  # type: ignore[union-attr]
                lambda n=net: RelayProtocol(self, n),
                local_addr=(net.relay_host, net.relay_port),
            )
            net.relay_transport = transport  # type: ignore[assignment]
            net.relay_port = transport.get_extra_info("sockname")[1]

        for net in self.networks.values():
            transport, _ = await self.loop.create_datagram_endpoint(  # type: ignore[union-attr]
                lambda n=net: ClientProtocol(self, n),
                local_addr=(net.client_host, 0),
            )
            net.client_transport = transport  # type: ignore[assignment]
            net.client_port = transport.get_extra_info("sockname")[1]

        # Reachability-probe sockets: one probe terminal per network, one lab
        # gateway per network (cross-subnet only), and one echo sample per
        # (network, target). All are independent loopback UDP sockets.
        for net in self.networks.values():
            assert net.gateway is not None
            transport, _ = await self.loop.create_datagram_endpoint(  # type: ignore[union-attr]
                lambda n=net: GatewayProtocol(self, n),
                local_addr=(net.gateway.host, net.gateway.port),
            )
            net.gateway.transport = transport  # type: ignore[assignment]
            net.gateway.port = transport.get_extra_info("sockname")[1]
            self.gateway_by_port[net.gateway.port] = net.id

            transport, _ = await self.loop.create_datagram_endpoint(  # type: ignore[union-attr]
                lambda n=net: ProbeClientProtocol(self, n),
                local_addr=(net.client_host, net.probe_port),
            )
            net.probe_transport = transport  # type: ignore[assignment]
            net.probe_port = transport.get_extra_info("sockname")[1]

            for target in net.targets.values():
                transport, _ = await self.loop.create_datagram_endpoint(  # type: ignore[union-attr]
                    lambda n=net, t=target: EchoProtocol(self, n, t),
                    local_addr=(target.host, target.port),
                )
                target.transport = transport  # type: ignore[assignment]
                target.port = transport.get_extra_info("sockname")[1]
                self.echo_by_port[target.port] = (net.id, target.id)

        self._emit(
            "ready",
            "info",
            "演练引擎已启动："
            + "；".join(
                f"{n.label} 中转 {n.relay_endpoint}，终端 {n.client_endpoint}，"
                f"探测网关 {n.gateway.gateway_ip}（{n.gateway.endpoint}），"
                f"探测终端 {n.client_host}:{n.probe_port}"
                for n in self.networks.values()
            ),
        )

    async def _async_stop(self) -> None:
        for handle in list(self._timers):
            handle.cancel()
        self._timers.clear()
        for net in self.networks.values():
            for attr in ("relay_transport", "client_transport", "probe_transport"):
                transport = getattr(net, attr)
                if transport is not None:
                    transport.close()
                    setattr(net, attr, None)
            if net.gateway is not None and net.gateway.transport is not None:
                net.gateway.transport.close()
                net.gateway.transport = None
            for target in net.targets.values():
                if target.transport is not None:
                    target.transport.close()
                    target.transport = None
        for server in self.upstreams.values():
            if server.transport is not None:
                server.transport.close()
                server.transport = None

    def stop(self) -> None:
        if self.loop and self.loop.is_running():
            self.loop.call_soon_threadsafe(self.loop.stop)
        if self._thread:
            self._thread.join(timeout=5)

    # ----------------------------------------------------------- thread API
    def _call(self, coro: Any, timeout: float = 8.0) -> Any:
        if not self.loop or not self.loop.is_running():
            raise RuntimeError("DHCP 引擎未运行")
        future = asyncio.run_coroutine_threadsafe(coro, self.loop)
        try:
            return future.result(timeout=timeout)
        except TimeoutError:
            future.cancel()
            raise RuntimeError("DHCP 引擎响应超时") from None

    def snapshot(self) -> dict[str, Any]:
        return self._call(self._snapshot())

    def submit_request(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._call(self._submit(payload))

    def switch_route(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._call(self._switch(payload))

    def set_delay(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._call(self._set_delay(payload))

    def submit_probe(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._call(self._submit_probe(payload))

    def retry_probe(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._call(self._retry_probe(payload))

    def set_probe_delay(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._call(self._set_probe_delay(payload))

    def reset(self) -> dict[str, Any]:
        return self._call(self._reset())

    # ---------------------------------------------------------------- events
    def _emit(
        self,
        kind: str,
        level: str,
        message: str,
        *,
        network: NetworkRuntime | None = None,
        txn: dict[str, Any] | None = None,
        upstream: ServerRuntime | None = None,
        prb: dict[str, Any] | None = None,
    ) -> None:
        self._seq += 1
        event = {
            "seq": self._seq,
            "ts_ms": _now_ms(),
            "clock": _clock(),
            "kind": kind,
            "level": level,
            "message": message,
            "network": network.id if network else (txn.get("network") if txn else (prb.get("network") if prb else None)),
            "network_label": network.label
            if network
            else (txn.get("network_label") if txn else (prb.get("network_label") if prb else None)),
            "txn": txn.get("id") if txn else (prb.get("txn_id") if prb else None),
            "batch": txn.get("batch") if txn else None,
            "probe": prb.get("id") if prb else None,
            "upstream": upstream.id if upstream else (txn.get("upstream_id") if txn else None),
        }
        self.events.append(event)
        if len(self.events) > MAX_EVENTS:
            del self.events[: len(self.events) - MAX_EVENTS]

    def _schedule(self, delay_ms: float, callback: Callable[..., None], *args: Any) -> Any:
        assert self.loop is not None
        holder: dict[str, Any] = {}

        def runner() -> None:
            handle = holder.get("handle")
            if handle is not None:
                self._timers.discard(handle)
            callback(*args)

        handle = self.loop.call_later(max(0.0, delay_ms / 1000.0), runner)
        holder["handle"] = handle
        self._timers.add(handle)
        return handle

    def _cancel(self, handle: Any | None) -> None:
        if handle is None:
            return
        handle.cancel()
        self._timers.discard(handle)

    # ---------------------------------------------------------------- submit
    async def _submit(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("请求体必须是 JSON 对象")
        requested = payload.get("networks", ["both"])
        if requested == "both" or requested is None or requested == []:
            nets = list(self.networks.values())
        else:
            if not isinstance(requested, list):
                raise ValueError("networks 必须是网络 id 列表或 \"both\"")
            nets = []
            for nid in requested:
                net = self.networks.get(str(nid))
                if net is None:
                    raise ValueError(f"未知网络：{nid!r}")
                if net not in nets:
                    nets.append(net)
            if not nets:
                raise ValueError("至少选择一个网络")

        client_id = str(payload.get("client_id") or self.default_client_id)
        try:
            cid_bytes = client_id.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("客户端标识必须是 UTF-8 文本") from exc
        if not cid_bytes or len(cid_bytes) > 250:
            raise ValueError("客户端标识长度必须在 1..250 字节之间")

        mac_text = str(payload.get("mac") or self.default_mac)
        chaddr = _parse_mac(mac_text)
        xid = parse_xid(payload.get("xid"))

        timeout_ms = int(payload.get("timeout_ms") or self.default_timeout_ms)
        if not 100 <= timeout_ms <= self.max_timeout_ms:
            raise ValueError(f"超时必须为 100..{self.max_timeout_ms} 毫秒")

        requested_ip: str | None = None
        if payload.get("requested_ip"):
            requested_ip = str(ipaddress.IPv4Address(str(payload["requested_ip"])))

        for net in nets:
            key = (xid, cid_bytes)
            if (net.id, key) in self.pending:
                raise ValueError(
                    f"{net.label} 已有相同事务号与客户端标识的请求在途；请等待其完成或超时"
                )

        self._batch_no += 1
        batch = f"B{self._batch_no}"
        created = _now_ms()
        created_ids: list[str] = []
        for net in nets:
            self._txn_no += 1
            txn_id = f"T{self._txn_no}"
            upstream = self.upstreams[net.upstream_id]
            key = (xid, cid_bytes)
            timeout_handle = self._schedule(
                timeout_ms, self._on_timeout, txn_id, self.epoch
            )
            txn: dict[str, Any] = {
                "id": txn_id,
                "batch": batch,
                "network": net.id,
                "network_label": net.label,
                "xid": xid,
                "xid_hex": f"0x{xid:08x}",
                "client_id": client_id,
                "client_id_hex": cid_bytes.hex(),
                "mac": mac_text,
                "chaddr": chaddr,
                "cid_bytes": cid_bytes,
                "state": "pending",
                "upstream_id": upstream.id,
                "upstream_label": upstream.label,
                "upstream_endpoint": upstream.endpoint,
                "upstream_server_ip": upstream.server_ip,
                "created_ms": created,
                "deadline_ms": created + timeout_ms,
                "timeout_ms": timeout_ms,
                "completed_ms": None,
                "offered_ms": None,
                "latency_ms": None,
                "offer": None,
                "client_addr": None,
                "relay_seen_ms": None,
                "relay_replied_ms": None,
                "late_discards": 0,
                "_timeout_handle": timeout_handle,
            }
            self.txns[txn_id] = txn
            self.pending[(net.id, key)] = txn_id
            self.by_key[(net.id, key)] = txn_id
            net.stats["submitted"] += 1
            created_ids.append(txn_id)
            self._emit(
                "submit",
                "info",
                f"{net.label} 发送 DISCOVER → {upstream.label}"
                f"（{upstream.endpoint}，server-id {upstream.server_ip}），"
                f"xid {txn['xid_hex']}，client {client_id}",
                network=net,
                txn=txn,
                upstream=upstream,
            )
            assert net.client_transport is not None
            discover = dhcp.encode_discover(
                xid=xid,
                chaddr=chaddr,
                client_id=cid_bytes,
                requested_ip=requested_ip,
            )
            net.client_transport.sendto(discover, (net.relay_host, net.relay_port))

        self._prune_txns()
        return {"batch": batch, "xid": xid, "xid_hex": f"0x{xid:08x}", "txns": created_ids}

    def _prune_txns(self) -> None:
        if len(self.txns) <= MAX_TXNS:
            return
        for txn_id, txn in list(self.txns.items()):
            if txn["state"] == "pending":
                continue
            self.txns.pop(txn_id, None)
            key = (txn["xid"], txn["cid_bytes"])
            if self.by_key.get((txn["network"], key)) == txn_id:
                self.by_key.pop((txn["network"], key), None)
            if len(self.txns) <= MAX_TXNS:
                break

    # ---------------------------------------------------------------- relay
    def on_client_discover(self, net: NetworkRuntime, msg: dhcp.DHCPMessage, addr: tuple) -> None:
        if msg.message_type != dhcp.DHCPDISCOVER:
            self._emit("relay_drop", "warn", f"{net.label} 中转收到非 DISCOVER 报文，已忽略", network=net)
            return
        cid = msg.client_identifier or msg.chaddr
        key = (msg.xid, cid)
        txn_id = self.pending.get((net.id, key))
        if txn_id is None:
            latest = self.by_key.get((net.id, key))
            txn = self.txns.get(latest) if latest else None
            self._late_drop(net, txn, "中转未找到进行中的事务", sender="客户端")
            return
        txn = self.txns[txn_id]
        if txn["state"] != "pending":
            self._late_drop(net, txn, "事务已结束", sender="客户端")
            return
        if ipaddress.IPv4Address(msg.giaddr) != ipaddress.IPv4Address("0.0.0.0"):
            self._emit(
                "relay_drop",
                "warn",
                f"{net.label} 中转收到客户端报文却带 giaddr {msg.giaddr}（应为 0.0.0.0），已丢弃",
                network=net,
                txn=txn,
            )
            return
        if (addr[0], addr[1]) != (net.client_host, net.client_port):
            self._emit(
                "relay_drop",
                "warn",
                f"{net.label} 中转收到非本网终端的报文 {addr[0]}:{addr[1]}，已丢弃",
                network=net,
                txn=txn,
            )
            return
        upstream = self.upstreams[txn["upstream_id"]]
        if upstream.transport is None:
            self._emit("relay_drop", "warn", f"上游 {upstream.label} 不可用", network=net, txn=txn)
            return
        txn["client_addr"] = addr
        txn["relay_seen_ms"] = _now_ms()
        forwarded = dhcp.encode_discover(
            xid=msg.xid,
            chaddr=msg.chaddr,
            client_id=cid,
            requested_ip=msg.option_ip(dhcp.OPT_REQUESTED_IP),
            broadcast=bool(msg.flags & dhcp.BROADCAST_FLAG),
            giaddr=net.relay_ip,
        )
        assert net.relay_transport is not None
        net.relay_transport.sendto(forwarded, (upstream.host, upstream.port))
        self._emit(
            "relay_fwd",
            "info",
            f"{net.label} 中转收到客户端 DISCOVER，加上 giaddr {net.relay_ip} "
            f"→ {upstream.label}（{upstream.endpoint}）",
            network=net,
            txn=txn,
            upstream=upstream,
        )

    # --------------------------------------------------------------- server
    def on_server_datagram(self, server: ServerRuntime, msg: dhcp.DHCPMessage, addr: tuple) -> None:
        if msg.message_type != dhcp.DHCPDISCOVER:
            return
        net_id = self.giaddr_to_net.get(msg.giaddr)
        scope = server.scopes.get(net_id) if net_id else None
        if scope is None:
            server.stats["dropped"] += 1
            self._emit(
                "server_drop",
                "warn",
                f"{server.label} 收到 DISCOVER，但 giaddr {msg.giaddr} 无对应作用域，未应答",
                upstream=server,
            )
            return
        net = self.networks[net_id]
        server.stats["received"] += 1
        cid = msg.client_identifier or msg.chaddr
        self._emit(
            "server_recv",
            "info",
            f"{server.label} 收到 {net.label} 的 DISCOVER（giaddr {msg.giaddr}），"
            f"xid 0x{msg.xid:08x}，将在 {server.delay_ms}ms 后应答",
            network=net,
            upstream=server,
        )
        epoch = self.epoch
        self._schedule(
            server.delay_ms,
            self._on_server_send,
            server,
            msg.xid,
            msg.chaddr,
            cid,
            msg.giaddr,
            addr,
            net_id,
            epoch,
            server.delay_ms,
        )

    def _on_server_send(
        self,
        server: ServerRuntime,
        xid: int,
        chaddr: bytes,
        cid: bytes,
        giaddr: str,
        relay_addr: tuple,
        net_id: str,
        epoch: int,
        delay_ms: int,
    ) -> None:
        if epoch != self.epoch or server.transport is None:
            return
        net = self.networks[net_id]
        scope = server.scopes[net_id]
        ip = self._allocate(server, net_id, cid)
        if ip is None:
            server.stats["dropped"] += 1
            self._emit(
                "server_drop",
                "warn",
                f"{server.label} 的 {net.label} 作用域地址池已耗尽，未应答",
                network=net,
                upstream=server,
            )
            return
        grant = dhcp.LeaseGrant(
            yiaddr=ip,
            subnet_mask=net.subnet_mask,
            routers=scope.router,
            dns=scope.dns,
            lease_time=scope.lease_time,
            renewal_time=scope.renewal_time,
            server_id=server.server_ip,
        )
        offer = dhcp.encode_offer(
            xid=xid,
            chaddr=chaddr,
            client_id=cid,
            grant=grant,
            giaddr=giaddr,
        )
        server.transport.sendto(offer, relay_addr)
        server.stats["offered"] += 1
        txn = None
        key = (xid, cid)
        pending_id = self.pending.get((net_id, key))
        if pending_id:
            txn = self.txns.get(pending_id)
        self._emit(
            "server_offer",
            "ok",
            f"{server.label} 为 {net.label} 提供 {ip}"
            f"（server-id {server.server_ip}，延迟 {delay_ms}ms 后发出）",
            network=net,
            txn=txn,
            upstream=server,
        )

    def _allocate(self, server: ServerRuntime, net_id: str, cid: bytes) -> str | None:
        key = (net_id, cid.hex())
        if key in server.lease_ips:
            return server.lease_ips[key]
        pool = server.scopes[net_id].pool
        used = set(server.lease_ips.values())
        for offset in range(len(pool)):
            candidate = pool[(server.cursor + offset) % len(pool)]
            if candidate not in used:
                server.cursor = (server.cursor + offset + 1) % len(pool)
                server.lease_ips[key] = candidate
                return candidate
        return None

    # ---------------------------------------------------------- relay reply
    def on_relay_offer(self, net: NetworkRuntime, data: bytes, msg: dhcp.DHCPMessage, addr: tuple) -> None:
        if msg.message_type != dhcp.DHCPOFFER:
            self._emit("relay_drop", "warn", f"{net.label} 中转收到非 OFFER 报文，已忽略", network=net)
            return
        cid = msg.client_identifier or msg.chaddr
        key = (msg.xid, cid)
        pending_id = self.pending.get((net.id, key))
        latest_id = self.by_key.get((net.id, key))
        latest = self.txns.get(latest_id) if latest_id else None

        sender = self.server_by_port.get(int(addr[1]))
        if pending_id is None:
            self._late_drop(
                net,
                latest,
                "中转已没有进行中的事务",
                sender=sender.label if sender else f"{addr[0]}:{addr[1]}",
                offer_ip=msg.yiaddr,
            )
            return

        txn = self.txns[pending_id]
        if sender is None or sender.id != txn["upstream_id"]:
            self._emit(
                "source_mismatch",
                "warn",
                f"{net.label} 中转收到来源 {addr[0]}:{addr[1]} 的 OFFER，"
                f"与本事务登记的上游 {txn['upstream_label']} 不符，已丢弃",
                network=net,
                txn=txn,
            )
            return
        if txn["state"] != "pending":
            self._late_drop(net, txn, "事务已结束", sender=sender.label, offer_ip=msg.yiaddr)
            return
        if txn["client_addr"] is None:
            self._emit("relay_drop", "warn", f"{net.label} 中转缺少客户端地址，无法回送", network=net, txn=txn)
            return
        txn["relay_replied_ms"] = _now_ms()
        assert net.client_transport is not None
        net.client_transport.sendto(data, txn["client_addr"])
        self._emit(
            "relay_reply",
            "info",
            f"{net.label} 中转收到 {sender.label} 的 OFFER（{msg.yiaddr}），回送终端 {txn['client_addr'][0]}:{txn['client_addr'][1]}",
            network=net,
            txn=txn,
            upstream=sender,
        )

    # -------------------------------------------------------------- terminal
    def on_client_offer(self, net: NetworkRuntime, msg: dhcp.DHCPMessage, addr: tuple) -> None:
        if msg.message_type != dhcp.DHCPOFFER:
            return
        cid = msg.client_identifier or msg.chaddr
        key = (msg.xid, cid)
        pending_id = self.pending.get((net.id, key))
        if pending_id is None:
            latest_id = self.by_key.get((net.id, key))
            latest = self.txns.get(latest_id) if latest_id else None
            self._late_drop(net, latest, "终端收到时事务已结束", sender="中转", offer_ip=msg.yiaddr)
            return
        txn = self.txns[pending_id]
        if txn["state"] != "pending":
            self._late_drop(net, txn, "事务已结束", sender="中转", offer_ip=msg.yiaddr)
            return
        upstream = self.upstreams[txn["upstream_id"]]
        received = _now_ms()
        yiaddr = msg.yiaddr
        try:
            subnet_ok = ipaddress.IPv4Address(yiaddr) in ipaddress.ip_network(net.subnet)
        except ValueError:
            subnet_ok = False
        mask_raw = msg.options.get(dhcp.OPT_SUBNET_MASK)
        subnet_mask = (
            str(ipaddress.IPv4Address(mask_raw))
            if mask_raw and len(mask_raw) == 4
            else net.subnet_mask
        )
        offer = {
            "yiaddr": yiaddr,
            "subnet_mask": subnet_mask,
            "server_id": msg.option_ip(dhcp.OPT_SERVER_IDENTIFIER),
            "upstream_id": upstream.id,
            "upstream_label": upstream.label,
            "subnet_ok": subnet_ok,
            "received_ms": received,
            "latency_ms": received - txn["created_ms"],
            "lease_time": int.from_bytes(msg.options.get(dhcp.OPT_LEASE_TIME, b"\x00\x00\x00\x00"), "big"),
            "router": self._opt_ip_list(msg.options.get(dhcp.OPT_ROUTER)),
            "dns": self._opt_ip_list(msg.options.get(dhcp.OPT_DOMAIN_NAME_SERVER)),
        }
        txn["state"] = "offered"
        txn["offer"] = offer
        txn["offered_ms"] = received
        txn["completed_ms"] = received
        txn["latency_ms"] = offer["latency_ms"]
        self.pending.pop((net.id, key), None)
        self._cancel(txn.get("_timeout_handle"))
        net.stats["offered"] += 1
        level = "ok"
        suffix = ""
        if not subnet_ok:
            net.stats["wrong_subnet"] += 1
            level = "warn"
            suffix = f"，但地址不在本网 {net.subnet} 内"
        self._emit(
            "client_offer",
            level,
            f"{net.label} 终端收到 OFFER：{yiaddr}（来源 {upstream.label}，"
            f"server-id {offer['server_id']}，耗时 {offer['latency_ms']}ms）{suffix}",
            network=net,
            txn=txn,
            upstream=upstream,
        )
        if txn["upstream_id"] != net.upstream_id:
            self._emit(
                "pinned",
                "info",
                f"{net.label} 当前路由已是 {self.upstreams[net.upstream_id].label}，"
                f"但本笔按发送时登记仍由 {upstream.label} 应答（已转发请求不迁移）",
                network=net,
                txn=txn,
                upstream=upstream,
            )

    @staticmethod
    def _opt_ip_list(raw: bytes | None) -> list[str]:
        if not raw or len(raw) % 4:
            return []
        return [
            str(ipaddress.IPv4Address(raw[i : i + 4])) for i in range(0, len(raw), 4)
        ]

    # ---------------------------------------------------------------- timers
    def _on_timeout(self, txn_id: str, epoch: int) -> None:
        if epoch != self.epoch:
            return
        txn = self.txns.get(txn_id)
        if not txn or txn["state"] != "pending":
            return
        net = self.networks[txn["network"]]
        key = (txn["xid"], txn["cid_bytes"])
        txn["state"] = "timeout"
        txn["completed_ms"] = _now_ms()
        self.pending.pop((net.id, key), None)
        net.stats["timed_out"] += 1
        self._emit(
            "timeout",
            "warn",
            f"{net.label} 事务 {txn['id']} 超过 {txn['timeout_ms']}ms 未收到 OFFER，"
            "状态结束；此后到达的应答一律丢弃",
            network=net,
            txn=txn,
            upstream=self.upstreams[txn["upstream_id"]],
        )

    def _late_drop(
        self,
        net: NetworkRuntime,
        txn: dict[str, Any] | None,
        reason: str,
        *,
        sender: str,
        offer_ip: str | None = None,
    ) -> None:
        net.stats["late_dropped"] += 1
        state = txn["state"] if txn else "未知"
        since = ""
        if txn and txn.get("completed_ms"):
            since = f"，该事务已{('完成' if state == 'offered' else '超时')} {_now_ms() - txn['completed_ms']}ms"
        detail = f"，OFFER 地址 {offer_ip}" if offer_ip else ""
        self._emit(
            "late_drop",
            "discard",
            f"{net.label} 丢弃迟到应答：{reason}（原事务 {txn['id'] if txn else '未知'}，"
            f"状态 {state}{since}，来源 {sender}）{detail}",
            network=net,
            txn=txn,
        )
        if txn:
            txn["late_discards"] += 1

    # ------------------------------------------------------------- probes
    def _find_offered_txn(self, net: NetworkRuntime, txn_id: str) -> dict[str, Any]:
        txn = self.txns.get(txn_id)
        if txn is None:
            raise ValueError(f"未找到事务 {txn_id!r}")
        if txn["network"] != net.id:
            raise ValueError(f"事务 {txn_id} 不属于 {net.label}")
        if not txn.get("offer"):
            raise ValueError(f"事务 {txn_id} 尚未收到 OFFER，不能用于探测")
        return txn

    @staticmethod
    def _target_in_subnet(ip: str, yiaddr: str, mask: str) -> bool:
        """Same L2 reachability test the terminal performs with OFFER fields."""
        net = ipaddress.IPv4Network(f"{yiaddr}/{mask}", strict=False)
        return ipaddress.IPv4Address(ip) in net

    async def _submit_probe(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("请求体必须是 JSON 对象")
        net = self.networks.get(str(payload.get("network") or ""))
        if net is None:
            raise ValueError(f"未知网络：{payload.get('network')!r}")
        txn = self._find_offered_txn(net, str(payload.get("txn") or ""))
        target = net.targets.get(str(payload.get("target") or ""))
        if target is None:
            raise ValueError(f"未知测试目标：{payload.get('target')!r}")
        timeout_ms = int(payload.get("timeout_ms") or self.probe_default_timeout_ms)
        if not 100 <= timeout_ms <= self.probe_max_timeout_ms:
            raise ValueError(f"探测超时必须为 100..{self.probe_max_timeout_ms} 毫秒")
        offer = txn["offer"]
        return self._start_probe(net, txn, target, timeout_ms, retry_of=None)

    def _start_probe(
        self,
        net: NetworkRuntime,
        txn: dict[str, Any],
        target: EchoTargetRuntime,
        timeout_ms: int,
        *,
        retry_of: str | None,
    ) -> dict[str, Any]:
        offer = txn["offer"]
        yiaddr = offer["yiaddr"]
        mask = offer["subnet_mask"]
        scope = self._target_in_subnet(target.test_ip, yiaddr, mask)
        created = _now_ms()
        self._probe_no += 1
        probe_id = uuid.uuid4().bytes
        probe_id_hex = probe_id.hex()
        prb_id = f"P{self._probe_no}"
        prb: dict[str, Any] = {
            "id": prb_id,
            "probe_id_hex": probe_id_hex,
            "network": net.id,
            "network_label": net.label,
            "txn_id": txn["id"],
            "offer_ip": yiaddr,
            "subnet_mask": mask,
            "offer_gateway": offer["router"][0] if offer["router"] else None,
            "lab_gateway": net.gateway_ip,
            "target_id": target.id,
            "target_label": target.label,
            "target_kind": target.kind,
            "target_ip": target.test_ip,
            "scope": "direct" if scope else "cross",
            "state": "pending",
            "result": None,
            "gateway_reason": None,
            "created_ms": created,
            "deadline_ms": created + timeout_ms,
            "timeout_ms": timeout_ms,
            "completed_ms": None,
            "latency_ms": None,
            "reply_marker": None,
            "path": [],
            "retry_of": retry_of,
            "retry_children": [],
            "late_discards": 0,
            "client_addr": (net.client_host, net.probe_port),
            "_timeout_handle": None,
        }

        if not scope:
            offered_gw = offer["router"][0] if offer["router"] else None
            if offered_gw is None:
                prb["gateway_reason"] = "OFFER 未下发网关（router 选项为空）"
            elif offered_gw != net.gateway_ip:
                prb["gateway_reason"] = (
                    f"OFFER 下发网关 {offered_gw} 与本网演练网关 {net.gateway_ip} 不一致，"
                    "本网关拒绝代转"
                )
            if prb["gateway_reason"]:
                # No packet leaves the terminal: the gateway is not usable for
                # this cross-subnet probe, so this is a terminal decision, not
                # an echo timeout and not a drop at the gateway socket.
                prb["state"] = "gateway_unavailable"
                prb["result"] = "gateway_unavailable"
                prb["completed_ms"] = _now_ms()
                prb["latency_ms"] = prb["completed_ms"] - created
                prb["path"].append(
                    {"hop": "terminal", "label": f"终端 {yiaddr}/{mask}", "at_ms": _now_ms()}
                )
                prb["path"].append(
                    {
                        "hop": "gw_blocked",
                        "label": f"终端不发报文：{prb['gateway_reason']}",
                        "at_ms": _now_ms(),
                    }
                )
                self.probes[prb_id] = prb
                net.stats["probes_gw_unavailable"] += 1
                self._emit(
                    "probe_gw_block",
                    "warn",
                    f"{net.label} 探测 {target.test_ip}（{target.label}）判定为跨网，"
                    f"但{prb['gateway_reason']}，探测结束：网关不可用",
                    network=net,
                    prb=prb,
                )
                self._prune_probes()
                return {"probe": prb_id, "state": prb["state"], "retry_of": retry_of}

        timeout_handle = self._schedule(
            timeout_ms, self._on_probe_timeout, prb_id, self.epoch
        )
        prb["_timeout_handle"] = timeout_handle
        self.probes[prb_id] = prb
        self.probe_by_id[probe_id] = prb_id
        net.stats["probes_submitted"] += 1
        prb["path"].append(
            {"hop": "terminal", "label": f"终端 {yiaddr}/{mask}", "at_ms": _now_ms()}
        )

        datagram = probe.encode_request(probe_id, target.test_ip)
        assert net.probe_transport is not None
        if scope:
            assert target.transport is not None
            net.probe_transport.sendto(datagram, (target.host, target.port))
            prb["path"].append(
                {
                    "hop": "send_direct",
                    "label": f"同子网直连 → 回显样例 {target.test_ip}（{target.endpoint}）",
                    "at_ms": _now_ms(),
                }
            )
            self._emit(
                "probe_send",
                "info",
                f"{net.label} 用 OFFER 地址 {yiaddr}/{mask} 判定 {target.test_ip} 为同子网，"
                f"直连发往 {target.label}",
                network=net,
                prb=prb,
            )
        else:
            assert net.gateway is not None and net.gateway.transport is not None
            net.probe_transport.sendto(datagram, (net.gateway.host, net.gateway.port))
            prb["path"].append(
                {
                    "hop": "send_gateway",
                    "label": f"跨网 → 演练网关 {net.gateway_ip}（{net.gateway.endpoint}）",
                    "at_ms": _now_ms(),
                }
            )
            self._emit(
                "probe_send",
                "info",
                f"{net.label} 用 OFFER 地址 {yiaddr}/{mask} 判定 {target.test_ip} 为跨网，"
                f"交由 OFFER 网关 {offer['router'][0]}（=本网演练网关 {net.gateway_ip}）转发",
                network=net,
                prb=prb,
            )
        self._prune_probes()
        return {"probe": prb_id, "state": prb["state"], "retry_of": retry_of}

    def _prune_probes(self) -> None:
        if len(self.probes) <= MAX_PROBES:
            return
        for prb_id, prb in list(self.probes.items()):
            if prb["state"] == "pending":
                continue
            old_id = bytes.fromhex(prb["probe_id_hex"])
            self.probes.pop(prb_id, None)
            self.probe_by_id.pop(old_id, None)
            self.probe_history.pop(old_id, None)
            if len(self.probes) <= MAX_PROBES:
                break

    # ---- gateway data path
    def on_gateway_datagram(
        self, net: NetworkRuntime, data: bytes, dgram: probe.ProbeDatagram, addr: tuple
    ) -> None:
        assert net.gateway is not None
        prb_id = self.probe_by_id.get(dgram.probe_id)
        prb = self.probes.get(prb_id) if prb_id else None
        if prb is None or prb["state"] != "pending" or prb["network"] != net.id:
            stale_id = self.probe_history.get(dgram.probe_id)
            stale = self.probes.get(stale_id) if stale_id else None
            if stale is not None and stale["network"] == net.id:
                self._probe_late_drop(net, stale, "网关收到已结束探测的迟到请求副本", where="网关")
            else:
                net.gateway.stats["rejected"] += 1
                self._emit(
                    "gw_drop",
                    "warn",
                    f"{net.label} 网关收到无在途探测匹配的报文（probe {dgram.probe_id.hex()[:8]}…），已丢弃",
                    network=net,
                )
            return
        if (addr[0], addr[1]) != (net.client_host, net.probe_port):
            net.gateway.stats["rejected"] += 1
            self._emit(
                "gw_drop",
                "warn",
                f"{net.label} 网关收到非本网探测终端 {addr[0]}:{addr[1]} 的报文，已丢弃",
                network=net,
                prb=prb,
            )
            return
        if dgram.ptype != probe.ECHO_REQUEST:
            net.gateway.stats["rejected"] += 1
            self._emit("gw_drop", "warn", f"{net.label} 网关只转发探测请求，已丢弃", network=net, prb=prb)
            return
        # The gateway only forwards cross-subnet traffic; a direct target would
        # never be routed here in a real L2 segment.
        if self._target_in_subnet(dgram.target_ip, prb["offer_ip"], prb["subnet_mask"]):
            net.gateway.stats["rejected"] += 1
            self._emit(
                "gw_drop",
                "warn",
                f"{net.label} 网关拒绝转发同子网目标 {dgram.target_ip}（应二层直连）",
                network=net,
                prb=prb,
            )
            return
        target = next(
            (t for t in net.targets.values() if t.test_ip == dgram.target_ip), None
        )
        if target is None or target.kind != "remote" or target.transport is None:
            net.gateway.stats["rejected"] += 1
            self._emit(
                "gw_drop",
                "warn",
                f"{net.label} 网关没有目标 {dgram.target_ip} 的跨网路由，未转发",
                network=net,
                prb=prb,
            )
            return
        prb["path"].append(
            {
                "hop": "gateway_fwd",
                "label": f"网关查路由 → 远端回显 {target.test_ip}（{target.endpoint}）",
                "at_ms": _now_ms(),
            }
        )
        net.gateway.stats["forwarded"] += 1
        # Forward out of the GATEWAY's own socket: the echo sample must see the
        # gateway as the source so its reply routes back through the gateway.
        assert net.gateway.transport is not None
        net.gateway.transport.sendto(data, (target.host, target.port))
        self._emit(
            "gw_fwd",
            "info",
            f"{net.label} 网关将探测 {dgram.target_ip} 转发给 {target.label}",
            network=net,
            prb=prb,
        )

    def on_gateway_reply(
        self, net: NetworkRuntime, data: bytes, dgram: probe.ProbeDatagram, addr: tuple
    ) -> None:
        assert net.gateway is not None
        owner = self.echo_by_port.get(int(addr[1]))
        prb_id = self.probe_by_id.get(dgram.probe_id)
        if prb_id is None:
            # A finished attempt's probe id: attribute the stale reply to it.
            stale_id = self.probe_history.get(dgram.probe_id)
            stale = self.probes.get(stale_id) if stale_id else None
            if stale is not None and stale["network"] == net.id:
                self._probe_late_drop(
                    net, stale, "原探测已结束，网关侧迟到回显不予转发", where="网关"
                )
            else:
                net.gateway.stats["rejected"] += 1
                self._emit(
                    "gw_drop",
                    "warn",
                    f"{net.label} 网关收到无法识别的回显应答（probe {dgram.probe_id.hex()[:8]}…），已丢弃",
                    network=net,
                )
            return
        prb = self.probes.get(prb_id)
        if prb is None:
            net.gateway.stats["rejected"] += 1
            return
        if prb["state"] != "pending":
            self._probe_late_drop(net, prb, f"探测已{prb['state']}，网关侧迟到应答", where="网关")
            return
        if owner is None or owner[0] != net.id:
            net.gateway.stats["rejected"] += 1
            self._emit(
                "gw_drop",
                "warn",
                f"{net.label} 网关收到非本网回显端口 {addr[0]}:{addr[1]} 的应答，已丢弃",
                network=net,
                prb=prb,
            )
            return
        prb["path"].append(
            {"hop": "gateway_recv", "label": f"网关收到回显（标记 {dgram.marker}）", "at_ms": _now_ms()}
        )
        net.gateway.stats["replied"] += 1
        assert net.gateway.transport is not None
        net.gateway.transport.sendto(data, prb["client_addr"])
        prb["path"].append(
            {"hop": "gateway_back", "label": "网关回送本网探测终端", "at_ms": _now_ms()}
        )

    # ---- echo sample data path
    def on_echo_datagram(
        self,
        net: NetworkRuntime,
        target: EchoTargetRuntime,
        dgram: probe.ProbeDatagram,
        addr: tuple,
    ) -> None:
        target.stats["received"] += 1
        if dgram.ptype != probe.ECHO_REQUEST:
            return
        if dgram.target_ip != target.test_ip:
            self._emit(
                "echo_drop",
                "warn",
                f"{net.label} {target.label} 收到目标地址不符的探测（{dgram.target_ip}），未应答",
                network=net,
            )
            return
        self._emit(
            "echo_recv",
            "info",
            f"{net.label} {target.label}（{target.test_ip}）收到探测，{target.delay_ms}ms 后回显，"
            f"回包标记 {target.marker}",
            network=net,
        )
        self._schedule(
            target.delay_ms,
            self._on_echo_reply,
            net,
            target,
            dgram.probe_id,
            tuple(addr),
            self.epoch,
        )

    def _on_echo_reply(
        self,
        net: NetworkRuntime,
        target: EchoTargetRuntime,
        probe_id: bytes,
        client_addr: tuple,
        epoch: int,
    ) -> None:
        if epoch != self.epoch or target.transport is None:
            return
        reply = probe.encode_reply(
            probe_id, target.test_ip, target.marker, net.id
        )
        target.transport.sendto(reply, client_addr)
        target.stats["replied"] += 1
        prb_id = self.probe_by_id.get(probe_id)
        prb = self.probes.get(prb_id) if prb_id else None
        self._emit(
            "echo_reply",
            "info",
            f"{net.label} {target.label} 回显已发出（标记 {target.marker}）→ {client_addr[0]}:{client_addr[1]}",
            network=net,
            prb=prb,
        )

    # ---- probe terminal data path
    def on_probe_client_datagram(
        self, net: NetworkRuntime, dgram: probe.ProbeDatagram, addr: tuple
    ) -> None:
        prb_id = self.probe_by_id.get(dgram.probe_id)
        if prb_id is None:
            stale_id = self.probe_history.get(dgram.probe_id)
            stale = self.probes.get(stale_id) if stale_id else None
            if stale is not None and stale["network"] == net.id:
                self._probe_late_drop(
                    net, stale, "该探测号对应的探测已结束，迟到回显不能算作本次成功", where="终端"
                )
            else:
                self._emit(
                    "probe_late",
                    "discard",
                    f"{net.label} 探测终端收到无法识别的回显（probe {dgram.probe_id.hex()[:8]}…），丢弃",
                    network=net,
                )
            return
        prb = self.probes[prb_id]
        if prb["network"] != net.id:
            self._emit(
                "probe_late",
                "discard",
                f"{net.label} 探测终端收到外网名探测的回显，丢弃",
                network=net,
                prb=prb,
            )
            return
        if prb["state"] != "pending":
            self._probe_late_drop(
                net, prb, f"探测已{prb['state']}，迟到回显不能算作本次结果", where="终端"
            )
            return
        target = net.targets.get(prb["target_id"])
        if target is None:
            self._emit(
                "probe_late",
                "discard",
                f"{net.label} 探测终端找不到目标 {prb['target_id']}，丢弃回显",
                network=net,
                prb=prb,
            )
            return
        # Direct replies come straight from the echo sample; cross-subnet
        # replies are relayed back by this network's gateway socket.
        assert net.gateway is not None
        expected_ports = {target.port}
        if prb["scope"] == "cross":
            expected_ports.add(net.gateway.port)
        if int(addr[1]) not in expected_ports or addr[0] != net.client_host:
            self._emit(
                "probe_late",
                "discard",
                f"{net.label} 探测终端收到来源 {addr[0]}:{addr[1]} 的异常回显"
                f"（期望 {target.label} 或本网网关端口），丢弃",
                network=net,
                prb=prb,
            )
            return
        if dgram.marker != target.marker or dgram.target_ip != target.test_ip:
            self._emit(
                "probe_late",
                "discard",
                f"{net.label} 回显标记/目标不符（收到 {dgram.marker} / {dgram.target_ip}），丢弃",
                network=net,
                prb=prb,
            )
            return
        received = _now_ms()
        prb["state"] = "success"
        prb["result"] = "success"
        prb["completed_ms"] = received
        prb["latency_ms"] = received - prb["created_ms"]
        prb["reply_marker"] = dgram.marker
        prb["path"].append(
            {
                "hop": "terminal_recv",
                "label": f"终端收到回显，标记 {dgram.marker}，确认来自本网 {target.label}",
                "at_ms": received,
            }
        )
        self.probe_by_id.pop(dgram.probe_id, None)
        self.probe_history[dgram.probe_id] = prb_id
        self._cancel(prb.get("_timeout_handle"))
        net.stats["probes_succeeded"] += 1
        self._emit(
            "probe_ok",
            "ok",
            f"{net.label} 探测 {target.test_ip} 成功：走【{prb['scope'] == 'direct' and '直连' or '网关转发'}】路径，"
            f"回包标记 {dgram.marker}，耗时 {prb['latency_ms']}ms",
            network=net,
            prb=prb,
        )

    def _probe_late_drop(
        self, net: NetworkRuntime, prb: dict[str, Any], reason: str, *, where: str
    ) -> None:
        net.stats["probes_late_dropped"] += 1
        prb["late_discards"] += 1
        self._emit(
            "probe_late",
            "discard",
            f"{net.label} 丢弃探测 {prb['id']} 的迟到回显：{reason}（{where}侧）",
            network=net,
            prb=prb,
        )

    def _on_probe_timeout(self, prb_id: str, epoch: int) -> None:
        if epoch != self.epoch:
            return
        prb = self.probes.get(prb_id)
        if not prb or prb["state"] != "pending":
            return
        net = self.networks[prb["network"]]
        prb["state"] = "timeout"
        prb["result"] = "timeout"
        prb["completed_ms"] = _now_ms()
        prb["latency_ms"] = prb["completed_ms"] - prb["created_ms"]
        old_id = bytes.fromhex(prb["probe_id_hex"])
        self.probe_by_id.pop(old_id, None)
        self.probe_history[old_id] = prb_id
        net.stats["probes_timeout"] += 1
        prb["path"].append(
            {"hop": "timeout", "label": f"等待 {prb['timeout_ms']}ms 未收到回显，回显超时", "at_ms": prb["completed_ms"]}
        )
        self._emit(
            "probe_timeout",
            "warn",
            f"{net.label} 探测 {prb['target_ip']}（{prb['target_label']}）回显超时；"
            "可立即重试，上一笔迟到回显将按新探测号丢弃",
            network=net,
            prb=prb,
        )

    async def _retry_probe(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("请求体必须是 JSON 对象")
        original_id = str(payload.get("probe") or "")
        original = self.probes.get(original_id)
        if original is None:
            raise ValueError(f"未找到探测 {original_id!r}")
        if original["state"] != "timeout":
            raise ValueError("只有回显超时的探测可以重试")
        net = self.networks[original["network"]]
        txn = self._find_offered_txn(net, original["txn_id"])
        target = net.targets[original["target_id"]]
        timeout_ms = int(payload.get("timeout_ms") or original["timeout_ms"])
        if not 100 <= timeout_ms <= self.probe_max_timeout_ms:
            raise ValueError(f"探测超时必须为 100..{self.probe_max_timeout_ms} 毫秒")
        result = self._start_probe(net, txn, target, timeout_ms, retry_of=original_id)
        new_id = result["probe"]
        original["retry_children"].append(new_id)
        self._emit(
            "probe_retry",
            "info",
            f"{net.label} 立即重试探测 {original_id} → 新探测 {new_id}（全新探测号，"
            "上一笔迟到回显不会计入本次）",
            network=net,
            prb=self.probes[new_id],
        )
        return result

    async def _set_probe_delay(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("请求体必须是 JSON 对象")
        net = self.networks.get(str(payload.get("network") or ""))
        if net is None:
            raise ValueError(f"未知网络：{payload.get('network')!r}")
        target = net.targets.get(str(payload.get("target") or ""))
        if target is None:
            raise ValueError(f"未知测试目标：{payload.get('target')!r}")
        try:
            delay = int(payload.get("delay_ms"))
        except (TypeError, ValueError) as exc:
            raise ValueError("delay_ms 必须是整数") from exc
        if not 0 <= delay <= self.probe_max_delay_ms:
            raise ValueError(f"delay_ms 必须在 0..{self.probe_max_delay_ms}")
        old = target.delay_ms
        target.delay_ms = delay
        self._emit(
            "probe_delay",
            "info",
            f"{net.label} {target.label} 回显延迟调整：{old}ms → {delay}ms（只影响之后到达的探测）",
            network=net,
        )
        return {"network": net.id, "target": target.id, "delay_ms": delay}

    # --------------------------------------------------------------- actions
    async def _switch(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("请求体必须是 JSON 对象")
        nid = str(payload.get("network") or "")
        uid = str(payload.get("upstream") or "")
        net = self.networks.get(nid)
        if net is None:
            raise ValueError(f"未知网络：{nid!r}")
        upstream = self.upstreams.get(uid)
        if upstream is None:
            raise ValueError(f"未知上游：{uid!r}")
        old = self.upstreams[net.upstream_id]
        if old.id == upstream.id:
            return {"network": nid, "upstream": uid, "changed": False}
        in_flight = sum(
            1
            for txn in self.txns.values()
            if txn["network"] == nid and txn["state"] == "pending"
        )
        net.upstream_id = upstream.id
        note = f"；进行中 {in_flight} 笔仍由 {old.label} 应答" if in_flight else ""
        self._emit(
            "switch",
            "switch",
            f"{net.label} 上游切换：{old.label} → {upstream.label}；新请求立即发往 "
            f"{upstream.endpoint}{note}",
            network=net,
            upstream=upstream,
        )
        return {
            "network": nid,
            "upstream": uid,
            "changed": True,
            "in_flight": in_flight,
        }

    async def _set_delay(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("请求体必须是 JSON 对象")
        uid = str(payload.get("upstream") or "")
        server = self.upstreams.get(uid)
        if server is None:
            raise ValueError(f"未知上游：{uid!r}")
        try:
            delay = int(payload.get("delay_ms"))
        except (TypeError, ValueError) as exc:
            raise ValueError("delay_ms 必须是整数") from exc
        if not 0 <= delay <= self.max_delay_ms:
            raise ValueError(f"delay_ms 必须在 0..{self.max_delay_ms}")
        old = server.delay_ms
        server.delay_ms = delay
        self._emit(
            "delay",
            "info",
            f"{server.label} 应答延迟调整：{old}ms → {delay}ms（只影响之后到达服务端的请求）",
            upstream=server,
        )
        return {"upstream": uid, "delay_ms": delay}

    async def _reset(self) -> dict[str, Any]:
        self.epoch += 1
        for handle in list(self._timers):
            handle.cancel()
        self._timers.clear()
        self.txns.clear()
        self.pending.clear()
        self.by_key.clear()
        self.events.clear()
        self.probes.clear()
        self.probe_by_id.clear()
        self.probe_history.clear()
        self._seq = 0
        self._batch_no = 0
        self._txn_no = 0
        self._probe_no = 0
        for net in self.networks.values():
            net.upstream_id = net.initial_upstream_id
            for key in net.stats:
                net.stats[key] = 0
            if net.gateway is not None:
                for key in net.gateway.stats:
                    net.gateway.stats[key] = 0
            for target in net.targets.values():
                target.delay_ms = target.initial_delay_ms
                target.port = target.initial_port
                for key in target.stats:
                    target.stats[key] = 0
            net.probe_port = net.initial_probe_port
            assert net.gateway is not None
            net.gateway.port = net.gateway.initial_port
        for server in self.upstreams.values():
            server.lease_ips.clear()
            server.cursor = 0
            server.delay_ms = server.initial_delay_ms
            for key in server.stats:
                server.stats[key] = 0
        self._emit("reset", "info", "演练状态已重置：事务、探测、事件、租约、路由与延迟均恢复初始值")
        return {"ok": True}

    # -------------------------------------------------------------- snapshot
    async def _snapshot(self) -> dict[str, Any]:
        now = _now_ms()
        txns_out = []
        for txn in list(self.txns.values())[-120:][::-1]:
            net = self.networks[txn["network"]]
            out = {
                "id": txn["id"],
                "batch": txn["batch"],
                "network": txn["network"],
                "network_label": txn["network_label"],
                "xid": txn["xid"],
                "xid_hex": txn["xid_hex"],
                "client_id": txn["client_id"],
                "client_id_hex": txn["client_id_hex"],
                "mac": txn["mac"],
                "state": txn["state"],
                "sent_to": {
                    "upstream_id": txn["upstream_id"],
                    "label": txn["upstream_label"],
                    "endpoint": txn["upstream_endpoint"],
                    "server_ip": txn["upstream_server_ip"],
                    "pinned": txn["upstream_id"] != net.upstream_id,
                },
                "route_now": {
                    "upstream_id": net.upstream_id,
                    "label": self.upstreams[net.upstream_id].label,
                },
                "created_ms": txn["created_ms"],
                "deadline_ms": txn["deadline_ms"],
                "remaining_ms": max(0, txn["deadline_ms"] - now)
                if txn["state"] == "pending"
                else 0,
                "timeout_ms": txn["timeout_ms"],
                "latency_ms": txn["latency_ms"],
                "offer": txn["offer"],
                "late_discards": txn["late_discards"],
            }
            txns_out.append(out)

        nets_out = []
        for net in self.networks.values():
            received = [
                {
                    "txn": txn["id"],
                    "address": txn["offer"]["yiaddr"],
                    "subnet_mask": txn["offer"]["subnet_mask"],
                    "router": txn["offer"]["router"],
                    "server": txn["offer"]["upstream_label"],
                    "upstream_id": txn["offer"]["upstream_id"],
                    "at_ms": txn["offered_ms"],
                    "subnet_ok": txn["offer"]["subnet_ok"],
                }
                for txn in self.txns.values()
                if txn["network"] == net.id and txn["offer"]
            ][-20:][::-1]
            targets_out = [
                {
                    "id": t.id,
                    "label": t.label,
                    "kind": t.kind,
                    "test_ip": t.test_ip,
                    "endpoint": t.endpoint,
                    "marker": t.marker,
                    "delay_ms": t.delay_ms,
                    "initial_delay_ms": t.initial_delay_ms,
                    "stats": dict(t.stats),
                }
                for t in net.targets.values()
            ]
            assert net.gateway is not None
            nets_out.append(
                {
                    "id": net.id,
                    "label": net.label,
                    "subnet": net.subnet,
                    "subnet_mask": net.subnet_mask,
                    "relay_ip": net.relay_ip,
                    "relay_endpoint": net.relay_endpoint,
                    "client_endpoint": net.client_endpoint,
                    "probe_endpoint": f"{net.client_host}:{net.probe_port}",
                    "gateway_ip": net.gateway.gateway_ip,
                    "gateway_endpoint": net.gateway.endpoint,
                    "gateway_stats": dict(net.gateway.stats),
                    "targets": targets_out,
                    "upstream_id": net.upstream_id,
                    "upstream_label": self.upstreams[net.upstream_id].label,
                    "initial_upstream_id": net.initial_upstream_id,
                    "stats": dict(net.stats),
                    "received": received,
                }
            )

        servers_out = []
        for server in self.upstreams.values():
            servers_out.append(
                {
                    "id": server.id,
                    "label": server.label,
                    "server_ip": server.server_ip,
                    "endpoint": server.endpoint,
                    "delay_ms": server.delay_ms,
                    "initial_delay_ms": server.initial_delay_ms,
                    "scopes": sorted(server.scopes),
                    "stats": dict(server.stats),
                }
            )

        events_out = list(reversed(self.events[-200:]))

        probes_out = []
        for prb in list(self.probes.values())[-120:][::-1]:
            probes_out.append(
                {
                    "id": prb["id"],
                    "network": prb["network"],
                    "network_label": prb["network_label"],
                    "txn_id": prb["txn_id"],
                    "offer_ip": prb["offer_ip"],
                    "subnet_mask": prb["subnet_mask"],
                    "offer_gateway": prb["offer_gateway"],
                    "lab_gateway": prb["lab_gateway"],
                    "target_id": prb["target_id"],
                    "target_label": prb["target_label"],
                    "target_kind": prb["target_kind"],
                    "target_ip": prb["target_ip"],
                    "scope": prb["scope"],
                    "state": prb["state"],
                    "gateway_reason": prb["gateway_reason"],
                    "timeout_ms": prb["timeout_ms"],
                    "remaining_ms": max(0, prb["deadline_ms"] - now)
                    if prb["state"] == "pending"
                    else 0,
                    "latency_ms": prb["latency_ms"],
                    "reply_marker": prb["reply_marker"],
                    "path": prb["path"],
                    "retry_of": prb["retry_of"],
                    "retry_children": list(prb["retry_children"]),
                    "late_discards": prb["late_discards"],
                }
            )

        return {
            "now_ms": now,
            "networks": nets_out,
            "upstreams": servers_out,
            "transactions": txns_out,
            "probes": probes_out,
            "events": events_out,
            "defaults": {
                "timeout_ms": self.default_timeout_ms,
                "client_id": self.default_client_id,
                "mac": self.default_mac,
                "max_delay_ms": self.max_delay_ms,
                "max_timeout_ms": self.max_timeout_ms,
                "probe_timeout_ms": self.probe_default_timeout_ms,
                "probe_max_timeout_ms": self.probe_max_timeout_ms,
                "probe_max_delay_ms": self.probe_max_delay_ms,
            },
            "pending": len(self.pending),
            "probes_pending": sum(1 for p in self.probes.values() if p["state"] == "pending"),
            "epoch": self.epoch,
        }


class ServerProtocol(asyncio.DatagramProtocol):
    def __init__(self, engine: Engine, server: ServerRuntime):
        self.engine = engine
        self.server = server

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        try:
            msg = dhcp.decode_packet(data)
        except dhcp.DHCPCodecError as exc:
            self.engine._emit(
                "server_drop",
                "warn",
                f"{self.server.label} 收到无法解析的报文：{exc}",
                upstream=self.server,
            )
            return
        self.engine.on_server_datagram(self.server, msg, addr)


class RelayProtocol(asyncio.DatagramProtocol):
    def __init__(self, engine: Engine, net: NetworkRuntime):
        self.engine = engine
        self.net = net

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        try:
            msg = dhcp.decode_packet(data)
        except dhcp.DHCPCodecError as exc:
            self.engine._emit(
                "relay_drop",
                "warn",
                f"{self.net.label} 中转收到无法解析的报文：{exc}",
                network=self.net,
            )
            return
        if msg.op == dhcp.BOOTREQUEST:
            self.engine.on_client_discover(self.net, msg, addr)
        elif msg.op == dhcp.BOOTREPLY:
            self.engine.on_relay_offer(self.net, data, msg, addr)


class ClientProtocol(asyncio.DatagramProtocol):
    def __init__(self, engine: Engine, net: NetworkRuntime):
        self.engine = engine
        self.net = net

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        try:
            msg = dhcp.decode_packet(data)
        except dhcp.DHCPCodecError as exc:
            self.engine._emit(
                "client_drop",
                "warn",
                f"{self.net.label} 终端收到无法解析的报文：{exc}",
                network=self.net,
            )
            return
        self.engine.on_client_offer(self.net, msg, addr)


class GatewayProtocol(asyncio.DatagramProtocol):
    """Lab gateway: cross-subnet probe requests out, echo replies back."""

    def __init__(self, engine: Engine, net: NetworkRuntime):
        self.engine = engine
        self.net = net

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        try:
            dgram = probe.decode(data)
        except probe.ProbeCodecError as exc:
            self.engine._emit(
                "gw_drop",
                "warn",
                f"{self.net.label} 网关收到无法解析的探测报文：{exc}",
                network=self.net,
            )
            return
        if dgram.ptype == probe.ECHO_REQUEST:
            self.engine.on_gateway_datagram(self.net, data, dgram, addr)
        elif dgram.ptype == probe.ECHO_REPLY:
            self.engine.on_gateway_reply(self.net, data, dgram, addr)


class EchoProtocol(asyncio.DatagramProtocol):
    """Loopback UDP echo sample; answers after its configured delay."""

    def __init__(self, engine: Engine, net: NetworkRuntime, target: EchoTargetRuntime):
        self.engine = engine
        self.net = net
        self.target = target

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        try:
            dgram = probe.decode(data)
        except probe.ProbeCodecError as exc:
            self.engine._emit(
                "echo_drop",
                "warn",
                f"{self.net.label} {self.target.label} 收到无法解析的报文：{exc}",
                network=self.net,
            )
            return
        self.engine.on_echo_datagram(self.net, self.target, dgram, addr)


class ProbeClientProtocol(asyncio.DatagramProtocol):
    """Per-network terminal socket that owns outstanding probes."""

    def __init__(self, engine: Engine, net: NetworkRuntime):
        self.engine = engine
        self.net = net

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        try:
            dgram = probe.decode(data)
        except probe.ProbeCodecError as exc:
            self.engine._emit(
                "probe_late",
                "discard",
                f"{self.net.label} 探测终端收到无法解析的报文：{exc}",
                network=self.net,
            )
            return
        self.engine.on_probe_client_datagram(self.net, dgram, addr)
