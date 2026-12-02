"""HTTP console for the DHCP relay lab (stdlib only, no external deps)."""

from __future__ import annotations

import argparse
import json
import mimetypes
import os
import posixpath
import sys
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from .engine import ConfigError, Engine

ROOT = Path(__file__).resolve().parent
STATIC_DIR = ROOT / "static"
API_PREFIX = "/api"


def load_config(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        raise ConfigError(f"配置文件不存在：{path}") from None
    except json.JSONDecodeError as exc:
        raise ConfigError(f"配置文件不是合法 JSON：{exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError("配置文件顶层必须是对象")
    return data


class Handler(BaseHTTPRequestHandler):
    server_version = "DHCPLab/1.0"
    protocol_version = "HTTP/1.1"
    engine: Engine  # set on the subclass created by serve()

    # ------------------------------------------------------------- helpers
    def log_message(self, fmt: str, *args) -> None:  # quieter, structured-ish
        sys.stderr.write(
            "[%s] %s\n" % (self.log_date_time_string(), fmt % args)
        )

    def _send_json(self, payload: object, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_error_json(self, status: int, message: str) -> None:
        self._send_json({"error": message}, status)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length > 65536:
            raise ValueError("请求体过大")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError(f"请求体不是合法 JSON：{exc}") from exc
        if not isinstance(data, dict):
            raise ValueError("请求体必须是 JSON 对象")
        return data

    # -------------------------------------------------------------- routing
    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/health":
            self._send_json({"ok": True})
            return
        if path == "/api/state":
            try:
                self._send_json(self.engine.snapshot())
            except RuntimeError as exc:
                self._send_error_json(HTTPStatus.SERVICE_UNAVAILABLE, str(exc))
            return
        if path == "/api/config":
            self._send_json(self.engine.raw_config)
            return
        if path.startswith("/api/"):
            self._send_error_json(HTTPStatus.NOT_FOUND, "未知接口")
            return
        self._serve_static(path)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        routes = {
            "/api/request": self.engine.submit_request,
            "/api/switch": self.engine.switch_route,
            "/api/delay": self.engine.set_delay,
            "/api/probe": self.engine.submit_probe,
            "/api/probe/retry": self.engine.retry_probe,
            "/api/probe/delay": self.engine.set_probe_delay,
            "/api/reset": lambda _payload: self.engine.reset(),
        }
        handler = routes.get(path)
        if handler is None:
            self._send_error_json(HTTPStatus.NOT_FOUND, "未知接口")
            return
        try:
            payload = self._read_json()
            result = handler(payload)
        except ValueError as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
            return
        except RuntimeError as exc:
            self._send_error_json(HTTPStatus.SERVICE_UNAVAILABLE, str(exc))
            return
        except Exception as exc:  # noqa: BLE001 - keep the console alive
            self.log_message("internal error: %s", exc)
            self._send_error_json(HTTPStatus.INTERNAL_SERVER_ERROR, f"内部错误：{exc}")
            return
        self._send_json(result)

    # --------------------------------------------------------------- static
    def _serve_static(self, path: str) -> None:
        if path in ("/", ""):
            path = "/index.html"
        # Only allow files directly under static/ with a known suffix.
        name = posixpath.basename(path)
        if name.startswith(".") or "/" in path.strip("/"):
            self._send_error_json(HTTPStatus.NOT_FOUND, "未找到资源")
            return
        candidate = STATIC_DIR / name
        if not candidate.is_file():
            self._send_error_json(HTTPStatus.NOT_FOUND, "未找到资源")
            return
        body = candidate.read_bytes()
        ctype = mimetypes.guess_type(name)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype += "; charset=utf-8"
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


def serve(config_path: str, host: str, port: int) -> None:
    config = load_config(config_path)
    engine = Engine(config)
    engine.start()

    handler_cls = type("BoundHandler", (Handler,), {"engine": engine})
    httpd = ThreadingHTTPServer((host, port), handler_cls)
    httpd.daemon_threads = True

    print(f"DHCP 演练控制台：http://{host}:{port}/", flush=True)
    for net in engine.networks.values():
        upstream = engine.upstreams[net.upstream_id]
        print(
            f"  {net.label}: 中转 {net.relay_endpoint} / 终端 {net.client_endpoint} → {upstream.label}",
            flush=True,
        )
        assert net.gateway is not None
        print(
            f"    探测网关 {net.gateway.gateway_ip} 于 {net.gateway.endpoint}，"
            f"探测终端 {net.client_host}:{net.probe_port}",
            flush=True,
        )
        for target in net.targets.values():
            print(
                f"    回显样例 {target.id}：{target.test_ip} 于 {target.endpoint}"
                f"（标记 {target.marker}，延迟 {target.delay_ms}ms）",
                flush=True,
            )
    for server in engine.upstreams.values():
        print(f"  {server.label}: UDP {server.endpoint}，scope {sorted(server.scopes)}", flush=True)

    stop = threading.Event()

    def shutdown(*_args) -> None:
        stop.set()

    import signal

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        while not stop.is_set():
            stop.wait(0.5)
    finally:
        httpd.shutdown()
        httpd.server_close()
        engine.stop()
        print("已退出。", flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="双隔离网 DHCP 中转演练")
    parser.add_argument(
        "--config",
        default=os.environ.get("DHCPLAB_CONFIG", "config/lab.json"),
        help="配置文件路径（默认 config/lab.json）",
    )
    parser.add_argument(
        "--host", default=os.environ.get("DHCPLAB_HOST", "0.0.0.0"), help="HTTP 监听地址"
    )
    parser.add_argument(
        "--port", type=int, default=int(os.environ.get("DHCPLAB_PORT", "8080")), help="HTTP 端口"
    )
    args = parser.parse_args(argv)
    if not Path(args.config).is_file():
        print(f"找不到配置文件：{args.config}", file=sys.stderr)
        return 2
    try:
        serve(args.config, args.host, args.port)
    except ConfigError as exc:
        print(f"配置错误：{exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
