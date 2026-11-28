#!/usr/bin/env python3
"""
轻量级自建中国大陆 TLS 1.3 探针服务 (零第三方依赖，仅使用 Python 3 标准库)

部署在你的中国大陆 VPS 上，供境外 VPS 的 reality_neighbor.sh 调用，
用于从中国大陆真实网络环境并发检测候选邻居域名的 TLSv1.3 SNI 可达性与握手延迟，
彻底避免免费公共探针不稳定或限流的问题。

用法示例:
  # 1. 前台启动 (建议设置 --token 防止被公网滥用)
  python3 cn_probe_server.py --host 0.0.0.0 --port 18443 --token my_secret_token

  # 2. 后台常驻运行
  nohup python3 cn_probe_server.py --host 0.0.0.0 --port 18443 --token my_secret_token >/var/log/cn_probe.log 2>&1 &

  # 3. 境外 VPS 扫描时调用
  sudo bash reality_neighbor.sh --cn-probe-url http://<中国VPS_IP>:18443 --cn-probe-token my_secret_token
"""

import argparse
import ipaddress
import json
import os
import re
import socket
import ssl
import statistics
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+$")
MAX_BATCH_DOMAINS = 20
MAX_PROBES_PER_DOMAIN = 5


def is_valid_public_domain(domain: str) -> bool:
    if not domain or len(domain) > 253:
        return False
    domain = domain.strip().lower()
    if domain in ("localhost",) or domain.endswith(".local") or domain.endswith(".internal"):
        return False
    return bool(DOMAIN_RE.match(domain))


def is_public_ip(ip_str: str) -> bool:
    """拒绝私网/环回/保留地址，防止 SSRF 探测内网端口。"""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_global
    except Exception:
        return False


def probe_single_domain(domain: str, count: int = 3, timeout: float = 4.0) -> dict:
    domain = (domain or "").strip().lower()
    if not is_valid_public_domain(domain):
        return {
            "domain": domain,
            "status": "error",
            "error": "invalid_domain",
            "ok_count": 0,
            "total_count": count,
            "latency_ms": None,
        }

    # 先解析公网 IPv4 并做防 SSRF 检查
    try:
        infos = socket.getaddrinfo(domain, 443, socket.AF_INET, socket.SOCK_STREAM)
        resolved_ips = list({info[4][0] for info in infos})
    except Exception as e:
        return {
            "domain": domain,
            "status": "blocked",
            "error": f"dns_failed: {type(e).__name__}",
            "ok_count": 0,
            "total_count": count,
            "latency_ms": None,
        }

    public_ips = [ip for ip in resolved_ips if is_public_ip(ip)]
    if not public_ips:
        return {
            "domain": domain,
            "status": "error",
            "error": "non_public_ip_rejected",
            "ok_count": 0,
            "total_count": count,
            "latency_ms": None,
        }

    target_ip = public_ips[0]
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["h2", "http/1.1"])

    latencies = []
    ok_count = 0
    last_err = None
    tls_ver = None
    alpn_proto = None

    for _ in range(count):
        try:
            t0 = time.monotonic()
            with socket.create_connection((target_ip, 443), timeout=timeout) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=domain) as ssl_sock:
                    hs_ms = (time.monotonic() - t0) * 1000.0
                    tls_ver = ssl_sock.version()
                    alpn_proto = ssl_sock.selected_alpn_protocol()
                    ok_count += 1
                    latencies.append(hs_ms)
        except Exception as e:
            last_err = f"{type(e).__name__}: {e}"

    if ok_count > 0:
        return {
            "domain": domain,
            "ip": target_ip,
            "status": "ok",
            "latency_ms": round(statistics.median(latencies), 1),
            "ok_count": ok_count,
            "total_count": count,
            "tls_version": tls_ver,
            "alpn": alpn_proto,
        }

    return {
        "domain": domain,
        "ip": target_ip,
        "status": "blocked",
        "latency_ms": None,
        "ok_count": 0,
        "total_count": count,
        "error": last_err or "timeout",
    }


def make_handler(expected_token: str, default_timeout: float):
    class ProbeHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            ts = time.strftime("%Y-%m-%d %H:%M:%S")
            print(f"[{ts}] {self.client_address[0]} - {fmt % args}", flush=True)

        def _send_json(self, code: int, payload: dict):
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _check_auth(self, query_params=None) -> bool:
            if not expected_token:
                return True
            hdr_token = self.headers.get("X-Probe-Token", "").strip()
            if hdr_token == expected_token:
                return True
            if query_params and query_params.get("token", [""])[0] == expected_token:
                return True
            return False

        def do_GET(self):
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)

            if parsed.path == "/health":
                self._send_json(200, {"ok": True, "service": "cn-probe-server"})
                return

            if not self._check_auth(qs):
                self._send_json(401, {"error": "unauthorized"})
                return

            if parsed.path == "/probe":
                domain = (qs.get("domain", [""])[0]).strip()
                try:
                    count = max(1, min(MAX_PROBES_PER_DOMAIN, int(qs.get("count", ["3"])[0])))
                except Exception:
                    count = 3
                res = probe_single_domain(domain, count=count, timeout=default_timeout)
                self._send_json(200, res)
                return

            self._send_json(404, {"error": "not_found"})

        def do_POST(self):
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)

            if not self._check_auth(qs):
                self._send_json(401, {"error": "unauthorized"})
                return

            if parsed.path != "/probe":
                self._send_json(404, {"error": "not_found"})
                return

            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 65536:
                    self._send_json(400, {"error": "invalid_content_length"})
                    return
                body = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception:
                self._send_json(400, {"error": "invalid_json"})
                return

            domains = body.get("domains")
            if not isinstance(domains, list) or not domains:
                self._send_json(400, {"error": "domains_list_required"})
                return

            domains = [str(d).strip().lower() for d in domains[:MAX_BATCH_DOMAINS] if str(d).strip()]
            try:
                count = max(1, min(MAX_PROBES_PER_DOMAIN, int(body.get("count", 3))))
            except Exception:
                count = 3

            results = {}
            with ThreadPoolExecutor(max_workers=min(10, len(domains))) as executor:
                fut_map = {
                    executor.submit(probe_single_domain, dom, count, default_timeout): dom
                    for dom in domains
                }
                for fut in as_completed(fut_map):
                    dom = fut_map[fut]
                    try:
                        results[dom] = fut.result()
                    except Exception as e:
                        results[dom] = {
                            "domain": dom,
                            "status": "error",
                            "error": str(e),
                            "ok_count": 0,
                            "total_count": count,
                            "latency_ms": None,
                        }

            self._send_json(200, {"ok": True, "source": "self-hosted-cn", "results": results})

    return ProbeHandler


def main():
    parser = argparse.ArgumentParser(description="自建中国大陆 TLSv1.3 探针服务 (供 reality_neighbor.sh 调用)")
    parser.add_argument("--host", default=os.environ.get("CN_PROBE_HOST", "0.0.0.0"), help="监听地址 (默认 0.0.0.0)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("CN_PROBE_PORT", "18443")), help="监听端口 (默认 18443)")
    parser.add_argument("--token", default=os.environ.get("CN_PROBE_TOKEN", ""), help="访问鉴权密钥 (强烈建议设置)")
    parser.add_argument("--timeout", type=float, default=4.0, help="单次 TLS 握手超时秒数 (默认 4.0)")
    args = parser.parse_args()

    if not args.token:
        print("[WARN] 未设置 --token，当前接口允许匿名访问；建议在公网环境配置 --token <密钥>。", flush=True)

    server = ThreadingHTTPServer((args.host, args.port), make_handler(args.token, args.timeout))
    print(f"[OK] 中国大陆 TLSv1.3 探针服务已启动: http://{args.host}:{args.port} (POST /probe, GET /health)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[INFO] 正在停止探针服务...", flush=True)
        server.server_close()


if __name__ == "__main__":
    main()
