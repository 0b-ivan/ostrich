from http.client import HTTPConnection
from contextlib import closing
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import threading

from smoke import check_dns, query


class Upstream(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        message = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path != "/dns-query" or message != query("example.com"):
            self.send_error(400)
            return
        address = socket.inet_aton(socket.gethostbyname("check"))
        answer = message[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + message[12:]
        answer += struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + address
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)


def check_dot(device):
    tls = ssl.create_default_context()
    tls.set_alpn_protocols(["dot"])
    with (
        socket.create_connection(("ostrich", 8853), timeout=5) as conn,
        tls.wrap_socket(conn, server_hostname=f"{device}.dns.test") as stream,
        stream.makefile("rb") as reader,
    ):
        for name, code in (("example.com", 0), ("blocked.test", 3)):
            question = query(name)
            stream.sendall(struct.pack("!H", len(question)) + question)
            size, = struct.unpack("!H", reader.read(2))
            check_dns(question, reader.read(size), code)
    print("DoT ok")


def check_metrics():
    token = Path("metrics").read_text().strip()
    with closing(HTTPConnection("ostrich", 8080, timeout=5)) as conn:
        conn.request("GET", "/metrics", headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        if resp.status != 200:
            sys.exit("Metriken nicht erreichbar")
        lines = resp.read().decode().splitlines()
    for sample in [
        "ostrich_queries_today 4",
        "ostrich_blocked_today 2",
        "ostrich_cache_hits_today 1",
        "ostrich_upstream_errors_today 0",
        'ostrich_list_entries{list="Testliste"} 1',
        'ostrich_response_duration_seconds_count{source="cache"} 1',
        'ostrich_response_duration_seconds_bucket{source="upstream",le="+Inf"} 1',
    ]:
        if sample not in lines:
            sys.exit(f"Messwert fehlt: {sample}")
    print("Metriken ok")


with HTTPServer(("", 8053), Upstream) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    device = Path("device").read_text().strip()
    url = f"https://ostrich:8443/dns-query/{device}"
    if subprocess.call(["sh", "smoke.sh", url, "http://ostrich:8080"]):
        sys.exit(1)
    try:
        check_dot(device)
        check_metrics()
    except (OSError, ValueError, IndexError, struct.error):
        sys.exit("DoT-Verbindung oder DNS-Antwort fehlerhaft")
