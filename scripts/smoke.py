from contextlib import closing
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from urllib.parse import urlsplit
import re
import struct
import sys


def query(name):
    labels = b"".join(bytes([len(s)]) + s.encode("ascii") for s in name.split("."))
    return struct.pack("!6H", 0, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!BHH", 0, 1, 1)


def check_dns(question, reply, code):
    ident, flags, questions, answers, _, _ = struct.unpack_from("!6H", reply)
    if (ident != 0 or flags & 0xFA0F != (0x8000 | code) or questions != 1
            or reply[12:len(question)].lower() != question[12:]):
        sys.exit("DNS-Antwort passt nicht zur Anfrage")
    if code == 3:
        if answers:
            sys.exit("NXDOMAIN mit Antworten")
        return

    # Namen bis zum Ende oder Kompressionszeiger überlesen.
    pos = len(question)
    for _ in range(answers):
        while 0 < reply[pos] <= 63:
            pos += reply[pos] + 1
        if reply[pos] and reply[pos] < 192:
            sys.exit("Ungültiger DNS-Name")
        pos += 2 if reply[pos] else 1
        kind, cls, _, size = struct.unpack_from("!HHIH", reply, pos)
        pos += 10 + size
        if (kind, cls, size) == (1, 1, 4) and pos <= len(reply):
            return
    sys.exit("A-Antwort fehlt")


def request(url, path, status, body=None):
    client = HTTPSConnection if url.scheme == "https" else HTTPConnection
    with closing(client(url.hostname, url.port, timeout=10)) as conn:
        if body:
            conn.request("POST", path, body, {"Content-Type": "application/dns-message"})
        else:
            conn.request("GET", path)
        resp = conn.getresponse()
        if resp.status != status:
            sys.exit(f"{'DoH' if body else path} liefert HTTP {resp.status}, erwartet {status}")
        if body and resp.headers.get_content_type() != "application/dns-message":
            sys.exit("Falscher DoH-Antworttyp")
        return resp.read(65536)


def run(address, admin=None):
    doh = urlsplit(address)
    metrics = urlsplit(admin) if admin else doh
    for url in (doh, metrics):
        if not url.hostname or url.username is not None or url.query or url.fragment:
            sys.exit("Ungültige Adresse")
    if doh.scheme != "https" or not re.fullmatch(r"/dns-query/[\w-]+(?:/[\w-]*)?", doh.path):
        sys.exit("Vollständige DoH-Adresse mit HTTPS erforderlich")
    if admin and (metrics.scheme not in ("http", "https") or metrics.path not in ("", "/")):
        sys.exit("Admin-Ursprung ohne Pfad angeben")
    request(doh, "/healthz", 200)
    for name, code in (("example.com", 0), ("blocked.test", 3)):
        question = query(name)
        check_dns(question, request(doh, doh.path, 200, question), code)
    request(metrics, "/metrics", 404)
    print("Health, DoH, Sperre und /metrics ok")


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit("Aufruf: scripts/smoke.sh <DoH-URL> [Admin-Ursprung]")
    try:
        run(*sys.argv[1:])
    except (OSError, HTTPException, ValueError, IndexError, struct.error):
        sys.exit("Verbindungsfehler oder ungültige Antwort")
