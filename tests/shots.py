"""Erzeugt die Bilder für README und Doku aus einer frischen Instanz mit Testdaten.

    python3 tests/shots.py [Zielordner] [de|en]      # Standard: docs/img, Deutsch (Englisch: docs/img/en)

Startet Ostrich mit einem Fake-Upstream, legt Profile, Nutzer und Geräte an, schickt Beispielverkehr und
macht Bilder am Desktop (1280 px) und am Handy (390 px). Keine echten Schlüssel, Adressen oder Namen.
Die Bilder enthalten Uhrzeiten, sind also nie byteweise gleich: Die CI prüft sie nicht auf Aktualität,
sondern erzeugt sie bei einem Release neu (Workflow „Doku-Bilder“).
"""
import gzip
import http.server
import json
import os
import random
import re
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.request
import zlib
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
BINARY = Path(os.getenv("OSTRICH_BIN") or Path(os.getenv("CARGO_TARGET_DIR", ROOT / "target")) / "debug/ostrich")
OUT = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "docs/img")
TOKEN = "t" * 40
LANG = sys.argv[2] if len(sys.argv) > 2 else "de"
# Sprache der Oberfläche, Zeitzone und die Überschriften, nach denen die Bilder scrollen.
LOCALE_DE = {"locale": {"de": "de-DE", "en": "en-US"}[LANG], "timezone_id": "Europe/Berlin"}
H_NEW_PROFILE, H_SAVED = {"de": ("Neues Profil", "Eingespart"), "en": ("New profile", "Saved")}[LANG]

OK = ["google.com", "youtube.com", "wikipedia.org", "github.com", "apple.com", "icloud.com", "spiegel.de",
      "zeit.de", "tagesschau.de", "amazon.de", "netflix.com", "spotify.com", "whatsapp.net", "cloudflare.com",
      "reddit.com", "ebay.de", "paypal.com", "office.com", "slack.com", "zoom.us", "twitch.tv", "docker.io",
      "crates.io", "stackoverflow.com", "mozilla.org", "openstreetmap.org", "heise.de", "n-tv.de"]
SUB = ["www", "api", "cdn", "static", "img", "m", "login"]
BAD = [d.strip() for d in (ROOT / "tests/data/demo-ads.txt").read_text().split() if d.strip()]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def fake_upstream(port):
    """Antwortet auf jede Frage mit einer A-Adresse aus 50.0.0.0/8 (die Test-Standortdatei kennt sie) nach 20 bis 200 ms."""
    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            q = self.rfile.read(int(self.headers["content-length"]))
            time.sleep(random.choice([0.02, 0.03, 0.05, 0.09, 0.12, 0.2]))
            i = 12
            while q[i] != 0:
                i += q[i] + 1
            qe = i + 5
            h = zlib.crc32(q[12:qe - 4])
            ip = bytes([50, h % 14, (h >> 8) & 255, (h >> 16) & 255])
            r = q[:2] + b"\x81\x80" + q[4:6] + b"\x00\x01\x00\x00\x00\x00" + q[12:qe] + b"\xc0\x0c\x00\x01\x00\x01"
            r += struct.pack(">IH", 300, 4) + ip
            self.send_response(200)
            self.send_header("content-type", "application/dns-message")
            self.end_headers()
            self.wfile.write(r)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def api(admin, method, path, body=None):
    req = urllib.request.Request(admin + "/api/v1" + path, method=method, headers={"Authorization": "Bearer " + TOKEN},
                                 data=json.dumps(body).encode() if body is not None else None)
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)


def dns_query(name):
    head = struct.pack("!6H", random.randint(0, 65535), 0x0100, 1, 0, 0, 0)
    return head + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)


def traffic(doh, keys, rounds):
    weights = {"iphone": 3, "pixel": 3, "macbook": 2, "tablet": 1, "ipad": 1, "annas-handy": 1}
    names = [n for n in weights if n in keys]

    def run(n):
        for _ in range(n):
            dev = random.choices(names, [weights[d] for d in names])[0]
            if random.random() < 0.18:
                name = random.choice(BAD)
            else:
                base = random.choices(OK, [1 / (i + 1) for i in range(len(OK))])[0]
                name = random.choice(SUB) + "." + base if random.random() < 0.6 else base
            if dev in ("tablet", "ipad") and random.random() < 0.2:
                name = random.choice(["tiktok.com", "www.instagram.com", "m.youtube.com"])
            ip = f"198.51.100.{10 + names.index(dev) * 7}"
            try:
                with closing(HTTPConnection(doh, timeout=5)) as c:
                    c.request("POST", f"/dns-query/{keys[dev]}/{dev}", dns_query(name),
                              {"Content-Type": "application/dns-message", "X-Forwarded-For": ip})
                    c.getresponse().read()
            except OSError:
                pass
            time.sleep(random.random() * 0.02)

    threads = [threading.Thread(target=run, args=(rounds,)) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]


def add_device(page, admin, name, profile):
    page.goto(admin + "/setup")
    form = page.locator('form[action="/setup/new"]')
    form.locator('input[name="name"]').fill(name)
    if form.locator('select[name="profile"]').count():
        form.locator('select[name="profile"]').select_option(profile)
    form.locator("button").click()
    page.wait_for_url(re.compile("rev="))
    url = page.url
    page.goto(re.sub(r"os=[a-z]+", "os=browser", url) if "os=" in url else url + "&os=browser")
    text = page.locator(".cp code", has_text="dns-query").first.inner_text()
    return re.search(r"dns-query/([a-z2-7]{16})", text).group(1)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    up_port, admin_port, doh_port = free_port(), free_port(), free_port()
    fake_upstream(up_port)
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / "geo").mkdir()
        (folder / "geo/dbip-city-lite.csv.gz").write_bytes(gzip.compress((ROOT / "tests/data/demo-geo.csv").read_bytes()))
        (folder / "ads.txt").write_text((ROOT / "tests/data/demo-ads.txt").read_text())
        (folder / "state.toml").write_text("legacy_off = true\n")
        (folder / "ostrich.toml").write_text(f"""
data_dir = "."
admin_listen = "127.0.0.1:{admin_port}"
listen = "127.0.0.1:{doh_port}"
upstream = "http://127.0.0.1:{up_port}/dns-query"
upstream_fallback = []
api_token = "{TOKEN}"
list_update_hours = 24
preheat_top = 0
map_enabled = true
map_db_url = "https://localhost:0/dbip.csv.gz"
server_lat = 50.47
server_lon = 12.37
server_name = "Falkenstein"
public_host = "dns.example.org"
timezone = "Europe/Berlin"
""")
        password = secrets.token_urlsafe()
        admin = f"http://127.0.0.1:{admin_port}"
        with subprocess.Popen([BINARY, "ostrich.toml"], cwd=folder, env={"OSTRICH_ADMIN_PASSWORD": password},
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
            try:
                for _ in range(300):
                    try:
                        socket.create_connection(("127.0.0.1", admin_port), timeout=1).close()
                        break
                    except OSError:
                        time.sleep(0.05)
                seed_and_shoot(admin, f"127.0.0.1:{doh_port}", password, str(folder / "ads.txt"))
            finally:
                proc.terminate()


def seed_and_shoot(admin, doh, password, ads_file):
    # Profile, Nutzer, Regeln
    api(admin, "POST", "/lists", {"name": "Demo-Werbeliste", "url": ads_file})
    api(admin, "POST", "/rules", {"kind": "deny", "pattern": "tracker.example"})
    api(admin, "POST", "/rules", {"kind": "allow", "pattern": "shop.example"})
    api(admin, "POST", "/profiles", {"name": "Kinder", "from": "standard"})
    for s in ("tiktok", "instagram", "youtube"):
        api(admin, "POST", "/services?profile=kinder", {"id": s, "enabled": True})
    api(admin, "POST", "/safesearch?profile=kinder", {"google": True, "bing": True, "duckduckgo": True, "youtube": 2})
    api(admin, "POST", "/rules?profile=kinder", {"kind": "deny", "pattern": "spiele.example"})
    api(admin, "POST", "/users", {"id": "anna", "password": secrets.token_urlsafe(12), "kid": False})
    api(admin, "POST", "/users", {"id": "lena", "password": secrets.token_urlsafe(12), "kid": True})
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv("CHROMIUM_PATH") or None)
        desk = browser.new_context(viewport={"width": 1280, "height": 800}, **LOCALE_DE)
        page = desk.new_page()
        page.goto(admin + "/login")
        page.fill('input[name="user"]', "admin")
        page.fill('input[name="password"]', password)
        page.click("button.btn")
        keys = {}
        for name, profile in [("iphone", "standard"), ("pixel", "standard"), ("macbook", "standard"),
                              ("tablet", "kinder"), ("ipad", "lena"), ("annas-handy", "anna")]:
            keys[name] = add_device(page, admin, name, profile)
        traffic(doh, keys, 260)
        time.sleep(1)
        pages = [("start", "/start"), ("log", "/log"), ("karte", "/map"), ("statistik", "/stats?tage=7"), ("geraete", "/setup"),
                 ("profile", "/profiles"), ("listen", "/lists"), ("sicherung", "/backup"), ("regeln", "/rules?p=kinder"), ("nutzer", "/users"),
                 ("einstellungen", "/settings"), ("ueberwachung", "/monitor")]
        for name, path in pages:
            page.goto(admin + path)
            page.wait_for_timeout(1500)
            page.screenshot(path=str(OUT / f"{name}.png"))
        # Profil aus Vorlage anlegen: Formular und Beschreibungen
        page.goto(admin + "/profiles")
        page.locator("h2", has_text=H_NEW_PROFILE).scroll_into_view_if_needed()
        page.evaluate("window.scrollBy(0, -40)")
        page.wait_for_timeout(500)
        page.screenshot(path=str(OUT / "profil-neu.png"))
        # Abschnitt „Eingespart (Schätzung)“ der Statistik
        page.goto(admin + "/stats?tage=7")
        page.locator("h2", has_text=H_SAVED).scroll_into_view_if_needed()
        page.evaluate("window.scrollBy(0, -40)")
        page.wait_for_timeout(500)
        page.screenshot(path=str(OUT / "gespart.png"))
        phone = browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, is_mobile=True,
                                    has_touch=True, **LOCALE_DE)
        p = phone.new_page()
        p.goto(admin + "/login")
        p.fill('input[name="user"]', "admin")
        p.fill('input[name="password"]', password)
        p.click("button.btn")
        for name, path in [("start", "/start"), ("log", "/log"), ("karte", "/map"), ("geraete", "/setup"), ("profile", "/profiles"),
                           ("listen", "/lists")]:
            p.goto(admin + path)
            p.wait_for_timeout(1500)
            p.screenshot(path=str(OUT / f"{name}-handy.png"))
        browser.close()


if __name__ == "__main__":
    main()
