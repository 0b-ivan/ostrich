import re
import gzip
import json
import os
import secrets
import socket
import struct
import subprocess
import sys
import time
import traceback
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from ipaddress import ip_address
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

TARGET = Path(os.getenv("CARGO_TARGET_DIR", "target"))
BINARY = Path(sys.argv[1] if len(sys.argv) > 1 else TARGET / "debug/ostrich").resolve()
SHOTS = TARGET / "ui"
METRICS = "m" * 40


@contextmanager
def ostrich(folder):
    host = socket.gethostbyname("localhost")
    if not ip_address(host).is_loopback:
        raise ValueError("localhost")
    with socket.socket() as a, socket.socket() as b:
        a.bind((host, 0))
        b.bind((host, 0))
        admin_addr = a.getsockname()
        admin = f"{host}:{admin_addr[1]}"
        doh = f"{host}:{b.getsockname()[1]}"
    (folder / "state.toml").write_text("legacy_off = true\ncategories = []\n")
    geo = folder / "geo"
    geo.mkdir()
    (geo / "dbip-city-lite.csv.gz").write_bytes(gzip.compress(f"{host},{host},DE\n".encode()))
    (folder / "ostrich.toml").write_text(f"""
data_dir = "."
admin_listen = "{admin}"
listen = "{doh}"
upstream = "https://localhost:0/dns-query"
list_update_hours = 0
preheat_top = 0
map_db_url = "https://localhost:0/dbip.csv.gz"
server_lat = 51.0
server_lon = 10.0
metrics_token = "{METRICS}"
""")
    password = secrets.token_urlsafe()
    with subprocess.Popen(
        [BINARY, "ostrich.toml"],
        cwd=folder,
        env={"OSTRICH_ADMIN_PASSWORD": password},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as proc:
        try:
            deadline = time.monotonic() + 15
            while proc.poll() is None and time.monotonic() < deadline:
                try:
                    with socket.create_connection(admin_addr, timeout=1):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("Start fehlgeschlagen")
            yield "http://" + admin, doh, password
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise


def query(doh, path, rcode):
    # Sichere Suche beantwortet Typ HTTPS (65) lokal, auch bei leerem Cache.
    wire = struct.pack("!6H", 1, 256, 1, 0, 0, 0) + b"\x03www\x06google\x03com\x00"
    wire += struct.pack("!HH", 65, 1)
    with closing(HTTPConnection(doh, timeout=5)) as conn:
        conn.request("POST", path, wire, {"Content-Type": "application/dns-message"})
        response = conn.getresponse()
        answer = response.read()
        assert response.status == 200 and len(answer) >= 12
        assert answer[:2] == wire[:2] and answer[2] & 128 and answer[3] & 15 == rcode


def category(page, name, category_id, back):
    with page.expect_request("**/lists/category") as sent:
        page.locator("li.cat", has_text=name).get_by_role("button").click()
    assert sent.value.method == "POST"
    # Jedes Formular auf den Profil-Seiten trägt das Profil mit (hier: Standard).
    assert sent.value.post_data_json == {"id": category_id, "back": back, "p": "standard"}


def security(page):
    page.get_by_role("link", name="Sicherheit").click()
    category(page, "Malware und Phishing", "malware", "/security")
    rebinding = page.locator('form[action="/security/rebinding"] button')
    expect(rebinding).to_have_attribute("aria-pressed", "true")
    rebinding.click()
    expect(rebinding).to_have_attribute("aria-pressed", "false")
    rebinding.click()
    expect(rebinding).to_have_attribute("aria-pressed", "true")
    service = page.locator("li.cat", has_text="IPFS-Gateways").get_by_role("button")
    service.click()
    expect(page.locator("h1")).to_have_text("Sicherheit")
    expect(service).to_have_attribute("aria-pressed", "true")
    screenshot(page, "sicherheit")


def notices(page, admin):
    bell = page.locator("header a.bell")
    expect(bell).to_be_visible()
    bell.click()
    expect(page.locator("h1")).to_have_text("Meldungen")
    expect(page.get_by_text("Alles in Ordnung")).to_be_visible()
    expect(page.get_by_role("heading", name="Systemstatus")).to_be_visible()
    expect(page.locator("table.status")).to_contain_text("Blocklisten")
    expect(page.get_by_role("link", name="Benachrichtigungen einrichten")).to_be_visible()
    expect(page.locator("header a.bell[aria-current=page]")).to_be_visible()
    expect(page.get_by_role("heading", name="Lokaler Resolver")).to_be_visible()
    expect(page.get_by_text("Neue Version prüfen")).to_be_visible()
    toggle = page.locator('form[action="/notices/updates"] button')
    expect(toggle).to_have_text("[ Ausschalten ]")
    toggle.click()
    expect(page.locator('form[action="/notices/updates"] button')).to_have_text("[ Einschalten ]")
    page.locator('form[action="/notices/updates"] button').click()
    expect(page.locator('form[action="/notices/updates"] button')).to_have_text("[ Ausschalten ]")


def fold(page, name):
    """Klappt einen Abschnitt der Listen-Seite auf, falls er nach dem Neuladen zu ist."""
    closed = page.locator(f"details#f-{name}:not([open]) > summary")
    if closed.count():
        closed.click()


def sso(page, admin):
    page.goto(admin + "/sso")
    expect(page.locator("h1")).to_have_text("SSO")
    expect(page.get_by_role("heading", name="Passwort-Login")).to_be_visible()
    expect(page.get_by_text("Erst möglich, wenn SSO eingerichtet ist")).to_be_visible()
    expect(page.get_by_role("heading", name="Client-Secret")).to_be_visible()
    expect(page.locator("form[action=\"/sso/secret\"] input[type=password]")).to_have_count(1)
    expect(page.locator('form[action="/sso/passwordlogin"]')).to_have_count(0)
    expect(page.locator("details.guide")).to_have_count(7)
    page.goto(admin + "/sso?p=keycloak")
    expect(page.locator('input[name="groups_claim"]')).to_have_value("groups")
    expect(page.locator("details#guide-keycloak")).to_have_attribute("open", "")


def lists(page, folder):
    page.get_by_role("link", name="Filter").click()
    page.get_by_role("link", name="Listen").click()
    category(page, "Werbung und Tracker", "werbung", "/lists")

    # Abschnitte merken sich ihren Zustand im Browser und bleiben nach dem Neuladen offen.
    fold(page, "zeitplaene")
    fold(page, "dienste")
    page.locator(".sched").get_by_label("Name").fill("Abends")
    page.locator(".sched button").click()
    page.get_by_text("Soziale Netzwerke", exact=True).click()
    service = page.locator("li.cat", has_text="TikTok")
    service.get_by_role("button").click()
    expect(service.locator(".tgl")).to_have_attribute("aria-pressed", "true")
    service.get_by_label("Zeitplan").select_option(label="nur Abends")
    expect(service.locator(".cstat")).to_contain_text("gesperrt nur")
    fold(page, "suche")
    google = page.locator("li.cat", has_text="Google").get_by_role("button")
    google.click()
    expect(google).to_have_attribute("aria-pressed", "true")
    screenshot(page, "listen")

    local = folder / "testliste.txt"
    local.write_text("werbung.test\n")
    form = page.locator('form[action="/lists/add"]')
    form.get_by_label("Name").fill("Testliste")
    form.get_by_label("URL").fill(str(local))
    form.get_by_role("button").click()
    expect(page.get_by_role("row").filter(has_text="Testliste")).to_contain_text("OK")


def rule(page, row, action):
    if page.viewport_size["width"] == 390:
        row.get_by_role("link").click()
        page.get_by_role("button", name=f"{action}: www.google.com").click()
    else:
        row.get_by_role("link").focus()
        row.get_by_role("button", name=action).click()
    expect(page.locator("h1")).to_have_text("Log")


def einrichtungslink(page, link_path):
    """Öffentlicher Einrichtungslink: ohne Login, passend zum System, Müll wird abgelehnt."""
    origin = "{0.scheme}://{0.netloc}".format(urlsplit(page.url))
    android = (
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36"
    )
    ctx = page.context.browser.new_context(user_agent=android, locale="de-DE")
    anon = ctx.new_page()
    anon.goto(origin + link_path)
    expect(anon.locator("h1")).to_have_text("Einrichtung")
    expect(anon.locator("h2").nth(1)).to_have_text("Android")
    expect(anon.locator("nav.tabs")).to_be_visible()
    screenshot(anon, "einrichtungslink")
    anon.goto(origin + link_path + "?os=windows")
    expect(anon.locator("pre", has_text="Add-DnsClientDohServerAddress")).to_have_count(1)
    anon.goto(origin + link_path + "?os=apple")
    expect(anon.locator("h2").nth(1)).to_have_text("iPhone, iPad, Mac")
    expect(anon.get_by_role("button", name="QR-Code zeigen")).to_have_count(0)
    bad = anon.goto(origin + link_path[:-3] + "xyz")
    assert bad.status == 404, (bad.status, link_path)
    ctx.close()


def log(page, doh, path):
    page.get_by_role("link", name="Log", exact=True).click()
    expect(page.locator(".notice")).to_contain_text(re.compile("Noch kein"))
    live = page.locator("#livebtn")
    live.click()
    expect(live).to_have_attribute("aria-pressed", "true")
    rows = page.locator(".loglist li:not(.head)")
    query(doh, path, 0)
    expect(rows).to_have_count(1, timeout=10000)
    live.click()
    expect(live).to_have_attribute("aria-pressed", "false")
    rule(page, rows, "Blocken")
    query(doh, path, 3)
    page.reload()
    expect(rows).to_have_count(2)
    page.get_by_label("Aktion").select_option("geblockt")
    expect(rows).to_have_count(1)
    page.get_by_label("Gerät", exact=True).select_option("demo")
    search = page.get_by_label("Suche")
    search.fill("fehlt.test")
    expect(rows).to_have_count(0)
    search.fill("google")
    expect(rows).to_contain_text("GEBLOCKT")
    screenshot(page, "log")
    rule(page, rows, "Erlauben")
    query(doh, path, 0)
    page.get_by_role("link", name="Filter").click()
    expect(page.get_by_role("row").filter(has_text="www.google.com")).to_contain_text("Erlauben")
    screenshot(page, "regeln")


def screenshot(page, name):
    width = page.viewport_size["width"]
    page.screenshot(
        path=SHOTS / f"{name}-{width}.png",
        full_page=True,
        mask=[page.locator('.radio:has(input[value="null"]), .upcustom input, td code')],
        mask_color="#232323",
    )


def reset_stats(page):
    page.get_by_role("link", name="Statistik zurücksetzen").click()
    word = page.get_by_label("Zur Bestätigung")
    confirm = page.get_by_role("button", name="Endgültig löschen")
    word.fill("nein")
    confirm.click()
    expect(page.locator(".notice")).to_contain_text("3 Anfragen")
    word.fill("löschen")
    confirm.click()
    expect(page.locator(".notice")).to_have_text("Gelöscht.")
    page.get_by_role("link", name="Statistik", exact=True).click()
    page.get_by_role("link", name="7 Tage").click()
    expect(page.locator("#live ~ .kpis .kpi .v").first).to_have_text("0")
    page.get_by_role("link", name="Log", exact=True).click()
    expect(page.locator(".loglist li:not(.head)")).to_have_count(3)


def reduced_motion(page, admin):
    """Mit „Bewegung reduzieren“ im System laufen weder Animationen noch Übergänge."""
    probe = """() => {
        const e = document.createElement('div');
        e.style.transition = 'color 5s';
        e.style.animation = 'x 5s infinite';
        document.body.appendChild(e);
        const c = getComputedStyle(e);
        const r = [c.transitionDuration, c.animationName];
        e.remove();
        return r;
    }"""
    page.goto(admin + "/start")
    page.emulate_media(reduced_motion="no-preference")
    assert page.evaluate(probe) == ["5s", "x"]
    page.emulate_media(reduced_motion="reduce")
    assert page.evaluate(probe) == ["0s", "none"]
    page.emulate_media(reduced_motion="no-preference")


def check_map(page, admin):
    def set_map(value):
        # Ohne Upstream-Felder löst das Speichern keine externe Testanfrage aus.
        response = page.request.post(
            admin + "/settings/save",
            headers={"Origin": admin},
            form={"value": "nxdomain", "mode": "alles", "days": "7", "map": value},
            max_redirects=0,
        )
        assert response.status == 303 and response.headers["location"] == "/settings?m=gespeichert"
        page.goto(admin + "/settings")
        expect(page.locator(f'input[name="map"][value="{value}"]')).to_be_checked()

    # Die Karte steht auf der Startseite, nicht in der Navigation. Ohne aktives Modul gibt es sie nirgends.
    link = page.get_by_role("link", name="Karte", exact=True)
    page.goto(admin + "/start")
    expect(page.locator("#mapc")).to_have_count(0)
    set_map("an")
    page.goto(admin + "/start")
    expect(link).to_have_count(0)
    expect(page.locator("#mapc svg").first).to_be_visible()
    expect(page.locator("h2", has_text="Karte")).to_have_count(1)
    expect(page.locator(".notice").first).to_have_text("Noch keine Anfragen mit Standort.")
    screenshot(page, "karte")
    karte_nutzer(page, admin)
    set_map("aus")
    page.goto(admin + "/start")
    expect(page.locator("#mapc")).to_have_count(0)
    for path in ("/map", "/map/events"):
        assert page.request.get(admin + path, max_redirects=0).status == 404


def meldungen_nutzer(page, admin):
    """Nutzer haben die Glocke mit Meldungen zu ihren Geräten, aber ohne Updates und ohne Admin-Knöpfe."""
    res = page.request.post(
        admin + "/users/new",
        headers={"Origin": admin},
        form={"id": "meldeuser", "password": "passwort-12345"},
        max_redirects=0,
    )
    assert res.status == 303, res.status
    ctx = page.context.browser.new_context(locale="de-DE")
    m = ctx.new_page()
    m.goto(admin + "/login")
    m.get_by_label("Benutzer").fill("meldeuser")
    m.get_by_label("Passwort").fill("passwort-12345")
    m.keyboard.press("Enter")
    expect(m.locator("h1")).to_have_text("Start")
    m.locator("details.user summary").click()
    expect(m.locator(".umenu .whoami")).to_contain_text("meldeuser")
    expect(m.locator(".umenu .whoami")).to_contain_text("Nutzer")
    m.goto(admin + "/setup")
    m.locator('form[action="/setup/new"] [name="name"]').first.fill("meldehandy")
    m.locator('form[action="/setup/new"] button').first.click()
    m.goto(admin + "/start")
    expect(m.locator("a.bell .cnt")).to_have_text("1")
    m.locator("a.bell").click()
    expect(m.locator("h1")).to_have_text("Meldungen")
    expect(m.locator(".meldung")).to_contain_text("meldehandy")
    expect(m.locator(".meldung")).to_contain_text("noch nicht eingerichtet")
    expect(m.locator("body")).not_to_contain_text("Neue Version")
    expect(m.locator("body")).not_to_contain_text("Ausblenden")
    expect(m.locator("body")).not_to_contain_text("Lokaler Resolver")
    assert m.request.post(admin + "/notices/dismiss", headers={"Origin": admin}, form={"id": "x"}, max_redirects=0).status in (303, 403)
    # Fremde Profile: weder in der Profilleiste noch per Adresse erreichbar (Standard und Profile anderer).
    res = page.request.post(admin + "/profiles/new", headers={"Origin": admin}, form={"name": "Fremdprofil"}, max_redirects=0)
    assert res.status == 303, res.status
    for seite in ("/lists", "/rules", "/security"):
        m.goto(admin + seite)
        expect(m.locator(".pbar")).to_be_visible()
        leiste = m.locator(".pbar .tabs").inner_text().lower()
        assert "standard" not in leiste and "fremdprofil" not in leiste, (seite, leiste)
        for fremd in ("standard", "fremdprofil"):
            r = m.request.get(admin + seite + "?p=" + fremd, max_redirects=0)
            assert r.status == 403, (seite, fremd, r.status)
            r = m.request.post(admin + seite + "/add", headers={"Origin": admin}, form={"p": fremd, "name": "x", "url": "https://example.org/x.txt", "domain": "example.org"}, max_redirects=0)
            assert r.status in (403, 404), (seite, fremd, r.status)
    umbruch_seiten(m, admin, NUTZER_SEITEN)
    ctx.close()


def konto_loeschen(page, admin):
    """Nutzer löschen ihr Konto selbst: erst Anleitung, Name eintippen, danach ist alles weg. Kinderkonten nicht."""
    for name, kid in (("loeschuser", ""), ("kindkonto", "1")):
        form = {"id": name, "password": "passwort-12345"}
        if kid:
            form["kid"] = "1"
        res = page.request.post(admin + "/users/new", headers={"Origin": admin}, form=form, max_redirects=0)
        assert res.status == 303, res.status
    ctx = page.context.browser.new_context(locale="de-DE")
    m = ctx.new_page()

    def login(who):
        m.goto(admin + "/login")
        m.get_by_label("Benutzer").fill(who)
        m.get_by_label("Passwort").fill("passwort-12345")
        m.keyboard.press("Enter")

    login("loeschuser")
    expect(m.locator("h1")).to_have_text("Start")
    m.goto(admin + "/setup")
    m.locator('form[action="/setup/new"] [name="name"]').first.fill("loeschhandy")
    m.locator('form[action="/setup/new"] button').first.click()
    m.goto(admin + "/account")
    m.get_by_role("link", name="Konto löschen").click()
    expect(m.locator("h1")).to_have_text("Konto löschen")
    # Die Seite prüft selbst, welche Geräte noch fragen: Das neue Gerät hat nie gefragt, also still.
    body = m.locator("main")
    expect(body).to_contain_text("Deine Geräte")
    expect(body).to_contain_text("loeschhandy")
    expect(body).to_contain_text("hat noch nie gefragt")
    expect(body).to_contain_text("Alle Geräte sind still")
    expect(body).to_contain_text("1 Gerät")
    expect(body).to_contain_text("1 Profil")
    expect(body).not_to_contain_text("(en)")
    m.locator("h2", has_text="Deine Geräte").scroll_into_view_if_needed()
    screenshot(m, "konto-loeschen")
    # Falscher Name: nichts passiert.
    m.get_by_label("Tippe").fill("falsch")
    m.get_by_role("button", name="Konto endgültig löschen").click()
    expect(m.locator(".notice").first).to_contain_text("stimmt nicht")
    m.goto(admin + "/start")
    expect(m.locator("h1")).to_have_text("Start")
    # Richtiger Name: abgemeldet, Konto weg.
    m.goto(admin + "/account/delete")
    m.get_by_label("Tippe").fill("loeschuser")
    m.get_by_role("button", name="Konto endgültig löschen").click()
    expect(m.locator("h1")).to_have_text("Anmelden")
    expect(m.locator(".notice")).to_contain_text("gelöscht")
    assert m.request.get(admin + "/start", max_redirects=0).status in (302, 303)
    login("loeschuser")
    expect(m.locator("h1")).to_have_text("Anmelden")
    expect(m.locator(".notice")).to_contain_text("fehlgeschlagen")
    # Der Admin sieht weder Konto noch Gerät.
    page.goto(admin + "/users")
    expect(page.locator("body")).not_to_contain_text("loeschuser")
    page.goto(admin + "/setup")
    expect(page.locator("body")).not_to_contain_text("loeschhandy")
    # Kinderkonto: kein Löschen durch das Konto selbst, auch nicht per Direktaufruf.
    login("kindkonto")
    expect(m.locator("h1")).to_have_text("Start")
    m.goto(admin + "/account/delete")
    expect(m.locator("main")).to_contain_text("nur der Admin")
    expect(m.get_by_role("button", name="Konto endgültig löschen")).to_have_count(0)
    res = m.request.post(admin + "/account/delete", headers={"Origin": admin}, form={"confirm": "kindkonto"}, max_redirects=0)
    assert res.status in (303, 403), res.status
    m.goto(admin + "/start")
    expect(m.locator("h1")).to_have_text("Start")
    ctx.close()
    page.goto(admin + "/users")
    expect(page.locator("body")).to_contain_text("kindkonto")


def karte_nutzer(page, admin):
    """Nutzer sehen die Karte nur mit eigenen Geräten und ohne Server-Interna."""
    res = page.request.post(
        admin + "/users/new",
        headers={"Origin": admin},
        form={"id": "kartenuser", "password": "passwort-12345"},
        max_redirects=0,
    )
    assert res.status == 303, (res.status, res.headers.get("location"))
    ctx = page.context.browser.new_context(locale="de-DE")
    m = ctx.new_page()
    m.goto(admin + "/login")
    m.get_by_label("Benutzer").fill("kartenuser")
    m.get_by_label("Passwort").fill("passwort-12345")
    m.keyboard.press("Enter")
    expect(m.locator("h1")).to_have_text("Start")
    # Karte steht auch auf der Startseite, mit allen Funktionen.
    expect(m.locator("#mapc")).to_have_count(1)
    expect(m.locator("h2", has_text="Karte")).to_have_count(1)
    m.get_by_role("link", name="Statistik", exact=True).click()
    expect(m.locator("h1")).to_have_text("Statistik")
    expect(m.locator("body")).not_to_contain_text("Upstream")
    expect(m.locator("body")).not_to_contain_text("Cache-Quote")
    expect(m.locator("body")).to_contain_text("Noch kein Gerät")
    for p in ("/settings", "/ai", "/users", "/backup", "/sso", "/monitor"):
        r = m.request.get(admin + p, max_redirects=0)
        assert r.status in (303, 403, 404), (p, r.status)
    m.goto(admin + "/start")
    expect(m.get_by_role("link", name="Karte", exact=True)).to_have_count(0)
    expect(m.locator(".notice", has_text="Standort")).to_have_text("Noch keine Anfragen mit Standort.")
    m.goto(admin + "/map?server=1")
    expect(m.locator(".panel")).to_contain_text("Ostrich-Server")
    expect(m.locator("body")).not_to_contain_text("Ressourcen")
    expect(m.locator("body")).not_to_contain_text("Threads")
    assert m.request.get(admin + "/map/events", max_redirects=0).status == 200
    # Rollen-Audit: Jede Seite, die ein Nutzer sieht, bietet nur Links und Formulare an, die er auch benutzen darf.
    import pathlib
    import re

    src = (pathlib.Path(__file__).parent.parent / "src" / "users.rs").read_text()
    allowed = set(re.findall(r'"(/[^"]*)",', src.split("const ALLOWED")[1].split("];")[0]))
    for path in sorted(allowed - {"/", "/avatar", "/logout", "/map/events", "/log/entry", "/setup/iphone/qr"}):
        if path.count("/") > 1 and path.rsplit("/", 1)[0] in allowed and path not in ("/setup/iphone",):
            continue
        r = m.request.get(admin + path, max_redirects=0)
        if r.status != 200:
            continue
        m.goto(admin + path)
        for f in m.locator("form[action]").all():
            act = f.get_attribute("action").split("?")[0]
            assert act in allowed, (path, "Formular", act)
        for a in m.locator("main a[href^='/'], nav a[href^='/']").all():
            h = a.get_attribute("href").split("?")[0].split("#")[0]
            if h.startswith("/static") or h in ("", "/"):
                continue
            assert h in allowed, (path, "Link", h)
    ctx.close()


def live_zahlen(page, admin):
    """Live-Kacheln: Admin sieht alle, Nutzer nur eigene. Der JSON-Endpunkt für Uptime Kuma braucht das Token."""
    page.goto(admin + "/stats")
    expect(page.locator("h2", has_text="Jetzt")).to_be_visible()
    expect(page.locator("#live")).to_contain_text("Anfragen pro Minute")
    expect(page.locator("#live")).to_contain_text("Aktive Nutzer")
    expect(page.locator("#live")).to_contain_text("Nur meine Geräte")
    frag = page.request.get(admin + "/stats/live")
    assert frag.status == 200 and "Aktive Geräte" in frag.text()
    # Kuma-Endpunkt: ohne und mit falschem Token nicht da, mit Token nur Zahlen.
    for headers in ({}, {"Authorization": "Bearer falsch"}):
        status, _ = plain_get(admin + "/live.json", headers)
        assert status == 404, status
    status, text = plain_get(admin + "/live.json", {"Authorization": "Bearer " + METRICS})
    assert status == 200, status
    data = json.loads(text)
    assert set(data) == {
        "queries_per_min", "active_devices", "devices_total", "active_users",
        "users_total", "queries_24h", "blocked_24h", "block_rate_pct",
    }, data
    assert all(isinstance(v, (int, float)) for v in data.values()), data
    _, prom = plain_get(admin + "/metrics", {"Authorization": "Bearer " + METRICS})
    assert "ostrich_active_devices " in prom and "ostrich_active_users " in prom, prom
    page.goto(admin + "/monitor")
    expect(page.locator("body")).to_contain_text("/live.json")
    expect(page.locator("body")).to_contain_text("active_devices > 0")
    assert METRICS not in page.content()
    # Nutzer: nur eigene Zahlen, nie die globalen.
    res = page.request.post(
        admin + "/users/new",
        headers={"Origin": admin},
        form={"id": "livenutzer", "password": "passwort-12345"},
        max_redirects=0,
    )
    assert res.status == 303, res.status
    ctx = page.context.browser.new_context(locale="de-DE")
    m = ctx.new_page()
    m.goto(admin + "/login")
    m.get_by_label("Benutzer").fill("livenutzer")
    m.get_by_label("Passwort").fill("passwort-12345")
    m.keyboard.press("Enter")
    expect(m.locator("h1")).to_have_text("Start")
    m.goto(admin + "/stats")
    expect(m.locator("#live")).to_contain_text("Anfragen pro Minute")
    expect(m.locator("#live")).not_to_contain_text("Aktive Nutzer")
    expect(m.locator("#live")).not_to_contain_text("Alle Nutzer")
    expect(m.locator("h2", has_text="Letzte 24 Stunden")).to_be_visible()
    frag = m.request.get(admin + "/stats/live")
    assert frag.status == 200 and "Alle Nutzer" not in frag.text() and "Aktive Nutzer" not in frag.text()
    assert m.request.get(admin + "/live.json", max_redirects=0).status in (303, 404)
    assert plain_get(admin + "/live.json", {})[0] == 404
    ctx.close()


def plain_get(url, headers):
    """GET ohne Cookies, nur mit den angegebenen Headern. Gibt (Status, Text) zurück."""
    import urllib.error
    import urllib.request

    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=10) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def ai_seite(page, admin):
    """KI-Seite: einschalten, Verbindung und Schlüssel speichern (nie wieder sichtbar), Budgets setzen."""
    page.goto(admin + "/ai")
    expect(page.locator("h1")).to_have_text("KI und Dienste")
    page.get_by_role("button", name="Einschalten").click()
    expect(page.locator(".notice")).to_contain_text("Gespeichert")
    conn = page.locator('form[action="/ai/conn"]')
    # Eigener Endpunkt, der sofort ablehnt: Der Test soll keine echte Verbindung aufbauen.
    conn.locator("summary").click()
    conn.locator('[name="url"]').fill("http://127.0.0.1:1/v1")
    conn.locator('[name="model_custom"]').fill("test/modell")
    conn.locator('[name="key"]').fill("test-key-geheimgeheim6a63")
    conn.get_by_role("button", name="[ Speichern ]").click()
    expect(page.locator("main")).to_contain_text("••••6a63")
    expect(page.locator("main")).not_to_contain_text("geheimgeheim")
    assert "geheimgeheim" not in page.locator('form[action="/ai/conn"]').inner_html()
    page.locator('form[action="/ai/limits"] [name="budget_global"]').fill("2,5")
    page.locator('form[action="/ai/limits"]').get_by_role("button", name="[ Speichern ]").click()
    expect(page.locator('form[action="/ai/limits"] [name="budget_global"]')).to_have_value("2.5")
    page.get_by_role("button", name="Schlüssel löschen").click()
    expect(page.locator("main")).to_contain_text("nicht gesetzt")
    screenshot(page, "ki")


def backup(page, folder, admin):
    """Profilvorlage anlegen, exportieren, geänderte Datei importieren (Vorschau, Übernehmen, Sicherung)."""
    import json

    page.goto(admin + "/profiles")
    page.get_by_label("Name").last.fill("Kleinkind")
    page.get_by_label("Start").select_option("vorlage:kind")
    page.get_by_role("button", name="Anlegen").click()
    page.goto(admin + "/profiles")
    expect(page.locator("table.plist tr", has_text="Kleinkind")).to_contain_text("Glücksspiel")
    screenshot(page, "profile-vorlage")

    page.goto(admin + "/backup")
    screenshot(page, "sicherung")
    res = page.request.get(admin + "/backup/export?p_profiles=1&p_devices=1")
    assert res.ok and "attachment" in res.headers["content-disposition"]
    ex = json.loads(res.text())
    assert ex["format"] == "ostrich-export" and ex["parts"] == ["profiles", "devices"]
    assert any(d["name"] == "demo" for d in ex["devices"])
    assert not ex.get("users") and not ex.get("admin_hash")
    kid = next(p for p in ex["profiles"] if p["id"] == "kleinkind")
    kid["id"], kid["name"] = "zweiter", "Zweiter"
    page.locator("#bkdata").fill(json.dumps(ex))
    page.get_by_role("button", name="Vorschau").click()
    expect(page.locator("h1")).to_have_text("Import: Vorschau")
    expect(page.locator(".bklist").first).to_contain_text("1 neu")
    screenshot(page, "sicherung-vorschau")
    page.get_by_role("button", name="Übernehmen").click()
    expect(page.locator(".notice").first).to_contain_text("Import übernommen")
    assert list((folder / "backup").glob("state-*.toml"))
    page.goto(admin + "/profiles")
    expect(page.locator("table.plist tr", has_text="Zweiter")).to_have_count(1)
    # Kaputte Datei wird abgelehnt, nichts ändert sich.
    page.goto(admin + "/backup")
    page.locator("#bkdata").fill("{}")
    page.get_by_role("button", name="Vorschau").click()
    expect(page.locator(".notice").first).to_contain_text("nicht geklappt")


# Reste deutscher Wörter in der englischen Oberfläche: Umlaute und häufige Wörter, die es im Englischen nicht gibt.
GERMAN = re.compile(
    r"[äöüÄÖÜß]|\b(?:und|oder|nicht|der|das|ein|eine|einen|für|mit|von|ist|sind|noch|keine?|alle|wird|werden"
    r"|auf|ohne|nur|dein\w*|Gerät\w*|Anfrage\w*|Regel\w*|Liste\w*|Einstellung\w*|Nutzer|Sicherheit|Schlüssel"
    r"|Passwort|Fehler|Löschen|Speichern|heute|Tage|Zeitplan\w*)\b"
)


def english_pages(page, admin, doh):
    post = lambda path, **form: page.request.post(admin + path, headers={"Origin": admin}, form=form, max_redirects=0)
    post("/settings/save", value="nxdomain", mode="alles", days="7", map="an")
    post("/schedules/add", name="Abends", **{"from": "18:00", "to": "20:00", "d0": "1"})
    post("/profiles/new", name="Kinder", **{"from": "standard"})
    post("/users/new", id="tom", password="abcdefghijkl1")
    post("/safesearch", id="google", p="standard")
    location = post("/setup/new", name="handy").headers["location"]
    pages = ["/start", "/log", "/rules", "/lists", "/security", "/profiles", "/stats", "/stats?tage=7", "/settings", "/ai",
             "/settings?rotate=1", "/monitor", "/notices", "/users", "/users/confirm?id=tom", "/sso", "/backup", "/account",
             "/account/delete", "/map", "/map?server=1", "/setup", "/profiles/confirm?id=standard", "/profiles/edit?id=standard",
             "/setup/confirm?action=delete&name=handy", "/setup/confirm?action=rotate&name=handy",
             "/setup/confirm?action=legacy", "/data/confirm?action=stats", "/data/confirm?action=all",
             "/log/entry?ts=0&q=www.google.com&t=HTTPS&d=handy"]
    pages += [re.sub(r"os=\w+", f"os={os_}", location) for os_ in ("apple", "android", "windows", "linux", "browser")]
    page.goto(admin + pages[-1])
    path = urlsplit(page.locator('[data-copy*="/dns-query/"]').first.get_attribute("data-copy")).path
    query(doh, path, 0)
    post("/rules/add", domain="www.google.com", kind="deny", p="standard", back="/rules")
    query(doh, path, 3)
    for url in pages:
        page.goto(admin + url)
        page.wait_for_load_state()
        text = page.locator("body").inner_text()
        # Texte aus Attributen (Tooltips, Beschriftungen) gehören dazu.
        attrs = page.evaluate(
            "() => [...document.querySelectorAll('[title],[aria-label],[placeholder],[alt]')]"
            ".flatMap(e => [e.title, e.getAttribute('aria-label'), e.placeholder, e.alt])"
        )
        text += " ".join(a for a in attrs if a)
        found = GERMAN.findall(text.replace("bücher.de", ""))
        assert not found, f"{url}: deutsche Wörter {sorted(set(found))}"
        assert page.locator("html").get_attribute("lang") == "en"


def english(page, admin, doh, password):
    page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(admin + "/") else r.abort())
    # Der Browser fragt nach Englisch: Anmeldeseite, Umschalter, Wahl bleibt nach der Anmeldung.
    page.goto(admin + "/login")
    expect(page.locator("h1")).to_have_text("Sign in")
    page.get_by_label("User").fill("admin")
    page.get_by_label("Password").fill(password)
    page.keyboard.press("Enter")
    expect(page.locator("h1")).to_have_text("Start")
    english_pages(page, admin, doh)
    umbruch_seiten(page, admin, UMBRUCH_SEITEN, widths=(390,))
    page.set_viewport_size({"width": 1280, "height": 844})
    # Umstellen auf Deutsch gilt sofort, bleibt nach Abmelden und Anmelden und überstimmt den Browser.
    page.goto(admin + "/rules")
    page.get_by_role("button", name="DE", exact=True).click()
    expect(page.locator("h1")).to_have_text("Regeln")
    page.locator("details.user summary").click()
    page.get_by_role("button", name="Abmelden").click()
    expect(page.locator("h1")).to_have_text("Anmelden")
    page.get_by_label("Benutzer").fill("admin")
    page.get_by_label("Passwort").fill(password)
    page.keyboard.press("Enter")
    expect(page.locator("h1")).to_have_text("Start")
    # Ohne Cookies zeigt die Anmeldeseite wieder die Browsersprache, nach der Anmeldung gilt die gespeicherte Wahl.
    page.context.clear_cookies()
    page.goto(admin + "/login")
    expect(page.locator("h1")).to_have_text("Sign in")
    page.get_by_label("User").fill("admin")
    page.get_by_label("Password").fill(password)
    page.keyboard.press("Enter")
    expect(page.locator("h1")).to_have_text("Start")
    page.goto(admin + "/rules")
    expect(page.locator("h1")).to_have_text("Regeln")
    page.get_by_role("button", name="EN", exact=True).click()
    expect(page.locator("h1")).to_have_text("Rules")


UMBRUCH_JS = """
() => {
  const out = [];
  const de = document.documentElement;
  if (de.scrollWidth > de.clientWidth + 1) out.push("seitlich scrollbar: " + de.scrollWidth + " > " + de.clientWidth);
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  const unit = /\\d[\\d.,]*[\\s\u00a0](?:[KMGT]i?B|ms|%)(?![\\w])/g;
  const lines = (range) => {
    const rects = [...range.getClientRects()].filter((r) => r.width > 0);
    if (rects.length < 2) return false;
    return Math.max(...rects.map((r) => r.top)) - Math.min(...rects.map((r) => r.top)) > rects[0].height * 0.5;
  };
  let node;
  while ((node = walker.nextNode())) {
    const el = node.parentElement;
    if (!el || el.closest("script,style,svg,textarea,pre,code,kbd,[data-copy]")) continue;
    const text = node.textContent;
    let m;
    const chunk = /\\S+/g;
    while ((m = chunk.exec(text))) {
      if (m[0].length > 30) continue; // überlange Namen und Pfade dürfen hart umbrechen
      const part = /[^\\-\\u2013\\/.,:;()]+/g;
      let q;
      while ((q = part.exec(m[0]))) {
        const r = document.createRange();
        r.setStart(node, m.index + q.index);
        r.setEnd(node, m.index + q.index + q[0].length);
        if (lines(r)) out.push("Wort getrennt: " + q[0]);
      }
    }
    unit.lastIndex = 0;
    while ((m = unit.exec(text))) {
      const r = document.createRange();
      r.setStart(node, m.index);
      r.setEnd(node, m.index + m[0].length);
      if (lines(r)) out.push("Zahl und Einheit getrennt: " + m[0]);
    }
  }
  for (const e of document.querySelectorAll("body *")) {
    const r = e.getBoundingClientRect();
    if (e.closest("svg") && e.tagName.toLowerCase() !== "svg") continue;
    if (r.width > 0 && r.right > de.clientWidth + 1 && getComputedStyle(e).position !== "fixed") {
      out.push("ragt heraus: " + e.tagName + "." + e.className + " rechts " + Math.round(r.right) + " | " + e.outerHTML.slice(0, 140).replace(/\\s+/g, " "));
      break;
    }
  }
  return [...new Set(out)].slice(0, 8);
}
"""

# Schlimmster Fall im Log: geblockte Zeile mit langer Domain, Dienstzeile, langem Grund, drei Typen, Zähler und langem Gerätenamen.
# Echte Anfragen erzeugen diese Kombination im Test nicht, darum wird sie in die Seite eingesetzt.
LOG_WORSTCASE_JS = """
() => {
  const list = document.querySelector(".loglist");
  if (!list) return ["Logliste fehlt"];
  const row = (cls, dom, types, svc, why, dev) => {
    const li = document.createElement("li");
    li.className = "lg" + cls;
    li.innerHTML = '<span class="t">20:01:52</span><span class="d"><a href="#">' + dom + '</a> <small>' + types + ' · ×3</small>' + svc +
      '</span><span class="dev">' + dev + '</span><span class="st">' + why + '</span><form class="act"><button class="mini">' + (cls ? "Erlauben" : "Blocken") + '</button></form>';
    list.append(li);
  };
  const blk = '<span class="blk">GEBLOCKT</span> <span class="why">Kategorie: Werbung und Tracker</span>';
  row(" blocked", "b5x-sentry.1passwordservices.com", "A, HTTPS, AAAA", '<small class="svc">1Password · Fehlerberichte</small>', blk, "iphone-15-pro");
  row(" blocked", "sehr-lange-subdomain.tracking-und-werbung.beispiel-domain.example", "AAAA, A, HTTPS", "", blk, "Macbook-Pro-Chrome-Privat");
  row("", "clients2.google.com", "HTTPS, A, AAAA", '<small class="svc">Google · Google-Dienste</small>', "", "iphone-15-pro");
  const out = [];
  for (const li of list.querySelectorAll("li.lg:not(.head)")) {
    const d = li.querySelector(".d").getBoundingClientRect().width;
    if (d < li.getBoundingClientRect().width * 0.5) out.push("Domainspalte zu schmal: " + Math.round(d) + " px");
    const dev = li.querySelector(".dev");
    if (dev.textContent !== "–" && dev.getBoundingClientRect().width < 60) out.push("Gerätename fehlt: " + dev.textContent);
  }
  return out;
}
"""

NUTZER_SEITEN = ["/start", "/stats", "/devices", "/rules", "/lists", "/security", "/profiles", "/notices", "/settings", "/account"]
UMBRUCH_SEITEN = ["/start", "/log", "/stats", "/devices", "/rules", "/lists", "/security", "/profiles", "/setup", "/notices", "/ai", "/backup", "/settings", "/sso", "/users", "/account", "/monitor"]


def umbruch(page, admin, widths=(390, 320)):
    """Findet Wörter, die mitten getrennt werden, Zahlen von ihrer Einheit getrennt und seitliches Scrollen, auf allen
    Seiten, mit realistisch langen Namen. Überlange Domains (über 30 Zeichen) dürfen hart umbrechen."""
    alt = page.viewport_size
    for kind, domain in (("deny", "sehr-lange-subdomain.tracking-und-werbung.beispiel-domain.example"), ("allow", "ok.example")):
        page.request.post(admin + "/rules/add", headers={"Origin": admin}, form={"kind": kind, "domain": domain, "back": "/rules"}, max_redirects=0)
    page.request.post(admin + "/profiles/new", headers={"Origin": admin}, form={"name": "Familie-Wohnzimmer-Fernseher"}, max_redirects=0)
    page.goto(admin + "/devices")
    page.get_by_label("Neues Gerät").fill("Macbook-Pro-Chrome-Privat")
    page.get_by_role("button", name="Anlegen").click()
    umbruch_seiten(page, admin, UMBRUCH_SEITEN, widths)
    page.set_viewport_size(alt)


def umbruch_seiten(page, admin, seiten, widths=(390, 320)):
    probleme = []
    for width in widths:
        page.set_viewport_size({"width": width, "height": 844})
        for seite in seiten:
            page.goto(admin + seite)
            page.wait_for_load_state()
            funde = []
            if seite == "/log":
                funde += page.evaluate(LOG_WORSTCASE_JS)
            funde += page.evaluate(UMBRUCH_JS)
            if funde:
                page.screenshot(path=SHOTS / f"umbruch{seite.replace('/', '-')}-{width}.png", full_page=True)
            for fund in funde:
                probleme.append(f"{width} px {seite}: {fund}")
    if probleme:
        raise SystemExit("Umbruch- und Überlauffehler:\n" + "\n".join(probleme))


def check(page, folder, admin, doh, password):
    page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(admin + "/") else r.abort())
    # Den Formularversand prüfen, ohne den externen Listenabruf auszulösen.
    page.route("**/lists/category", lambda route: route.fulfill(status=204))
    page.goto(admin + "/login")
    screenshot(page, "login")
    page.get_by_label("Benutzer").fill("admin")
    page.get_by_label("Passwort").fill(password)
    page.keyboard.press("Enter")
    expect(page.locator("h1")).to_have_text("Start")
    expect(page.locator("p.mute").first).to_have_text("Alles in Ordnung.")
    expect(page.get_by_role("link", name="Erstes Gerät anlegen")).to_be_visible()
    page.get_by_role("link", name="Statistik", exact=True).click()
    expect(page.locator("#live ~ .kpis .kpi .v").first).to_have_text("0")

    devices = page.get_by_role("link", name="Geräte")
    devices.click()
    page.get_by_label("Neues Gerät").fill("demo")
    page.get_by_role("button", name="Anlegen").click()
    link_path = urlsplit(
        page.locator('[data-copy*="/e/"]').first.get_attribute("data-copy")
    ).path
    einrichtungslink(page, link_path)
    page.get_by_role("link", name="Browser").click()
    path = urlsplit(page.locator('[data-copy*="/dns-query/"]').get_attribute("data-copy")).path
    devices.click()
    expect(page.locator("[data-copy]")).to_have_count(0)
    expect(page.locator(".devtab")).to_contain_text("demo")
    screenshot(page, "geraete")
    page.get_by_role("link", name="Start", exact=True).click()
    expect(page.locator(".devtab")).to_contain_text("Einrichtung fehlt")
    screenshot(page, "start")
    lists(page, folder)
    security(page)
    notices(page, admin)
    sso(page, admin)
    backup(page, folder, admin)
    ai_seite(page, admin)
    log(page, doh, path)

    page.get_by_role("link", name="Statistik", exact=True).click()
    page.get_by_role("link", name="7 Tage").click()
    top = page.locator("#live ~ .kpis").first.locator(".kpi .v")
    expect(top.first).to_have_text("3")
    expect(top.last).to_have_text("1")
    # Eingespart: nur Schätzung, hier ohne Werbe-Block also „–“
    expect(page.locator("h2", has_text="Eingespart")).to_contain_text("Schätzung")
    # Ruhig: Oben stehen Zahlen und das Anfragen-Diagramm, Antwortzeit und Upstream sind eingeklappt.
    expect(page.locator("svg.chart:visible")).to_have_count(1)
    screenshot(page, "statistik")
    page.locator("summary", has_text="Technik").click()
    expect(page.locator("svg.chart:visible")).to_have_count(3)
    page.locator("details.user summary").click()
    expect(page.locator(".umenu .whoami")).to_contain_text("admin")
    expect(page.locator(".umenu .whoami")).to_contain_text("Admin")
    screenshot(page, "nutzermenue")
    page.get_by_role("link", name="Einstellungen").click()
    page.get_by_label("Nur Geblocktes").check()
    page.locator('[name="up_url"]').fill("ungültig")
    page.get_by_role("button", name="[ Speichern ]", exact=True).click()
    expect(page.locator(".notice")).to_contain_text("Nichts gespeichert")
    expect(page.get_by_label("Alles")).to_be_checked()
    screenshot(page, "einstellungen")
    reset_stats(page)
    # Verdichten: Eine weitere gleiche Anfrage landet in derselben Zeile (Zähler), nicht in einer neuen.
    query(doh, path, 0)
    page.reload()
    expect(page.locator(".loglist li:not(.head)")).to_have_count(3)
    expect(page.locator(".loglist li:not(.head)").first).to_contain_text("×2")
    reduced_motion(page, admin)
    check_map(page, admin)
    meldungen_nutzer(page, admin)
    live_zahlen(page, admin)
    umbruch(page, admin)
    konto_loeschen(page, admin)
    page.locator("details.user summary").click()
    page.get_by_role("button", name="Abmelden").click()
    expect(page.locator("h1")).to_have_text("Anmelden")


if __name__ == "__main__":
    SHOTS.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv("CHROMIUM_PATH"))
        for width in (1280, 390):
            page = browser.new_page(
                viewport={"width": width, "height": 844},
                has_touch=width == 390,
                locale="de-DE",
            )
            try:
                with TemporaryDirectory(dir=TARGET) as tmp:
                    folder = Path(tmp).resolve()
                    with ostrich(folder) as server:
                        check(page, folder, *server)
            except Exception as error:
                # Browserfehler können die Einrichtungsadresse samt Schlüssel enthalten.
                frames = traceback.extract_tb(error.__traceback__)
                frame = next(f for f in reversed(frames) if f.filename == __file__)
                raise SystemExit(
                    f"UI {width} px, {frame.name}, Zeile {frame.lineno} ({type(error).__name__})"
                ) from None
            finally:
                page.close()
            print(f"UI {width} px bestanden")
        page = browser.new_page(viewport={"width": 1280, "height": 844}, locale="en-US")
        try:
            with TemporaryDirectory(dir=TARGET) as tmp:
                folder = Path(tmp).resolve()
                with ostrich(folder) as server:
                    english(page, *server)
        except Exception as error:
            frames = traceback.extract_tb(error.__traceback__)
            frame = next(f for f in reversed(frames) if f.filename == __file__)
            raise SystemExit(f"UI englisch, {frame.name}, Zeile {frame.lineno} ({type(error).__name__}): {error}") from None
        finally:
            page.close()
        print("UI englisch bestanden")
        browser.close()
