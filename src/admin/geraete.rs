//! Geräte einrichten, Schlüssel, Daten löschen und der alte gemeinsame Schlüssel.
use super::*;

/// `None`, wenn keine Adresse dieses Teils zur Anfrage passt.
pub(super) async fn route(c: &Ctx<'_>) -> Option<Resp> {
    let app = c.app.clone();
    let query = c.query;
    let login_ctx = c.login_ctx;
    let f = |k: &str| c.form.get(k).map(String::as_str).unwrap_or("");
    let (method, path) = (c.method.clone(), c.path.to_string());
    let miss = std::sync::atomic::AtomicBool::new(false);
    let r: Resp = async {
        match (method.clone(), path.as_str()) {
        (Method::GET, "/setup") => {
            let os = query
                .get("os")
                .and_then(|o| crate::devsetup::Os::parse(o))
                .unwrap_or_else(|| crate::devsetup::Os::from_user_agent(&login_ctx.user_agent));
            let ip = server_ip(&app).await;
            let reveal = query
                .get("rev")
                .and_then(|t| {
                    crate::setup::reveal_get(t, now_secs()).map(|(name, key)| (t, name, key))
                })
                .map(|(t, name, key)| crate::devsetup::Reveal {
                    tok: t.clone(),
                    name,
                    key,
                });
            page(
                "devices",
                tx("Geräte"),
                &crate::devsetup::body(&app, os, ip, reveal.as_ref()),
                true,
            )
        }
        (Method::GET, "/setup/iphone") => {
            let rv = query
                .get("rev")
                .and_then(|t| crate::setup::reveal_get(t, now_secs()));
            match rv.and_then(|(n, k)| crate::views::mobileconfig(&app, &k, &n).map(|x| (n, x))) {
                Some((name, xml)) => profile_response(&app, &name, xml),
                None => resp(
                    StatusCode::BAD_REQUEST,
                    "text/plain",
                    format!("{}\n", tx("Schlüssel abgelaufen oder kein HTTPS konfiguriert. Melde das Gerät neu an.")),
                ),
            }
        }
        (Method::GET, "/devices") => redirect("/setup", None),
        (Method::GET, "/setup/confirm") => {
            let (action, name) = (
                query.get("action").map(String::as_str).unwrap_or(""),
                query.get("name").map(String::as_str).unwrap_or(""),
            );
            let n = esc(name);
            let shown = esc(&app.store.snapshot().device_label(name));
            let (title, text, url, btn) = match action {
                "delete" => (
                    tx("Zugang löschen"),
                    format!("{t1} <b>{shown}</b> {t2}", t1 = tx("Den Zugang von"), t2 = tx("löschen? Das Gerät hat sofort kein DNS mehr, bis es einen neuen Schlüssel bekommt. Das lässt sich nicht rückgängig machen.")),
                    "/setup/delete",
                    tx("[ Löschen ]"),
                ),
                "rotate" => (
                    tx("Neu anmelden"),
                    format!("<b>{shown}</b> {t1}", t1 = tx("bekommt einen neuen Schlüssel. Der alte gilt sofort nicht mehr, das Gerät hat kein DNS, bis du es mit der neuen Anleitung eingerichtet hast.")),
                    "/setup/rotate",
                    tx("[ Neuen Schlüssel erzeugen ]"),
                ),
                "legacy" => (
                    tx("Altzugang abschalten"),
                    tx("Der alte gemeinsame Schlüssel wird abgeschaltet. Jedes Gerät, das ihn noch benutzt (zum Beispiel dein iPhone mit dem bisherigen Profil), hat dann kein DNS mehr. Stelle vorher alle Geräte auf eigene Schlüssel um.").to_string(),
                    "/setup/legacy-off",
                    tx("[ Altzugang abschalten ]"),
                ),
                _ => return redirect("/setup", None),
            };
            let body = format!(
                "<div class=\"row\"><h1>{title}</h1></div><p class=\"notice\"><strong>{t1}</strong> {text}</p><form method=\"post\" action=\"{url}\" class=\"actions\"><input type=\"hidden\" name=\"name\" value=\"{n}\"><button class=\"btn\">{btn}</button><a href=\"/setup\">{t2}</a></form>", t1 = tx("Achtung:"), t2 = tx("Abbrechen")
            );
            page("devices", title, &body, true)
        }
        (Method::POST, "/setup/new") | (Method::POST, "/setup/rotate") => {
            let typed = f("name").to_string();
            let rotate = path == "/setup/rotate";
            let st = app.store.snapshot();
            if !crate::ident::valid_label(&typed, 32) || (!rotate && st.devices.len() >= 50) {
                return redirect("/setup?m=name", None);
            }
            // `name` ist die interne Kennung (Log, Statistik, Adresse), `label` der angezeigte Name.
            // Geräte von Mitgliedern bekommen eine Zufalls-Kennung. Das Label ist nur bei diesem Nutzer eindeutig,
            // so können zwei Nutzer beide „handy“ nennen, ohne voneinander zu wissen.
            let (name, label, profile_choice) = if rotate {
                let Some(d) = st.devices.iter().find(|d| d.name == typed) else {
                    return redirect("/setup?m=name", None);
                };
                (typed.clone(), d.label.clone(), d.profile.clone())
            } else {
                let profile_choice = if st.profiles.iter().any(|p| p.id == f("profile")) {
                    f("profile").to_string()
                } else {
                    // Ohne Angabe: das eigene Profil (SSO-Admin), sonst Standard.
                    me().and_then(|m| {
                        st.profiles
                            .iter()
                            .find(|p| p.owner.as_deref() == Some(m.as_str()))
                            .map(|p| p.id.clone())
                    })
                    .unwrap_or_else(|| crate::state::STANDARD.into())
                };
                let owner = st
                    .find_profile(&profile_choice)
                    .and_then(|p| p.owner.clone());
                match owner {
                    Some(u) => {
                        let taken = st
                            .devices
                            .iter()
                            .filter(|d| st.device_owner(&d.name) == Some(u.as_str()))
                            .any(|d| st.device_label(&d.name).eq_ignore_ascii_case(&typed));
                        if taken {
                            return redirect("/setup?m=name", None);
                        }
                        let id = (0..20)
                            .map(|_| crate::live::new_device_id())
                            .find(|c| !st.devices.iter().any(|d| d.name == *c));
                        let Some(id) = id else {
                            return redirect("/setup?m=fehler", None);
                        };
                        (id, typed.clone(), profile_choice)
                    }
                    None => {
                        if st.devices.iter().any(|d| d.name == typed) {
                            return redirect("/setup?m=name", None);
                        }
                        (typed.clone(), String::new(), profile_choice)
                    }
                }
            };
            let key = crate::live::new_device_key();
            let (hash, n2, now) = (crate::live::hash_key(&key), name.clone(), now_secs());
            if app
                .store
                .update(|s| {
                    s.devices.retain(|d| d.name != n2);
                    s.devices.push(crate::state::DeviceKey {
                        label,
                        name: n2,
                        hash,
                        created: now,
                        profile: profile_choice,
                    });
                })
                .is_err()
            {
                return redirect("/setup?m=fehler", None);
            }
            sync_keys(&app);
            let tok = crate::setup::reveal_put(&name, &key, now);
            let os = crate::devsetup::Os::from_user_agent(&login_ctx.user_agent);
            redirect(&format!("/setup?os={}&rev={tok}", os.key()), None)
        }
        (Method::POST, "/setup/delete") => {
            let name = f("name").to_string();
            // Erfolg nur melden, wenn der Zustand gespeichert wurde: sonst bliebe der Zugang unbemerkt gültig.
            if app
                .store
                .update(|s| s.devices.retain(|d| d.name != name))
                .is_err()
            {
                return redirect("/setup?m=fehler", None);
            }
            sync_keys(&app);
            redirect("/setup", None)
        }
        (Method::GET, "/data/confirm") => {
            let all = query.get("action").map(String::as_str) == Some("all");
            let n = app.stats.summary(now_secs(), 365).total;
            let (rows, size) = app.log.disk_stats();
            let what = if all {
                txf("Statistik ({0} Anfragen), Verlauf der Karte, Query-Log ({1} Einträge, {2} auf der Platte) und die Cache-Sicherung", &[&crate::views::num(n), &crate::views::num(rows), &crate::views::bytes_text(size)])
            } else {
                txf("Statistik ({0} Anfragen: Zähler, Top-Domains, Antwortzeiten) und der Verlauf der Karte", &[&crate::views::num(n)])
            };
            let (title, url) = if all {
                (tx("Alle meine Daten löschen"), "/data/all")
            } else {
                (tx("Statistik zurücksetzen"), "/data/stats")
            };
            let body = format!(
                "<div class=\"row\"><h1>{title}</h1></div><p class=\"notice\"><strong>{t1}</strong> {t2} {what}{t3}</p><form method=\"post\" action=\"{url}\" class=\"fields\"><label>{t4}<input name=\"word\" autocomplete=\"off\" required></label><button class=\"btn\">{t5}</button><a href=\"/settings\">{t6}</a></form>", t1 = tx("Achtung:"), t2 = tx("Gelöscht wird:"), t3 = tx(". Das lässt sich nicht rückgängig machen. Einstellungen, Regeln, Listen, Geräte und Schlüssel bleiben."), t4 = tx("Zur Bestätigung „löschen“ eintippen"), t5 = tx("[ Endgültig löschen ]"), t6 = tx("Abbrechen")
            );
            page("settings", title, &body, true)
        }
        (Method::POST, p @ ("/data/stats" | "/data/all")) => {
            let w = f("word").trim().to_lowercase();
            if w != "löschen" && w != "loeschen" {
                return redirect(
                    &format!(
                        "/data/confirm?action={}",
                        if p == "/data/all" { "all" } else { "stats" }
                    ),
                    None,
                );
            }
            let _ = app.stats.clear();
            app.geo.clear_history();
            if p == "/data/all" {
                app.log.clear();
                app.cache.clear();
                let _ = std::fs::remove_file(app.cfg.data_dir.join("cache.json"));
            }
            redirect("/settings?m=geloescht", None)
        }
        (Method::POST, "/setup/legacy-off") => {
            if app.store.update(|s| s.legacy_off = true).is_ok() {
                app.live.set_legacy(false);
            }
            redirect("/setup", None)
        }
        (Method::POST, "/setup/iphone/qr") => {
            let Some((name, key)) = crate::setup::reveal_get(f("rev"), now_secs()) else {
                return redirect("/setup", None);
            };
            if crate::views::mobileconfig(&app, &key, &name).is_none() {
                return redirect("/setup", None);
            }
            let tok = crate::setup::create(&name, &key, now_secs());
            let url = format!("{}/s/{tok}", login_ctx.base_url);
            let qr = crate::setup::qr_svg(&url).unwrap_or_default();
            let body = format!(
                "<div class=\"row\"><h1>{t1}</h1></div><p>{t2}</p><div class=\"qr\">{qr}</div><p class=\"mute\">{t3} <code>{}</code><br><code>{}</code></p><p><a class=\"btn\" href=\"/setup?os=apple&amp;rev={}\">{t4}</a></p>",
                esc(&name),
                esc(&url),
                esc(f("rev")), t1 = tx("Profil per QR laden"), t2 = tx("Mit der Kamera des iPhones oder iPads scannen. Der Link gilt 10 Minuten und nur einmal. Danach in Safari das Profil zulassen, in den Einstellungen oben auf „Profil geladen“ tippen und „Installieren“ wählen."), t3 = tx("Gerät:"), t4 = tx("[ Zurück ]")
            );
            page("devices", tx("Profil per QR laden"), &body, true)
        }
        (Method::POST, "/setup/profile") => {
            let (name, prof) = (f("name").to_string(), f("profile").to_string());
            let known = app.store.snapshot().profiles.iter().any(|p| p.id == prof);
            if known
                && app
                    .store
                    .update(|s| {
                        if let Some(d) = s.devices.iter_mut().find(|d| d.name == name) {
                            d.profile = prof;
                        }
                    })
                    .is_err()
            {
                return redirect("/setup?m=fehler", None);
            }
            app.apply_rules();
            redirect("/setup", None)
        }
            _ => {
                miss.store(true, std::sync::atomic::Ordering::Relaxed);
                resp(StatusCode::NOT_FOUND, "text/plain", "not found\n")
            }
        }
    }
    .await;
    (!miss.load(std::sync::atomic::Ordering::Relaxed)).then_some(r)
}
