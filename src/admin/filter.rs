//! Regeln, Listen, Sicherheit, Sichere Suche und Zeitpläne eines Profils.
use super::*;

/// `None`, wenn keine Adresse dieses Teils zur Anfrage passt.
pub(super) async fn route(c: &Ctx<'_>) -> Option<Resp> {
    let app = c.app.clone();
    let who = c.who.clone();
    let pid = c.pid.to_string();
    let f = |k: &str| c.form.get(k).map(String::as_str).unwrap_or("");
    let go = |to: &str| redirect(&with_profile_url(to, &pid), None);
    let (method, path) = (c.method.clone(), c.path.to_string());
    let miss = std::sync::atomic::AtomicBool::new(false);
    let r: Resp = async {
        match (method.clone(), path.as_str()) {
            (Method::POST, "/rules/add") => {
                let back = safe_back(f("back"));
                let kind = if f("kind") == "allow" {
                    RuleKind::Allow
                } else {
                    RuleKind::Deny
                };
                let Some(p) = normalize_pattern(f("domain")) else {
                    return go("/rules?fehler=domain");
                };
                if rules_full(&app.store.snapshot(), &pid, &p) {
                    return go("/rules?fehler=voll");
                }
                let _ = app.store.update(|s| {
                    if !s.profile_mut(&pid).rules.iter().any(|r| r.pattern == p) {
                        s.profile_mut(&pid).rules.push(Rule {
                            kind,
                            pattern: p.clone(),
                        });
                    } else if let Some(r) = s
                        .profile_mut(&pid)
                        .rules
                        .iter_mut()
                        .find(|r| r.pattern == p)
                    {
                        r.kind = kind; // eine Regel pro Domain: neue Art ersetzt die alte
                    }
                });
                app.apply_rules();
                go(back)
            }
            (Method::POST, "/rules/del") => {
                let p = f("pattern").to_string();
                let _ = app
                    .store
                    .update(|s| s.profile_mut(&pid).rules.retain(|r| r.pattern != p));
                app.apply_rules();
                go("/rules")
            }
            (Method::POST, "/lists/add") => {
                let (name, url) = (f("name").trim().to_string(), f("url").trim().to_string());
                let ok = !name.is_empty()
                    && name.len() <= 60
                    && (url.starts_with("https://")
                        || url.starts_with("http://")
                        || url.starts_with('/'));
                if !ok {
                    return go("/lists?fehler=eingabe");
                }
                // Mitglieder dürfen nur öffentliche https-Adressen eintragen: keine Dateipfade (Server lesen)
                // und keine internen Adressen (Server als Sprungbrett benutzen).
                if who.is_some() && crate::upstream::validate_public(&url, 500).await.is_err() {
                    return go("/lists?fehler=adresse");
                }
                let max_lists = if who.is_some() {
                    MAX_LISTS_MEMBER
                } else {
                    MAX_LISTS
                };
                {
                    let st = app.store.snapshot();
                    let l = &st.profile(&pid).lists;
                    if l.len() >= max_lists && !l.iter().any(|x| x.url == url) {
                        return go("/lists?fehler=voll");
                    }
                }
                let _ = app.store.update(|s| {
                    if !s.profile_mut(&pid).lists.iter().any(|l| l.url == url) {
                        s.profile_mut(&pid).lists.push(ListSrc {
                            name,
                            url,
                            enabled: true,
                        });
                    }
                });
                app.reload_lists().await;
                go("/lists")
            }
            (Method::POST, "/lists/del") => {
                let u = f("url").to_string();
                let _ = app
                    .store
                    .update(|s| s.profile_mut(&pid).lists.retain(|l| l.url != u));
                app.reload_lists().await;
                go("/lists")
            }
            (Method::POST, "/lists/toggle") => {
                let u = f("url").to_string();
                let _ = app.store.update(|s| {
                    if let Some(l) = s.profile_mut(&pid).lists.iter_mut().find(|l| l.url == u) {
                        l.enabled = !l.enabled;
                    }
                });
                app.reload_lists().await;
                go("/lists")
            }
            (Method::POST, "/lists/category") => {
                let id = f("id").to_string();
                let back = if f("back") == "/security" {
                    "/security"
                } else {
                    "/lists"
                };
                if crate::catalog::find(&id).is_none() {
                    return go(back);
                }
                let _ = app.store.update(|s| {
                    if s.profile_mut(&pid).categories.contains(&id) {
                        s.profile_mut(&pid).categories.retain(|c| *c != id);
                    } else {
                        s.profile_mut(&pid).categories.push(id.clone());
                    }
                });
                app.reload_lists().await;
                go(back)
            }
            (Method::POST, "/lists/service") => {
                let id = f("id").to_string();
                let back = if f("back") == "/security" {
                    "/security"
                } else {
                    "/lists"
                };
                if crate::catalog::service(&id).is_none() {
                    return go(back);
                }
                let _ = app.store.update(|s| {
                    if s.profile_mut(&pid).services.contains(&id) {
                        s.profile_mut(&pid).services.retain(|c| *c != id);
                    } else {
                        s.profile_mut(&pid).services.push(id.clone());
                    }
                });
                app.apply_rules();
                go(back)
            }
            (Method::POST, "/security/rebinding") => {
                let cur = app
                    .store
                    .snapshot()
                    .profile(&pid)
                    .rebinding
                    .unwrap_or(app.cfg.rebinding_protection);
                if app
                    .store
                    .update(|s| s.profile_mut(&pid).rebinding = Some(!cur))
                    .is_ok()
                {
                    app.apply_rules();
                }
                go("/security")
            }
            (Method::POST, p @ ("/security/cname" | "/security/idn")) => {
                let cname = p == "/security/cname";
                let cur = {
                    let st = app.store.snapshot();
                    let pr = st.profile(&pid);
                    if cname { pr.cname_guard } else { pr.idn_guard }.unwrap_or(true)
                };
                if app
                    .store
                    .update(|s| {
                        let pr = s.profile_mut(&pid);
                        if cname {
                            pr.cname_guard = Some(!cur);
                        } else {
                            pr.idn_guard = Some(!cur);
                        }
                    })
                    .is_ok()
                {
                    app.apply_rules();
                }
                go("/security")
            }
            (Method::POST, "/security/geo") => {
                // Ländersperre des Profils. Leer = aus. Ungültige Einträge werden still verworfen.
                let split = |v: &str| -> Vec<String> {
                    let mut o: Vec<String> = v
                        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
                        .map(|x| x.trim().trim_start_matches('.').to_string())
                        .filter(|x| !x.is_empty())
                        .collect();
                    o.dedup();
                    o
                };
                let tlds: Vec<String> = split(f("tlds"))
                    .into_iter()
                    .map(|t| t.to_ascii_lowercase())
                    .filter(|t| {
                        (2..=24).contains(&t.len())
                            && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
                    .take(40)
                    .collect();
                let countries: Vec<String> = split(f("countries"))
                    .into_iter()
                    .map(|c| c.to_ascii_uppercase())
                    .filter(|c| crate::countries::lookup(c).is_some())
                    .take(60)
                    .collect();
                let _ = app.store.update(|s| {
                    s.geo_blocks.retain(|g| g.profile != pid);
                    if !tlds.is_empty() || !countries.is_empty() {
                        s.geo_blocks.push(crate::state::GeoBlock {
                            profile: pid.clone(),
                            tlds: tlds.clone(),
                            countries: countries.clone(),
                        });
                    }
                });
                app.apply_rules();
                go("/security")
            }
            (Method::GET, "/security") => security_page(&app, &pid),
            (Method::POST, "/lists/timing") => {
                let id = f("id").to_string();
                let is_cat = crate::catalog::find(&id).is_some();
                if !is_cat && crate::catalog::service(&id).is_none() {
                    return go("/lists");
                }
                let (invert, sid) = match f("value").split_once(':') {
                    Some(("in", sid)) => (false, sid.to_string()),
                    Some(("out", sid)) => (true, sid.to_string()),
                    _ => (false, String::new()),
                };
                let _ = app.store.update(|s| {
                    s.profile_mut(&pid).timings.retain(|t| t.id != id);
                    if s.schedules.iter().any(|x| x.id == sid) {
                        s.profile_mut(&pid).timings.push(crate::state::Timing {
                            id: id.clone(),
                            schedule: sid.clone(),
                            invert,
                        });
                    }
                });
                if is_cat {
                    app.reload_lists().await;
                } else {
                    app.apply_rules();
                }
                go("/lists")
            }
            (Method::POST, "/safesearch") => {
                let (id, value) = (f("id").to_string(), f("value").to_string());
                let _ = app.store.update(|s| {
                    let ss = &mut s.profile_mut(&pid).safesearch;
                    match id.as_str() {
                        "google" => ss.google = !ss.google,
                        "bing" => ss.bing = !ss.bing,
                        "duckduckgo" => ss.duckduckgo = !ss.duckduckgo,
                        "youtube" => ss.youtube = value.parse::<u8>().unwrap_or(0).min(2),
                        _ => {}
                    }
                });
                app.apply_rules();
                go("/lists")
            }
            (Method::POST, "/schedules/add") => {
                let name: String = f("name").trim().chars().take(30).collect();
                let mut days = 0u8;
                for d in 0..7 {
                    if !f(&format!("d{d}")).is_empty() {
                        days |= 1 << d;
                    }
                }
                let (from, to) = (parse_hm(f("from")), parse_hm(f("to")));
                let (Some(from), Some(to)) = (from, to) else {
                    return go("/lists?m=zeit");
                };
                if name.is_empty()
                    || days == 0
                    || from == to
                    || app.store.snapshot().schedules.len() >= 20
                {
                    return go("/lists?m=zeit");
                }
                let id = crate::auth::random_hex(3);
                let _ = app.store.update(|s| {
                    s.schedules.push(crate::state::Schedule {
                        id,
                        name,
                        days,
                        from,
                        to,
                    });
                });
                go("/lists")
            }
            (Method::POST, "/schedules/del") => {
                let id = f("id").to_string();
                let _ = app.store.update(|s| {
                    s.schedules.retain(|x| x.id != id);
                    for p in &mut s.profiles {
                        p.timings.retain(|t| t.schedule != id);
                    }
                });
                app.reload_lists().await;
                go("/lists")
            }
            (Method::POST, "/lists/reload") => {
                app.reload_lists().await;
                go("/lists")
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
