//! Meldungen, Update-Knopf, Überwachung und Block-Empfehlungen.
use super::*;

/// `None`, wenn keine Adresse dieses Teils zur Anfrage passt.
pub(super) async fn route(c: &Ctx<'_>) -> Option<Resp> {
    let app = c.app.clone();
    let who = c.who.clone();
    let pid = c.pid.to_string();
    let query = c.query;
    let form = c.form;
    let f = |k: &str| c.form.get(k).map(String::as_str).unwrap_or("");
    let (method, path) = (c.method.clone(), c.path.to_string());
    let miss = std::sync::atomic::AtomicBool::new(false);
    let r: Resp = async {
        match (method.clone(), path.as_str()) {
            (Method::GET, "/notices") => {
                // Wer die Meldungen ansieht, stößt die Erneuerung abgelaufener Erklärungen an (im Hintergrund).
                crate::explain::refresh_viewed(&app, who.as_deref());
                crate::watch::notices_page(&app, query)
            }
            (Method::POST, "/notices/dismiss") => {
                let id = f("id").to_string();
                let _ = app.store.update(|s| {
                    if !s.dismissed.contains(&id) {
                        s.dismissed.push(id.clone());
                        // Abgelehnte Block-Empfehlungen (`blk:`) haben ihre eigene Grenze und zählen hier nicht mit.
                        let own: Vec<usize> = (0..s.dismissed.len())
                            .filter(|i| !s.dismissed[*i].starts_with("blk:"))
                            .collect();
                        if own.len() > 50 {
                            for i in own[..own.len() - 50].iter().rev() {
                                s.dismissed.remove(*i);
                            }
                        }
                    }
                });
                redirect("/notices", None)
            }
            (Method::POST, "/update/start") => {
                // Nur der Admin. Ostrich legt nur die Auftragsdatei ab, den Rest macht der Updater-Container.
                if who.is_some() {
                    return resp(
                        StatusCode::FORBIDDEN,
                        "text/plain",
                        format!("{}\n", tx("Nur für Admins")),
                    );
                }
                let _ = crate::update::request(
                    &app.cfg.data_dir,
                    f("version"),
                    app.watch.latest().as_deref(),
                    now_secs(),
                );
                redirect("/notices", None)
            }
            (Method::POST, "/notices/updates") => {
                let on = f("value") == "an";
                let _ = app.store.update(|s| s.update_check = Some(on));
                redirect("/notices", None)
            }
            (Method::POST, "/notices/unbound") => {
                // Nur umschalten, wenn der lokale Resolver jetzt wirklich antwortet. Der bisherige Upstream bleibt Ausweichziel.
                let shadow = app.cfg.shadow_upstream.clone();
                if shadow.is_empty() || app.upstream.probe(&shadow).await.is_err() {
                    return redirect("/notices", None);
                }
                let prev = app.upstream.active_url().filter(|u| *u != shadow);
                let fbs: Vec<String> = prev.into_iter().collect();
                let ok = app
                    .store
                    .update(|s| {
                        s.upstream = Some(shadow.clone());
                        s.upstream_fallback = Some(fbs.clone());
                    })
                    .is_ok();
                if ok {
                    app.upstream.set(shadow, fbs);
                }
                redirect("/notices", None)
            }
            (Method::POST, "/notices/unbound-profile") => {
                // Empfehlung für ein Profil annehmen: nur wenn Unbound jetzt antwortet und das Profil nicht gesperrt ist.
                let id = f("id").to_string();
                let url = crate::views::preset_url("unbound")
                    .unwrap_or_default()
                    .to_string();
                let st = app.store.snapshot();
                let allowed = st
                    .find_profile(&id)
                    .is_some_and(|p| !p.kid && (who.is_none() || p.owner == who));
                if !allowed
                    || app.cfg.shadow_upstream.is_empty()
                    || app.upstream.probe(&url).await.is_err()
                {
                    return redirect("/notices", None);
                }
                let _ = app.store.update(|s| {
                    if let Some(p) = s.profiles.iter_mut().find(|p| p.id == id) {
                        p.upstream = Some("unbound".into());
                    }
                });
                app.apply_rules();
                redirect("/notices", None)
            }
            (Method::GET, "/monitor") => crate::monitorui::page_html(&app, query),
            (Method::POST, "/monitor/save") => redirect(
                &format!("/monitor?m={}", crate::monitorui::save(&app, form)),
                None,
            ),
            (Method::POST, "/monitor/test") => redirect(
                &format!("/monitor?m={}", crate::monitorui::test(&app).await),
                None,
            ),
            (Method::POST, "/recs/block") | (Method::POST, "/recs/keep") => {
                // Block-Empfehlung annehmen („Blocken“: Sperre im Profil) oder ablehnen („Behalten“).
                let Some(domain) = normalize_pattern(f("domain")) else {
                    return redirect("/notices", None);
                };
                if path == "/recs/block" && rules_full(&app.store.snapshot(), &pid, &domain) {
                    return redirect("/notices", None);
                }
                if path == "/recs/block" {
                    let _ = app.store.update(|s| {
                        let rules = &mut s.profile_mut(&pid).rules;
                        if !rules.iter().any(|r| r.pattern == domain) {
                            rules.push(Rule {
                                kind: RuleKind::Deny,
                                pattern: domain.clone(),
                            });
                        }
                    });
                    app.apply_rules();
                } else {
                    let id = crate::blockrec::kept_id(&pid, &domain);
                    let _ = app
                        .store
                        .update(|s| crate::blockrec::remember_kept(&mut s.dismissed, id.clone()));
                }
                redirect("/notices", None)
            }
            (Method::POST, "/recs/trial")
            | (Method::POST, "/recs/trial/keep")
            | (Method::POST, "/recs/trial/undo")
            | (Method::POST, "/recs/trial/drop") => {
                // Sperre auf Probe (24 Stunden) und die Antworten darauf: dauerhaft, zurücknehmen, ausblenden.
                let Some(domain) = normalize_pattern(f("domain")) else {
                    return redirect("/notices", None);
                };
                let now = now_secs();
                if path == "/recs/trial" && rules_full(&app.store.snapshot(), &pid, &domain) {
                    return redirect("/notices", None);
                }
                let _ = app.store.update(|s| match path.as_str() {
                    "/recs/trial" => {
                        crate::trial::start(s, &pid, &domain, now);
                    }
                    "/recs/trial/keep" => crate::trial::keep(s, &pid, &domain),
                    "/recs/trial/undo" => crate::trial::undo(s, &pid, &domain),
                    _ => crate::trial::drop_entry(s, &pid, &domain),
                });
                app.apply_rules();
                redirect("/notices", None)
            }
            (Method::POST, "/recs/list") => {
                // Vorgeschlagene Liste (Kategorie) einschalten, nur einschalten, nie ausschalten.
                let id = f("id").to_string();
                if crate::catalog::find(&id).is_some() {
                    let _ = app.store.update(|s| {
                        let p = s.profile_mut(&pid);
                        if !p.categories.contains(&id) {
                            p.categories.push(id.clone());
                        }
                    });
                    app.reload_lists().await;
                }
                redirect("/notices", None)
            }
            (Method::POST, "/recs/explain") => {
                // Erklärung zu einer empfohlenen Domain: nur für Domains, die dem Anfragenden gerade empfohlen werden,
                // damit niemand das KI-Budget mit beliebigen Namen verbraucht. Admin darf neu erklären lassen.
                let domain = normalize_pattern(f("domain")).unwrap_or_default();
                let rec = crate::blockrec::for_requester(&app, who.as_deref())
                    .into_iter()
                    .find(|r| r.profile == pid && r.domain == domain);
                let Some(rec) = rec else {
                    return redirect("/notices", None);
                };
                let known = app.svc.ai.explanation(&rec.domain);
                let force = who.is_none() && f("force") == "1";
                if known.is_some() && !force {
                    return redirect("/notices", None);
                }
                let m = match crate::explain::generate(&app, &rec, who.as_deref().unwrap_or(""))
                    .await
                {
                    Ok(_) => "ki-gut",
                    Err(crate::explain::Fail::Gate(crate::ai::Gate::Off)) => "ki-aus",
                    Err(crate::explain::Fail::Gate(crate::ai::Gate::Budget)) => "ki-budget",
                    Err(crate::explain::Fail::Gate(crate::ai::Gate::Limit)) => "ki-limit",
                    Err(crate::explain::Fail::Error(_)) => "ki-fehler",
                };
                redirect(&format!("/notices?m={m}"), None)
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
