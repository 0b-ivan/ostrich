//! Statistik, Karte und die allgemeinen Einstellungen.
use super::*;

/// `None`, wenn keine Adresse dieses Teils zur Anfrage passt.
pub(super) async fn route(c: &Ctx<'_>) -> Option<Resp> {
    let app = c.app.clone();
    let token = c.token.clone();
    let query = c.query;
    let form = c.form;
    let f = |k: &str| c.form.get(k).map(String::as_str).unwrap_or("");
    let (method, path) = (c.method.clone(), c.path.to_string());
    let miss = std::sync::atomic::AtomicBool::new(false);
    let r: Resp = async {
        match (method.clone(), path.as_str()) {
            (Method::GET, "/settings") => crate::views::settings_page(&app, query),
            (Method::GET, "/stats") => crate::views::stats_page(&app, query),
            (Method::GET, "/stats/live") => resp(
                StatusCode::OK,
                "text/html; charset=utf-8",
                crate::views::live_fragment(&app, now_secs()).into_bytes(),
            ),
            (Method::GET, "/map/events") if app.geo.enabled() => {
                crate::views::map_events(&app, query)
            }
            (Method::GET, "/map") if app.geo.enabled() => crate::views::map_page(&app, query),
            (Method::POST, "/settings/save") => {
                let (Some(blk), Some(m), Ok(days)) = (
                    crate::live::BlockResponse::parse(f("value")),
                    crate::querylog::LogMode::parse(f("mode")),
                    f("days").parse::<u64>(),
                ) else {
                    return redirect("/settings?m=eingabe", None);
                };
                if !matches!(days, 1 | 7 | 30) {
                    return redirect("/settings?m=eingabe", None);
                }
                let mut upstream_ms: Option<(String, u32, Option<String>, Option<u32>)> = None;
                let map = match f("map") {
                    "an" => Some(true),
                    "aus" => Some(false),
                    _ => None,
                };
                // Upstream (nur wenn das Formular die Felder mitschickt): prüfen und testen, bevor etwas gespeichert wird.
                let mut new_up: Option<(String, Vec<String>)> = None;
                if form.contains_key("up") {
                    let pick = |sel: &str, custom: &str| -> Option<String> {
                        match sel {
                            "" => None,
                            "eigen" => Some(custom.trim().to_string()),
                            k => crate::views::preset_url(k).map(String::from),
                        }
                    };
                    let Some(up) = pick(f("up"), f("up_url")) else {
                        return redirect("/settings?m=up_url", None);
                    };
                    let Ok(up) = crate::upstream::validate_upstream(&up, 200).await else {
                        return redirect("/settings?m=up_url", None);
                    };
                    let fb = match pick(f("fb"), f("fb_url")) {
                        Some(u) => match crate::upstream::validate_upstream(&u, 200).await {
                            Err(_) => return redirect("/settings?m=up_url", None),
                            Ok(u) if u != up => Some(u),
                            Ok(_) => None,
                        },
                        None => None,
                    };
                    let Ok(ms_up) = app.upstream.probe(&up).await else {
                        return redirect("/settings?m=up_test", None);
                    };
                    let mut ms_fb = None;
                    if let Some(u) = &fb {
                        match app.upstream.probe(u).await {
                            Ok(ms) => ms_fb = Some(ms),
                            Err(_) => return redirect("/settings?m=up_test_fb", None),
                        }
                    }
                    new_up = Some((up.clone(), fb.iter().cloned().collect()));
                    upstream_ms = Some((up, ms_up, fb, ms_fb));
                }
                if app
                    .store
                    .update(|s| {
                        s.block_response = Some(blk);
                        s.log_mode = Some(m);
                        s.log_retention_days = Some(days);
                        if let Some((u, fbs)) = &new_up {
                            s.upstream = Some(u.clone());
                            s.upstream_fallback = Some(fbs.clone());
                        }
                        if let Some(on) = map {
                            s.map_enabled = Some(on);
                        }
                    })
                    .is_err()
                {
                    return redirect("/settings?m=fehler", None);
                }
                if let (Some((u, fbs)), Some((_, ms_up, fb, ms_fb))) = (new_up, upstream_ms) {
                    app.upstream.set(u.clone(), fbs);
                    app.upstream.note_ms(&u, ms_up);
                    if let (Some(fb), Some(ms)) = (fb, ms_fb) {
                        app.upstream.note_ms(&fb, ms);
                    }
                }
                app.live.set_block(blk);
                app.log.set_mode(m);
                app.live.set_retention_days(days);
                app.log.prune(now_secs(), days);
                if let Some(on) = map {
                    let was = app.geo.enabled();
                    app.geo.set_enabled(on);
                    if on && !was {
                        tokio::spawn(crate::geo::load_in_background(
                            app.geo.clone(),
                            app.cfg.clone(),
                            app.client.clone(),
                        ));
                    }
                }
                redirect("/settings?m=gespeichert", None)
            }
            (Method::POST, "/settings/rotate") => {
                let now = now_secs();
                let old = app.live.slugs().current.clone();
                let new = crate::live::new_slug();
                let until = now + crate::live::OLD_SLUG_GRACE_SECS;
                let (n2, o2) = (new.clone(), old.clone());
                if app
                    .store
                    .update(|s| {
                        s.slug = Some(n2);
                        s.old_slug = Some(o2);
                        s.old_slug_until = until;
                    })
                    .is_err()
                {
                    return redirect("/settings?m=fehler", None);
                }
                app.live.set_slugs(crate::live::Slugs {
                    current: new,
                    old: Some((old, until)),
                });
                redirect("/settings?m=rotiert", None)
            }
            (Method::POST, "/settings/password") => {
                let hash = app.store.snapshot().admin_hash.unwrap_or_default();
                let (new, again) = (f("new"), f("again"));
                if !verify_password(f("old"), &hash) {
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    return redirect("/settings?m=alt", None);
                }
                if new.chars().count() < 10 {
                    return redirect("/settings?m=kurz", None);
                }
                if new != again {
                    return redirect("/settings?m=gleich", None);
                }
                let h = crate::auth::hash_password(new);
                if app.store.update(|s| s.admin_hash = Some(h)).is_err() {
                    return redirect("/settings?m=fehler", None);
                }
                let _ = std::fs::remove_file(first_password_file(&app.cfg.data_dir));
                // Alle anderen Sitzungen beenden, die aktuelle bleibt.
                app.sessions.retain_only(token.as_deref());
                redirect("/settings?m=ok", None)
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
