//! Die Seite „KI und Dienste“: Schlüssel, Modell, Grenzen.
use super::*;

/// `None`, wenn keine Adresse dieses Teils zur Anfrage passt.
pub(super) async fn route(c: &Ctx<'_>) -> Option<Resp> {
    let app = c.app.clone();
    let query = c.query;
    let f = |k: &str| c.form.get(k).map(String::as_str).unwrap_or("");
    let (method, path) = (c.method.clone(), c.path.to_string());
    let miss = std::sync::atomic::AtomicBool::new(false);
    let r: Resp = async {
        match (method.clone(), path.as_str()) {
            (Method::GET, "/ai") => crate::aiui::ai_page(&app, query),
            (Method::POST, "/ai/action") => {
                let done = match f("action") {
                    "stop" => app.svc.ai.set_running(false),
                    "start" => app.svc.ai.set_running(true),
                    "now" => {
                        app.svc.ai.run_now();
                        Ok(())
                    }
                    "clear" => app.svc.ai.clear(),
                    _ => return redirect("/ai?m=eingabe", None),
                };
                redirect(
                    if done.is_ok() {
                        "/ai?m=gespeichert"
                    } else {
                        "/ai?m=fehler"
                    },
                    None,
                )
            }
            (Method::POST, "/ai/toggle") => {
                let on = f("enabled") == "1";
                let ok = app.svc.ai.update_settings(|s| s.enabled = Some(on)).is_ok();
                redirect(
                    if ok {
                        "/ai?m=gespeichert"
                    } else {
                        "/ai?m=fehler"
                    },
                    None,
                )
            }
            (Method::POST, "/ai/conn") => {
                let url = f("url").trim().to_string();
                if !url.is_empty() && !(url.starts_with("https://") || url.starts_with("http://")) {
                    return redirect("/ai?m=eingabe", None);
                }
                let custom = f("model_custom").trim().to_string();
                let model: String = if custom.is_empty() {
                    f("model")
                } else {
                    custom.as_str()
                }
                .trim()
                .chars()
                .take(200)
                .collect();
                let key = crate::ai::clean_key(f("key"));
                let delete = f("delkey") == "1";
                if !delete
                    && !key.is_empty()
                    && (key.len() < 8
                        || key.len() > 300
                        || key.chars().any(|c| c.is_control() || c.is_whitespace()))
                {
                    return redirect("/ai?m=eingabe", None);
                }
                let ok = app
                    .svc
                    .ai
                    .update_settings(|s| {
                        s.url = url;
                        // Leere Auswahl lässt das bisherige Modell stehen.
                        if !model.is_empty() {
                            s.model = model;
                        }
                        if delete {
                            s.key.clear();
                        } else if !key.is_empty() {
                            s.key = key;
                        }
                    })
                    .is_ok();
                // Ein neuer Schlüssel oder Endpunkt hebt die Wartezeit nach Fehlern auf.
                if ok && !delete {
                    app.svc.ai.run_now();
                }
                // Nach einem neuen Schlüssel oder Endpunkt gleich die Modellliste holen (Fehler sind hier nicht schlimm).
                if ok && !delete && app.svc.ai.models().1.is_empty() {
                    let _ = app.svc.ai.refresh_models(&app.client, &app.cfg).await;
                }
                redirect(
                    if ok {
                        "/ai?m=gespeichert"
                    } else {
                        "/ai?m=fehler"
                    },
                    None,
                )
            }
            (Method::POST, "/ai/keytest") => {
                let r = app.svc.ai.test_key(&app.client, &app.cfg).await;
                let (m, text) = match &r {
                    Ok(t) => {
                        eprintln!("ki: Schlüsseltest ok: {t}");
                        ("keyok", t)
                    }
                    Err(e) => {
                        eprintln!("WARNUNG ki: Schlüsseltest fehlgeschlagen: {e}");
                        ("keyfehler", e)
                    }
                };
                redirect(
                    &format!(
                        "/ai?m={m}&e={}",
                        crate::worldmap::urlenc(&text.chars().take(200).collect::<String>())
                    ),
                    None,
                )
            }
            (Method::POST, "/ai/models") => {
                match app.svc.ai.refresh_models(&app.client, &app.cfg).await {
                    Ok(_) => redirect("/ai?m=modelle", None),
                    Err(e) => redirect(
                        &format!(
                            "/ai?m=modellfehler&e={}",
                            crate::worldmap::urlenc(&e.chars().take(120).collect::<String>())
                        ),
                        None,
                    ),
                }
            }
            (Method::POST, "/ai/limits") => {
                let dollars = |v: &str| -> f64 {
                    v.trim()
                        .replace(',', ".")
                        .parse::<f64>()
                        .ok()
                        .filter(|x| x.is_finite() && *x > 0.0)
                        .map_or(0.0, |x| x.min(100_000.0))
                };
                let (dt, dr) = (
                    f("daily_tokens")
                        .trim()
                        .parse::<u64>()
                        .ok()
                        .filter(|v| *v > 0),
                    f("daily_requests")
                        .trim()
                        .parse::<u32>()
                        .ok()
                        .filter(|v| *v > 0),
                );
                let (bg, bu) = (dollars(f("budget_global")), dollars(f("budget_user")));
                let ok = app
                    .svc
                    .ai
                    .update_settings(|s| {
                        s.daily_tokens = dt;
                        s.daily_requests = dr;
                        s.budget_global = bg;
                        s.budget_user = bu;
                    })
                    .is_ok();
                redirect(
                    if ok {
                        "/ai?m=gespeichert"
                    } else {
                        "/ai?m=fehler"
                    },
                    None,
                )
            }
            (Method::POST, "/ai/budgets") => {
                let st = app.store.snapshot();
                let mut budgets = std::collections::BTreeMap::new();
                let mut ids: Vec<&str> = vec![""];
                ids.extend(st.users.iter().map(|u| u.id.as_str()));
                for id in ids {
                    let v = f(&format!("ub_{id}")).trim().replace(',', ".");
                    if v.is_empty() {
                        continue;
                    }
                    let b = v
                        .parse::<f64>()
                        .ok()
                        .filter(|x| x.is_finite() && *x >= 0.0)
                        .map_or(0.0, |x| x.min(100_000.0));
                    budgets.insert(id.to_string(), b);
                }
                let ok = app.svc.ai.update_settings(|s| s.budgets = budgets).is_ok();
                redirect(
                    if ok {
                        "/ai?m=gespeichert"
                    } else {
                        "/ai?m=fehler"
                    },
                    None,
                )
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
