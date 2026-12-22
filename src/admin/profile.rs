//! Profile anlegen, umbenennen, löschen und ihr Upstream.
use super::*;

/// `None`, wenn keine Adresse dieses Teils zur Anfrage passt.
pub(super) async fn route(c: &Ctx<'_>) -> Option<Resp> {
    let app = c.app.clone();
    let who = c.who.clone();
    let token = c.token.clone();
    let query = c.query;
    let f = |k: &str| c.form.get(k).map(String::as_str).unwrap_or("");
    let (method, path) = (c.method.clone(), c.path.to_string());
    let miss = std::sync::atomic::AtomicBool::new(false);
    let r: Resp = async {
        match (method.clone(), path.as_str()) {
            (Method::GET, "/profiles") => {
                let server: Vec<String> = app
                    .upstream
                    .status()
                    .iter()
                    .map(|(u, _)| crate::views::upstream_label(u))
                    .collect();
                crate::profui::profiles_page(
                    &view_state(&app),
                    query.get("fehler").map(String::as_str),
                    &server,
                )
            }
            (Method::GET, "/profiles/edit") => {
                let server: Vec<String> = app
                    .upstream
                    .status()
                    .iter()
                    .map(|(u, _)| crate::views::upstream_label(u))
                    .collect();
                crate::profui::profile_edit(
                    &view_state(&app),
                    query.get("id").map(String::as_str).unwrap_or(""),
                    query.get("fehler").map(String::as_str),
                    &server,
                )
            }
            (Method::POST, "/profiles/new") => {
                let name: String = f("name").trim().chars().take(30).collect();
                if name.is_empty() {
                    return redirect("/profiles?fehler=name", None);
                }
                let st = app.store.snapshot();
                if st.profiles.len() >= crate::profui::MAX_PROFILES {
                    return redirect("/profiles?fehler=viele", None);
                }
                let id = crate::profui::new_id(&st, &name);
                let from = f("from").to_string();
                let tmpl = from.strip_prefix("vorlage:").map(str::to_string);
                if let Some(t) = &tmpl
                    && !crate::templates::find(t)
                        .is_some_and(|t| !t.needs_schedule || who.is_none())
                {
                    return redirect("/profiles?fehler=fehler", None);
                }
                let mut new = match from.strip_prefix("copy:") {
                    Some(src) => st.profile(src).clone(),
                    None => crate::state::Profile::default(),
                };
                new.id = id.clone();
                new.name = name;
                let me = token
                    .as_deref()
                    .and_then(|t| app.sessions.me(t, now_secs()))
                    .or_else(|| who.clone());
                new.owner = me.clone();
                let saved = app.store.update(|s| {
                    if let Some(t) = &tmpl
                        && let Some(mut b) = crate::templates::build(s, t)
                    {
                        b.id = new.id.clone();
                        b.name = new.name.clone();
                        new = b;
                        new.owner = me.clone();
                        // Kinderprofil nur, wenn es der Admin für sich anlegt.
                        new.kid = new.kid && who.is_none();
                    } else {
                        new.kid = false;
                    }
                    s.profiles.push(new.clone());
                });
                if saved.is_err() {
                    return redirect("/profiles?fehler=fehler", None);
                }
                app.reload_lists().await;
                redirect(&with_profile_url("/lists", &id), None)
            }
            (Method::POST, "/profiles/rename") => {
                let name: String = f("name").trim().chars().take(30).collect();
                let id = f("id").to_string();
                if name.is_empty() {
                    return redirect(
                        &format!(
                            "/profiles/edit?id={}&fehler=name",
                            crate::worldmap::urlenc(&id)
                        ),
                        None,
                    );
                }
                if app
                    .store
                    .update(|s| {
                        if let Some(p) = s.profiles.iter_mut().find(|p| p.id == id) {
                            p.name = name;
                        }
                    })
                    .is_err()
                {
                    return redirect(
                        &format!(
                            "/profiles/edit?id={}&fehler=fehler",
                            crate::worldmap::urlenc(&id)
                        ),
                        None,
                    );
                }
                redirect(
                    &format!("/profiles/edit?id={}", crate::worldmap::urlenc(&id)),
                    None,
                )
            }
            (Method::POST, "/profiles/upstream") => {
                let id = f("id").to_string();
                // Nur feste Voreinstellungen, nie eine freie Adresse. Leer = Vorgabe des Servers.
                let pick = |name: &str| -> Result<Option<String>, ()> {
                    let c = f(name);
                    if c.is_empty() {
                        Ok(None)
                    } else if crate::views::preset_choice(c).is_some() {
                        Ok(Some(c.to_string()))
                    } else {
                        Err(())
                    }
                };
                let (Ok(up), Ok(fb)) = (pick("upstream"), pick("fallback")) else {
                    return redirect(
                        &format!(
                            "/profiles/edit?id={}&fehler=fehler",
                            crate::worldmap::urlenc(&id)
                        ),
                        None,
                    );
                };
                // Derselbe Upstream als Fallback hilft nicht.
                if up.is_some() && up == fb {
                    return redirect(
                        &format!(
                            "/profiles/edit?id={}&fehler=fallback",
                            crate::worldmap::urlenc(&id)
                        ),
                        None,
                    );
                }
                if app
                    .store
                    .update(|s| {
                        if let Some(p) = s.profiles.iter_mut().find(|p| p.id == id) {
                            p.upstream = up;
                            p.upstream_fallback = fb;
                        }
                    })
                    .is_err()
                {
                    return redirect(
                        &format!(
                            "/profiles/edit?id={}&fehler=fehler",
                            crate::worldmap::urlenc(&id)
                        ),
                        None,
                    );
                }
                app.apply_rules();
                redirect(
                    &format!("/profiles/edit?id={}", crate::worldmap::urlenc(&id)),
                    None,
                )
            }
            (Method::GET, "/profiles/confirm") => crate::profui::delete_confirm(
                &view_state(&app),
                query.get("id").map(String::as_str).unwrap_or(""),
            ),
            (Method::POST, "/profiles/delete") => {
                let id = f("id").to_string();
                if id == crate::state::STANDARD {
                    return redirect("/profiles", None);
                }
                if app
                    .store
                    .update(|s| {
                        s.profiles.retain(|p| p.id != id);
                        if who.is_some() {
                            // Geräte eines Mitglieds fallen nie an das Profil des Admins.
                            s.devices.retain(|d| d.profile != id);
                        } else {
                            for d in s.devices.iter_mut().filter(|d| d.profile == id) {
                                d.profile = crate::state::STANDARD.into();
                            }
                        }
                    })
                    .is_err()
                {
                    return redirect("/profiles?fehler=fehler", None);
                }
                sync_keys(&app);
                redirect("/profiles", None)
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
