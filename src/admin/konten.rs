//! Sicherung, Nutzer und das eigene Konto.
use super::*;

/// `None`, wenn keine Adresse dieses Teils zur Anfrage passt.
pub(super) async fn route(c: &Ctx<'_>) -> Option<Resp> {
    let app = c.app.clone();
    let who = c.who.clone();
    let token = c.token.clone();
    let query = c.query;
    let form = c.form;
    let login_ctx = c.login_ctx;
    let f = |k: &str| c.form.get(k).map(String::as_str).unwrap_or("");
    let (method, path) = (c.method.clone(), c.path.to_string());
    let miss = std::sync::atomic::AtomicBool::new(false);
    let r: Resp = async {
        match (method.clone(), path.as_str()) {
            (Method::GET, "/backup") => crate::backupui::backup_page(
                &app.store.snapshot(),
                &crate::backup::list_backups(&app.cfg.data_dir),
                query.get("m").map(String::as_str),
            ),
            (Method::GET, "/backup/export") => {
                let parts = parts_from(|k| query.get(k).is_some_and(|v| !v.is_empty()));
                let prof = query
                    .get("profile")
                    .map(String::as_str)
                    .filter(|p| !p.is_empty());
                match crate::backup::export(&app.store.snapshot(), &parts, prof) {
                    Ok(ex) => export_response(crate::backup::to_json(&ex)),
                    Err(_) => redirect("/backup?m=leer", None),
                }
            }
            (Method::POST, "/backup/preview") | (Method::POST, "/backup/apply") => {
                let data = f("data").to_string();
                let Ok(ex) = crate::backup::parse(&data) else {
                    return redirect("/backup?m=fehler", None);
                };
                let mut sel = parts_from(|k| form.get(k).is_some_and(|v| !v.is_empty()));
                if sel.is_empty() && !form.keys().any(|k| k.starts_with("p_")) {
                    sel = crate::backup::clean_parts(
                        &ex.parts
                            .iter()
                            .filter(|p| *p != "admin")
                            .collect::<Vec<_>>(),
                    );
                }
                let plan =
                    crate::backup::plan(&app.store.snapshot(), &ex, &sel, &app.cfg.admin_user)
                        .await;
                if path == "/backup/apply" {
                    return match plan {
                        Ok(p) => match crate::backup::apply(&app, p).await {
                            Ok(_) => redirect("/backup?m=ok", None),
                            Err(_) => redirect("/backup?m=fehler", None),
                        },
                        Err(_) => redirect("/backup?m=leer", None),
                    };
                }
                crate::backupui::preview_page(&ex, &data, &sel, &plan)
            }
            (Method::GET, "/users") => {
                crate::users::users_page(&app.store.snapshot(), query.get("m").map(String::as_str))
            }
            (Method::POST, "/users/new") => {
                let id = f("id").trim().to_lowercase();
                let st = app.store.snapshot();
                if !crate::users::valid_id(&id, &app.cfg.admin_user)
                    || st.users.iter().any(|u| u.id == id)
                {
                    return redirect("/users?m=name", None);
                }
                if f("password").chars().count() < 10 {
                    return redirect("/users?m=pw", None);
                }
                if st.users.len() >= crate::users::MAX_USERS {
                    return redirect("/users?m=viele", None);
                }
                let hash = crate::auth::hash_password(f("password"));
                let kid = f("kid") == "1";
                // Startpunkt: Listen, Kategorien und Sichere Suche des Standard-Profils, aber nicht seine persönlichen Regeln.
                let mut prof = st.std().clone();
                prof.rules.clear();
                prof.services.clear();
                prof.timings.clear();
                prof.id = crate::profui::new_id(&st, &id);
                prof.name = id.clone();
                prof.owner = Some(id.clone());
                prof.kid = kid;
                let uid = id.clone();
                if app
                    .store
                    .update(|s| {
                        s.users.push(crate::state::User {
                            id: uid,
                            hash,
                            ..Default::default()
                        });
                        s.profiles.push(prof);
                    })
                    .is_err()
                {
                    return redirect("/users?m=fehler", None);
                }
                app.reload_lists().await;
                redirect("/users?m=ok", None)
            }
            (Method::POST, "/users/password") => {
                let id = f("id").to_string();
                if f("password").chars().count() < 10 {
                    return redirect("/users?m=pw", None);
                }
                let hash = crate::auth::hash_password(f("password"));
                let uid = id.clone();
                if app
                    .store
                    .update(|s| {
                        if let Some(u) = s.users.iter_mut().find(|u| u.id == uid) {
                            u.hash = hash;
                        }
                    })
                    .is_err()
                {
                    return redirect("/users?m=fehler", None);
                }
                app.sessions.drop_user(&id);
                crate::avatar::remove(&app, &id);
                redirect("/users?m=ok", None)
            }
            (Method::GET, "/users/confirm") => {
                crate::users::delete_confirm(query.get("id").map(String::as_str).unwrap_or(""))
            }
            (Method::POST, "/users/delete") => {
                let id = f("id").to_string();
                if crate::accountdel::can_delete(&app.store.snapshot(), &id).is_err() {
                    return redirect("/users?m=admin", None);
                }
                if f("mode") == "alles" {
                    if crate::accountdel::wipe(&app, &id).is_err() {
                        return redirect("/users?m=fehler", None);
                    }
                    return redirect("/users?m=ok", None);
                }
                if app
                    .store
                    .update(|s| {
                        s.users.retain(|u| u.id != id);
                        for p in s
                            .profiles
                            .iter_mut()
                            .filter(|p| p.owner.as_deref() == Some(id.as_str()))
                        {
                            p.owner = None;
                            p.kid = false;
                        }
                    })
                    .is_err()
                {
                    return redirect("/users?m=fehler", None);
                }
                app.sessions.drop_user(&id);
                redirect("/users?m=ok", None)
            }
            (Method::GET, "/account/delete") => match who.as_deref() {
                Some(u) => {
                    let st = app.store.snapshot();
                    let sso = st.users.iter().any(|x| x.id == u && !x.oidc.is_empty());
                    crate::accountdel::page_for(
                        &app,
                        &st,
                        u,
                        sso,
                        query.get("m").map(String::as_str),
                    )
                }
                None => redirect("/settings", None),
            },
            (Method::POST, "/account/delete") => {
                let Some(u) = who.clone() else {
                    return redirect("/settings", None);
                };
                if crate::accountdel::can_self_delete(&app.store.snapshot(), &u).is_err() {
                    return redirect("/account/delete", None);
                }
                if f("confirm").trim() != u {
                    return redirect("/account/delete?m=name", None);
                }
                if crate::accountdel::wipe(&app, &u).is_err() {
                    return redirect("/account/delete?m=fehler", None);
                }
                redirect(
                    "/login?stay=1&geloescht=1",
                    Some("ostrich_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict".into()),
                )
            }
            (Method::GET, "/account") => match who.as_deref() {
                Some(u) => crate::users::account_page(
                    &app.store.snapshot(),
                    u,
                    query.get("m").map(String::as_str),
                ),
                None => redirect("/settings", None),
            },
            (Method::POST, "/account/share") => {
                let Some(u) = who.clone() else {
                    return redirect("/settings", None);
                };
                let on = f("share") == "1";
                let saved = app.store.update(|s| {
                    if let Some(x) = s.users.iter_mut().find(|x| x.id == u) {
                        x.share_log = on;
                    }
                });
                redirect(
                    if saved.is_ok() {
                        "/account?m=ok"
                    } else {
                        "/account?m=fehler"
                    },
                    None,
                )
            }
            (Method::POST, "/account/password") => {
                let Some(u) = who.clone() else {
                    return redirect("/settings", None);
                };
                let st = app.store.snapshot();
                let ok_old = st
                    .users
                    .iter()
                    .find(|x| x.id == u)
                    .is_some_and(|x| verify_password(f("old"), &x.hash));
                if !ok_old {
                    return redirect("/account?m=falsch", None);
                }
                if f("new").chars().count() < 10 {
                    return redirect("/account?m=pw", None);
                }
                let hash = crate::auth::hash_password(f("new"));
                let uid = u.clone();
                if app
                    .store
                    .update(|s| {
                        if let Some(x) = s.users.iter_mut().find(|x| x.id == uid) {
                            x.hash = hash;
                        }
                    })
                    .is_err()
                {
                    return redirect("/account?m=fehler", None);
                }
                // Alle anderen Sitzungen dieses Nutzers beenden, die aktuelle bleibt.
                let keep = token.clone();
                app.sessions.drop_user(&u);
                let t = app.sessions.create(now_secs(), Some(u));
                drop(keep);
                redirect(
                    "/account?m=ok",
                    Some(format!(
                        "ostrich_session={t}; Path=/; Max-Age=43200; HttpOnly; SameSite=Strict{}",
                        if login_ctx.secure { "; Secure" } else { "" }
                    )),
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
