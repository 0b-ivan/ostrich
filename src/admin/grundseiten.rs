//! Start, Avatar, Abmelden und die Seiten Log, Regeln und Listen (nur Ansicht).
use super::*;

/// `None`, wenn keine Adresse dieses Teils zur Anfrage passt.
pub(super) async fn route(c: &Ctx<'_>) -> Option<Resp> {
    let app = c.app.clone();
    let who = c.who.clone();
    let token = c.token.clone();
    let pid = c.pid.to_string();
    let query = c.query;
    let (method, path) = (c.method.clone(), c.path.to_string());
    let miss = std::sync::atomic::AtomicBool::new(false);
    let r: Resp = async {
        match (method.clone(), path.as_str()) {
            (Method::GET, "/") => redirect("/start", None),
            (Method::GET, "/start") => crate::start::start_page(&app, query),
            (Method::GET, "/avatar") => match who
                .clone()
                .or_else(me)
                .and_then(|u| crate::avatar::read(&app, &u))
            {
                Some((ct, bytes)) => {
                    let mut r = resp(StatusCode::OK, ct, bytes);
                    r.headers_mut()
                        .insert("cache-control", "private, max-age=3600".parse().unwrap());
                    r
                }
                None => resp(
                    StatusCode::NOT_FOUND,
                    "text/plain",
                    format!("{}\n", tx("kein Foto")),
                ),
            },
            (Method::POST, "/logout") => {
                if let Some(t) = token {
                    app.sessions.destroy(&t);
                }
                redirect(
                    "/login?stay=1&abgemeldet=1",
                    Some("ostrich_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict".into()),
                )
            }
            (Method::GET, "/log") => log_page(&app, query),
            (Method::GET, "/rules") => {
                rules_page(&app, &pid, query.get("fehler").map(String::as_str))
            }
            (Method::GET, "/lists") => lists_page(
                &app,
                &pid,
                query.get("m").is_some_and(|m| m == "zeit"),
                query.get("fehler").map(String::as_str),
            ),
            (Method::GET, "/log/entry") => entry_page(&app, query),
            _ => {
                miss.store(true, std::sync::atomic::Ordering::Relaxed);
                resp(StatusCode::NOT_FOUND, "text/plain", "not found\n")
            }
        }
    }
    .await;
    (!miss.load(std::sync::atomic::Ordering::Relaxed)).then_some(r)
}
