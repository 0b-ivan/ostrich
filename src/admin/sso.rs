//! Einstellungen der Anmeldung über den Anmeldeserver (OIDC).
use super::*;

/// `None`, wenn keine Adresse dieses Teils zur Anfrage passt.
pub(super) async fn route(c: &Ctx<'_>) -> Option<Resp> {
    let app = c.app.clone();
    let token = c.token.clone();
    let query = c.query;
    let login_ctx = c.login_ctx;
    let f = |k: &str| c.form.get(k).map(String::as_str).unwrap_or("");
    let (method, path) = (c.method.clone(), c.path.to_string());
    let miss = std::sync::atomic::AtomicBool::new(false);
    let r: Resp = async {
        match (method.clone(), path.as_str()) {
            (Method::GET, "/sso") => {
                let via_sso = token
                    .as_deref()
                    .and_then(|t| app.sessions.sub(t, now_secs()))
                    .is_some();
                crate::ssoui::sso_page(&app, &login_ctx.base_url, query, via_sso)
            }
            (Method::POST, "/sso/passwordlogin") => {
                if f("value") == "aus" {
                    // Nur aus einer SSO-Sitzung heraus und nur, wenn SSO läuft: Wer sich so anmelden konnte,
                    // sperrt sich mit dem Abschalten nicht aus.
                    let via_sso = token
                        .as_deref()
                        .and_then(|t| app.sessions.sub(t, now_secs()))
                        .is_some();
                    if !via_sso || !crate::oidc::enabled(&crate::oidc::settings(&app)) {
                        return redirect("/sso?m=pwsperre", None);
                    }
                    if app.store.update(|s| s.password_login_off = true).is_err() {
                        return redirect("/sso?m=speichern", None);
                    }
                    app.sessions.drop_password();
                } else if app.store.update(|s| s.password_login_off = false).is_err() {
                    return redirect("/sso?m=speichern", None);
                }
                redirect("/sso?m=pw", None)
            }
            (Method::POST, "/sso/direct") => {
                let off = f("value") == "aus";
                if app.store.update(|s| s.sso_direct_off = off).is_err() {
                    return redirect("/sso?m=speichern", None);
                }
                redirect("/sso?m=direkt", None)
            }
            (Method::POST, "/sso/save") => {
                let t = |k: &str, max: usize| f(k).trim().chars().take(max).collect::<String>();
                let set = crate::state::OidcSettings {
                    issuer: t("issuer", 300),
                    client_id: t("client_id", 300),
                    admin_group: t("admin_group", 120),
                    user_group: t("user_group", 120),
                    groups_claim: t("groups_claim", 120),
                    scopes: t("scopes", 300),
                    admin_email: t("admin_email", 120).to_lowercase(),
                    redirect_url: t("redirect_url", 300),
                    require_mfa: f("require_mfa") == "1",
                };
                if (!set.issuer.is_empty() && !crate::oidc::url_ok(&set.issuer))
                    || (!set.redirect_url.is_empty() && !crate::oidc::url_ok(&set.redirect_url))
                {
                    return redirect("/sso?m=eingabe", None);
                }
                // Alles leer: zurück zu den Werten der Konfigurationsdatei.
                let empty = set.issuer.is_empty() && set.client_id.is_empty();
                let ok = app
                    .store
                    .update(|s| s.oidc = if empty { None } else { Some(set.clone()) })
                    .is_ok();
                redirect(if ok { "/sso?m=ok" } else { "/sso?m=speichern" }, None)
            }
            (Method::POST, "/sso/secret") => {
                // Nur schreiben: Das Secret wird nie wieder ausgegeben. Leer lassen ändert nichts.
                let r = if f("aktion") == "loeschen" {
                    crate::oidc::store_secret("").map(|()| "secret_del")
                } else {
                    let v = f("secret").trim();
                    if v.is_empty() {
                        return redirect("/sso?m=secret_leer", None);
                    }
                    if v.len() > 500 {
                        return redirect("/sso?m=secret_lang", None);
                    }
                    crate::oidc::store_secret(v).map(|()| "secret_ok")
                };
                match r {
                    Ok(m) => redirect(&format!("/sso?m={m}"), None),
                    Err(_) => redirect("/sso?m=secret_fehler", None),
                }
            }
            (Method::POST, "/sso/reset") => {
                let _ = app.store.update(|s| s.oidc = None);
                redirect("/sso?m=reset", None)
            }
            (Method::POST, "/sso/test") => match crate::oidc::test_connection(&app).await {
                Ok(m) => redirect(&format!("/sso?m=test&e={}", enc(&m)), None),
                Err(e) => redirect(&format!("/sso?m=fehler&e={}", enc(&e)), None),
            },
            _ => {
                miss.store(true, std::sync::atomic::Ordering::Relaxed);
                resp(StatusCode::NOT_FOUND, "text/plain", "not found\n")
            }
        }
    }
    .await;
    (!miss.load(std::sync::atomic::Ordering::Relaxed)).then_some(r)
}
