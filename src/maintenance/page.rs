use std::{io, path::Path};

use axum::{
    body::Body,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};

use super::auth::User;
use crate::page_assets::{assemble, read, replace};

pub(super) struct Page {
    html: String,
    login: String,
    profile: String,
    logout_path: String,
    site_key: String,
}

impl Page {
    pub(super) fn load(dir: &Path, logout_path: &str, site_key: &str) -> io::Result<Self> {
        if !logout_path.starts_with('/')
            || logout_path.starts_with("//")
            || logout_path.contains('\\')
            || logout_path.chars().any(char::is_control)
        {
            return Err(io::Error::other("invalid maintenance.logout_path"));
        }
        let html = assemble(dir, &["src/runtime.js", "src/api.js", "src/app.js"])?;
        if html.len() > 512 * 1024
            || !html.contains("__LOGIN_CONTENT__")
            || !html.contains("__TURNSTILE_SITE_KEY__")
        {
            return Err(io::Error::other(
                "invalid maintenance index size or placeholders",
            ));
        }
        Ok(Self {
            html,
            login: read(dir, "login.html")?,
            profile: read(dir, "profile.html")?,
            logout_path: escape(logout_path),
            site_key: escape(site_key),
        })
    }

    pub(super) fn render(&self, user: Option<&User>) -> Option<Response<Body>> {
        const MAX: usize = 1024 * 1024;
        let content = if let Some(user) = user {
            let name = escape(&user.username);
            let initial = user
                .username
                .chars()
                .next()
                .map_or_else(|| "U".into(), |letter| letter.to_uppercase().to_string());
            let avatar = if safe_image_url(&user.avatar_url) {
                format!(
                    r#"<img class="profile-avatar" src="{}" alt="{name}">"#,
                    escape(&user.avatar_url)
                )
            } else {
                format!(r#"<div class="profile-avatar">{}</div>"#, escape(&initial))
            };
            let profile = replace(&self.profile, "__AVATAR__", &avatar, MAX)?;
            let profile = replace(&profile, "__USERNAME__", &name, MAX)?;
            replace(&profile, "__LOGOUT_PATH__", &self.logout_path, MAX)?
        } else {
            self.login.clone()
        };
        let html = replace(&self.html, "__LOGIN_CONTENT__", &content, MAX)?;
        let mut html = replace(&html, "__TURNSTILE_SITE_KEY__", &self.site_key, MAX)?;
        if user.is_some() {
            if let Some(start) = html.find("<script>\n")
                && let Some(end) = html[start..].find("</script>")
            {
                html.replace_range(start..start + end + "</script>".len(), "");
            }
            html = html.replacen("</body>", LOGOUT_SCRIPT, 1);
        }
        Some(
            (
                StatusCode::SERVICE_UNAVAILABLE,
                [
                    (header::CACHE_CONTROL, "no-store, no-cache, must-revalidate"),
                    (header::PRAGMA, "no-cache"),
                    (
                        header::HeaderName::from_static("x-robots-tag"),
                        "noindex, nofollow, noarchive",
                    ),
                    (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                ],
                html,
            )
                .into_response(),
        )
    }
}

fn safe_image_url(value: &str) -> bool {
    value.starts_with('/') && !value.starts_with("//") && !value.contains('\\')
        || url::Url::parse(value)
            .is_ok_and(|url| matches!(url.scheme(), "http" | "https") && url.host().is_some())
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

const LOGOUT_SCRIPT: &str = r#"<script>
const logout = document.getElementById("logoutForm");
if (logout) logout.addEventListener("submit", event => {
  event.preventDefault();
  const button = logout.querySelector("button");
  if (button) button.disabled = true;
  fetch(logout.action, {method: "POST", credentials: "same-origin", headers: {"Accept": "application/json"}})
    .finally(() => window.location.replace("/"));
});
</script></body>"#;
