use std::{io, path::Path};

use axum::{
    body::Body,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};

use super::auth::User;
use crate::page_assets::{assemble, read};

pub(super) struct Page {
    html: String,
    login: String,
    profile: String,
    logout_path: String,
    site_key: String,
}

impl Page {
    pub(super) fn load(dir: &Path, logout_path: &str, site_key: &str) -> io::Result<Self> {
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
            logout_path: escape(if logout_path.is_empty() {
                "/auth/logout"
            } else {
                logout_path
            }),
            site_key: escape(site_key),
        })
    }

    pub(super) fn render(&self, user: Option<&User>) -> Option<Response<Body>> {
        let content = if let Some(user) = user {
            let name = escape(&user.username);
            let initial = user
                .username
                .chars()
                .next()
                .map_or_else(|| "U".into(), |letter| letter.to_uppercase().to_string());
            let avatar = if !user.avatar_url.is_empty() {
                format!(
                    r#"<img class="profile-avatar" src="{}" alt="{name}">"#,
                    escape(&user.avatar_url)
                )
            } else {
                format!(r#"<div class="profile-avatar">{}</div>"#, escape(&initial))
            };
            replace_many(
                &self.profile,
                &[
                    ("__AVATAR__", &avatar),
                    ("__USERNAME__", &name),
                    ("__LOGOUT_PATH__", &self.logout_path),
                ],
            )
        } else {
            self.login.clone()
        };
        let html = self.html.replace("__LOGIN_CONTENT__", &content);
        let mut html = html.replace("__TURNSTILE_SITE_KEY__", &self.site_key);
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

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
}

fn replace_many(template: &str, replacements: &[(&str, &str)]) -> String {
    let mut output = String::with_capacity(template.len());
    let mut remaining = template;
    while !remaining.is_empty() {
        let next = replacements
            .iter()
            .enumerate()
            .filter_map(|(index, (needle, _))| {
                remaining.find(needle).map(|position| (position, index))
            })
            .min_by_key(|(position, index)| (*position, *index));
        let Some((position, index)) = next else {
            output.push_str(remaining);
            break;
        };
        let (needle, value) = replacements[index];
        output.push_str(&remaining[..position]);
        output.push_str(value);
        remaining = &remaining[position + needle.len()..];
    }
    output
}

const LOGOUT_SCRIPT: &str = r#"<script>
(function () {
  var form = document.getElementById("logoutForm");
  if (!form) return;
  form.addEventListener("submit", function (event) {
    event.preventDefault();
    var button = form.querySelector("button");
    if (button) button.disabled = true;
    fetch(form.action, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Accept": "application/json" }
    }).finally(function () {
      window.location.replace("/");
    });
  });
})();
</script>
</body>"#;
