use std::io;

use axum::{
    body::Body,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};

use super::auth::User;
use crate::page_assets::{self, Assets};
use crate::page_template::{self, Template};

pub(super) const BUILTIN: page_assets::Builtin = &[
    (
        "index.html",
        include_str!("../../pages/maintenance/index.html"),
    ),
    (
        "src/styles.css",
        include_str!("../../pages/maintenance/src/styles.css"),
    ),
];
/// Files a maintenance page directory may add to the built-in ones.
pub(super) const OPTIONAL_FILES: &[&str] = &[
    "vars.json",
    "src/runtime.js",
    "src/api.js",
    "src/app.js",
];

/// A maintenance page: a Liquid template, the free-form `vars` that come with
/// it, and the account settings it may print.
pub(super) struct Page {
    template: Template,
    vars: liquid::Object,
    logout_path: String,
    site_key: String,
}

impl Page {
    pub(super) fn load(assets: &Assets, logout_path: &str, site_key: &str) -> io::Result<Self> {
        let source = assets.assemble(&["src/runtime.js", "src/api.js", "src/app.js"])?;
        if source.len() > 512 * 1024 {
            return Err(io::Error::other("maintenance page exceeds 512 KiB"));
        }
        let page = Self {
            template: Template::parse(&source).map_err(io::Error::other)?,
            vars: page_template::vars(assets).map_err(io::Error::other)?,
            logout_path: if logout_path.is_empty() {
                "/auth/logout".into()
            } else {
                logout_path.into()
            },
            site_key: site_key.into(),
        };
        // Both views must render, so a mistake shows at load and not to a visitor.
        let visitor = User {
            username: "probe".into(),
            avatar_url: String::new(),
        };
        for user in [None, Some(&visitor)] {
            page.html("probe", "probe.test", user)
                .map_err(io::Error::other)?;
        }
        Ok(page)
    }

    fn html(&self, site: &str, host: &str, user: Option<&User>) -> Result<String, String> {
        let mut globals = liquid::object!({
            "site": {"name": site, "host": page_template::safe_host(host)},
            "logout_path": page_template::escape(&self.logout_path),
            "turnstile_site_key": page_template::escape(&self.site_key),
            "vars": self.vars.clone(),
        });
        if let Some(user) = user {
            let name = page_template::escape(&user.username);
            let initial = user
                .username
                .chars()
                .next()
                .map_or_else(|| "U".into(), |letter| letter.to_uppercase().to_string());
            globals.insert(
                "user".into(),
                liquid::model::Value::Object(liquid::object!({
                    "name": name,
                    "initial": page_template::escape(&initial),
                    "avatar_url": page_template::escape(&user.avatar_url),
                })),
            );
        }
        self.template.render(&globals)
    }

    pub(super) fn render(&self, site: &str, host: &str, user: Option<&User>) -> Response<Body> {
        let Ok(mut html) = self.html(site, host, user) else {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::CACHE_CONTROL, "no-store")],
                "maintenance page unavailable",
            )
                .into_response();
        };
        // A page with a logout form gets the signed-in behavior: no status
        // polling, and the form signs out without leaving the page.
        if user.is_some() && html.contains("id=\"logoutForm\"") {
            if let Some(start) = html.find("<script>\n")
                && let Some(end) = html[start..].find("</script>")
            {
                html.replace_range(start..start + end + "</script>".len(), "");
            }
            html = html.replacen("</body>", LOGOUT_SCRIPT, 1);
        }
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
            .into_response()
    }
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
