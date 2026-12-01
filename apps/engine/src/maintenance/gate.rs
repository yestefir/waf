use super::*;

impl Maintenance {
    pub fn exempt(&self, method: &str, path: &str) -> bool {
        (method == "GET" && self.login_pages.matches_decoded_trimmed(path))
            || (matches!(method, "GET" | "HEAD") && self.static_paths.matches_decoded_trimmed(path))
            || (matches!(method, "POST" | "PUT") && self.auth_paths.matches_decoded_trimmed(path))
    }

    pub async fn gate(
        &self,
        site: &str,
        method: &Method,
        headers: &HeaderMap,
        version: u64,
    ) -> Option<Response<Body>> {
        let access = self.authorize(headers).await;
        if access.allowed {
            return None;
        }
        if *method == Method::GET
            && headers.get_all(header::ACCEPT).iter().any(|value| {
                value
                    .to_str()
                    .is_ok_and(|value| value.to_ascii_lowercase().contains("text/html"))
            })
        {
            let host = headers
                .get(header::HOST)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();
            return Some(self.render(site, host, access.user.as_ref()));
        }
        Some((StatusCode::SERVICE_UNAVAILABLE, [(header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({"error": "maintenance mode", "reason": "maintenance", "version": version}))).into_response())
    }

    pub(super) async fn authorize(&self, headers: &HeaderMap) -> Arc<auth::Access> {
        match &self.authorizer {
            Some(authorizer) => authorizer.authorize(headers).await,
            None => Arc::default(),
        }
    }

    pub(super) async fn authorize_with_context(
        &self,
        headers: &HeaderMap,
        context: &CallContext,
    ) -> Arc<auth::Access> {
        match &self.authorizer {
            Some(authorizer) => authorizer.authorize_with_context(headers, context).await,
            None => Arc::default(),
        }
    }

    /// Host pages come first, then the site's, then the global ones. The module
    /// does not know host names and passes an empty `host`.
    pub(super) fn render(
        &self,
        site: &str,
        host: &str,
        user: Option<&auth::User>,
    ) -> Response<Body> {
        let host = crate::config::normalize_host(host);
        self.host_pages
            .get(&host)
            .or_else(|| self.host_pages.get(&format!("@{site}")))
            .or_else(|| self.site_pages.get(site))
            .unwrap_or(&self.page)
            .render(site, &host, user)
    }
}
