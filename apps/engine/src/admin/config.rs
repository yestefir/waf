//! Editing the site settings: drafts, publishing and history.

use super::*;
use crate::{
    config::Site,
    managed::{Failure, Manager},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SitesBody {
    sites: Vec<Site>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishBody {
    #[serde(default)]
    note: String,
    /// The published revision the editor saw. Publishing is refused if it moved.
    base_revision: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RollbackBody {
    revision: u64,
}

fn manager(state: &AdminState) -> Result<Arc<Manager>, Response> {
    state.managed.clone().ok_or_else(|| {
        api_error(
            StatusCode::NOT_IMPLEMENTED,
            "site settings cannot be edited in this deployment",
        )
    })
}

fn failure(failure: Failure) -> Response {
    let status = StatusCode::from_u16(failure.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (
        status,
        private_json(serde_json::json!({"error": failure.message})),
    )
        .into_response()
}

fn answer<T: serde::Serialize>(result: Result<T, Failure>) -> Response {
    match result {
        Ok(value) => private_json(value),
        Err(error) => failure(error),
    }
}

async fn body<T: serde::de::DeserializeOwned>(
    state: &AdminState,
    request: Request,
) -> Result<T, Response> {
    let invalid = || api_error(StatusCode::BAD_REQUEST, "invalid request body");
    let bytes = bounded_body(request, 1024 * 1024, state.request_body_timeout)
        .await
        .map_err(|()| invalid())?;
    serde_json::from_slice(&bytes).map_err(|error| {
        (
            StatusCode::BAD_REQUEST,
            private_json(serde_json::json!({"error": format!("invalid request body: {error}")})),
        )
            .into_response()
    })
}

pub(super) async fn get_config(State(state): State<AdminState>) -> Response {
    match manager(&state) {
        Ok(manager) => answer(manager.view()),
        Err(response) => response,
    }
}

pub(super) async fn get_tls_status(State(state): State<AdminState>) -> Response {
    private_json(state.site_tls.status()).into_response()
}

pub(super) async fn get_revisions(State(state): State<AdminState>) -> Response {
    match manager(&state) {
        Ok(manager) => answer(manager.revisions()),
        Err(response) => response,
    }
}

pub(super) async fn get_revision(
    State(state): State<AdminState>,
    RawQuery(query): RawQuery,
) -> Response {
    let manager = match manager(&state) {
        Ok(manager) => manager,
        Err(response) => return response,
    };
    let revision = query
        .as_deref()
        .and_then(|query| {
            url::form_urlencoded::parse(query.as_bytes())
                .find(|(key, _)| key == "revision")
                .and_then(|(_, value)| value.parse::<u64>().ok())
        })
        .filter(|revision| *revision > 0);
    match revision {
        Some(revision) => answer(manager.revision(revision)),
        None => api_error(StatusCode::BAD_REQUEST, "revision is required"),
    }
}

pub(super) async fn check_config(State(state): State<AdminState>, request: Request) -> Response {
    let manager = match manager(&state) {
        Ok(manager) => manager,
        Err(response) => return response,
    };
    match body::<SitesBody>(&state, request).await {
        Ok(update) => answer(
            manager
                .validate(update.sites)
                .map(|changes| serde_json::json!({"valid": true, "changes": changes})),
        ),
        Err(response) => response,
    }
}

pub(super) async fn put_draft(State(state): State<AdminState>, request: Request) -> Response {
    let manager = match manager(&state) {
        Ok(manager) => manager,
        Err(response) => return response,
    };
    match body::<SitesBody>(&state, request).await {
        Ok(update) => answer(manager.save_draft(update.sites).await),
        Err(response) => response,
    }
}

pub(super) async fn delete_draft(State(state): State<AdminState>) -> Response {
    match manager(&state) {
        Ok(manager) => answer(manager.discard_draft().await),
        Err(response) => response,
    }
}

pub(super) async fn publish_draft(State(state): State<AdminState>, request: Request) -> Response {
    let manager = match manager(&state) {
        Ok(manager) => manager,
        Err(response) => return response,
    };
    match body::<PublishBody>(&state, request).await {
        Ok(update) => answer(
            manager
                .publish(
                    update.note.chars().take(200).collect(),
                    update.base_revision,
                )
                .await,
        ),
        Err(response) => response,
    }
}

pub(super) async fn rollback(State(state): State<AdminState>, request: Request) -> Response {
    let manager = match manager(&state) {
        Ok(manager) => manager,
        Err(response) => return response,
    };
    match body::<RollbackBody>(&state, request).await {
        Ok(update) => answer(manager.rollback(update.revision).await),
        Err(response) => response,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PageBody {
    path: String,
    content: String,
}

fn query_value(query: Option<&str>, name: &str) -> Option<String> {
    url::form_urlencoded::parse(query?.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

pub(super) async fn get_pages(State(state): State<AdminState>) -> Response {
    match manager(&state) {
        Ok(manager) => answer(manager.pages()),
        Err(response) => response,
    }
}

pub(super) async fn get_page(
    State(state): State<AdminState>,
    RawQuery(query): RawQuery,
) -> Response {
    let manager = match manager(&state) {
        Ok(manager) => manager,
        Err(response) => return response,
    };
    let Some(path) = query_value(query.as_deref(), "path") else {
        return api_error(StatusCode::BAD_REQUEST, "path is required");
    };
    let source = query_value(query.as_deref(), "source");
    if let Some(source) = &source
        && !matches!(source.as_str(), "published" | "builtin")
    {
        return api_error(StatusCode::BAD_REQUEST, "source is published or builtin");
    }
    answer(manager.page(&path, source.as_deref()))
}

pub(super) async fn put_page(State(state): State<AdminState>, request: Request) -> Response {
    let manager = match manager(&state) {
        Ok(manager) => manager,
        Err(response) => return response,
    };
    match body::<PageBody>(&state, request).await {
        Ok(update) => answer(manager.save_page(&update.path, update.content).await),
        Err(response) => response,
    }
}

pub(super) async fn delete_page(
    State(state): State<AdminState>,
    RawQuery(query): RawQuery,
) -> Response {
    let manager = match manager(&state) {
        Ok(manager) => manager,
        Err(response) => return response,
    };
    match query_value(query.as_deref(), "path") {
        Some(path) => answer(manager.remove_page(&path).await),
        None => api_error(StatusCode::BAD_REQUEST, "path is required"),
    }
}
