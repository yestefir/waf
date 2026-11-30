use std::{error::Error, time::Duration};

use serde::Deserialize;
use serde_json::json;
use waf::{
    module::{CallContext, Client},
    redis_state,
};

type StorageError = Box<dyn Error + Send + Sync>;

#[derive(Clone)]
pub(super) enum Storage {
    Direct(redis_state::Store),
    Module(Client),
}

impl Storage {
    pub fn is_direct(&self) -> bool {
        matches!(self, Self::Direct(_))
    }

    pub async fn ready(&self, context: Option<&CallContext>) -> bool {
        match self {
            Self::Direct(store) => tokio::time::timeout(Duration::from_millis(500), store.ping())
                .await
                .is_ok_and(|result| result.is_ok()),
            Self::Module(client) => {
                #[derive(Deserialize)]
                struct Reply {
                    ready: bool,
                }
                let result = match context {
                    Some(context) => {
                        client
                            .call_with_context_timeout::<_, Reply>(
                                context,
                                "redis.status",
                                (),
                                Duration::from_millis(500),
                            )
                            .await
                    }
                    None => {
                        client
                            .call_with_timeout::<_, Reply>(
                                "redis.status",
                                (),
                                Duration::from_millis(500),
                            )
                            .await
                    }
                };
                result.is_ok_and(|reply| reply.ready)
            }
        }
    }

    pub async fn get(&self, key: &str) -> Result<Option<String>, StorageError> {
        match self {
            Self::Direct(store) => Ok(store.get(key).await?),
            Self::Module(client) => {
                #[derive(Deserialize)]
                struct Reply {
                    found: bool,
                    value: String,
                }
                let reply: Reply = client
                    .call_with_timeout("redis.get", json!({"key": key}), Duration::from_millis(500))
                    .await?;
                Ok(reply.found.then_some(reply.value))
            }
        }
    }

    pub async fn get_with_context(
        &self,
        context: &CallContext,
        key: &str,
    ) -> Result<Option<String>, StorageError> {
        match self {
            Self::Direct(store) => Ok(store.get(key).await?),
            Self::Module(client) => {
                #[derive(Deserialize)]
                struct Reply {
                    found: bool,
                    value: String,
                }
                let reply: Reply = client
                    .call_with_context_timeout(
                        context,
                        "redis.get",
                        json!({"key": key}),
                        Duration::from_millis(500),
                    )
                    .await?;
                Ok(reply.found.then_some(reply.value))
            }
        }
    }

    pub async fn get_for(
        &self,
        context: Option<&CallContext>,
        key: &str,
    ) -> Result<Option<String>, StorageError> {
        match context {
            Some(context) => self.get_with_context(context, key).await,
            None => self.get(key).await,
        }
    }

    pub async fn compare_and_swap(
        &self,
        key: &str,
        expected: Option<&str>,
        value: &str,
        ttl: Duration,
    ) -> Result<bool, StorageError> {
        match self {
            Self::Direct(store) => Ok(store.compare_and_swap(key, expected, value, ttl).await?),
            Self::Module(client) => {
                #[derive(Deserialize)]
                struct Reply {
                    updated: bool,
                }
                let reply: Reply = client.call_with_timeout("redis.compare-set", json!({
                    "key": key, "expected": expected, "value": value, "ttl_ms": ttl.as_millis() as u64,
                }), Duration::from_millis(500)).await?;
                Ok(reply.updated)
            }
        }
    }

    pub async fn compare_and_swap_with_context(
        &self,
        context: &CallContext,
        key: &str,
        expected: Option<&str>,
        value: &str,
        ttl: Duration,
    ) -> Result<bool, StorageError> {
        match self {
            Self::Direct(store) => Ok(store.compare_and_swap(key, expected, value, ttl).await?),
            Self::Module(client) => {
                #[derive(Deserialize)]
                struct Reply {
                    updated: bool,
                }
                let reply: Reply = client
                    .call_with_context_timeout(
                        context,
                        "redis.compare-set",
                        json!({
                            "key": key,
                            "expected": expected,
                            "value": value,
                            "ttl_ms": ttl.as_millis() as u64,
                        }),
                        Duration::from_millis(500),
                    )
                    .await?;
                Ok(reply.updated)
            }
        }
    }

    pub async fn compare_and_swap_for(
        &self,
        context: Option<&CallContext>,
        key: &str,
        expected: Option<&str>,
        value: &str,
        ttl: Duration,
    ) -> Result<bool, StorageError> {
        match context {
            Some(context) => {
                self.compare_and_swap_with_context(context, key, expected, value, ttl)
                    .await
            }
            None => self.compare_and_swap(key, expected, value, ttl).await,
        }
    }
}
