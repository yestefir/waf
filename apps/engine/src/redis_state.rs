use std::{
    error::Error as StdError,
    fmt,
    future::Future,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use crate::module::CallContext;
use redis::{
    Cmd, FromRedisValue, Script, ScriptInvocation,
    aio::{ConnectionManager, ConnectionManagerConfig},
};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

mod connection;
use connection::*;
mod adaptive;
mod command;
mod keys;
mod options;
use options::*;

const MIN_TTL: Duration = Duration::from_millis(1);
const MAX_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const MAX_VALUE_BYTES: usize = 256 * 1024;

const INCREMENT: &str = "
    redis.call('INCRBY', KEYS[1], ARGV[1])
    if redis.call('PTTL', KEYS[1]) < 0 then
        redis.call('PEXPIRE', KEYS[1], ARGV[2])
    end
    return redis.call('GET', KEYS[1])
";

const COMPARE_SET: &str = "
    local current = redis.call('GET', KEYS[1])
    if ARGV[1] == 'missing' then
        if current then return 0 end
    elseif not current or current ~= ARGV[2] then
        return 0
    end
    redis.call('SET', KEYS[1], ARGV[3], 'PX', ARGV[4])
    return 1
";

const ADAPTIVE_WINDOW: &str = include_str!("adaptive_window.lua");
const ADAPTIVE_EVALUATE: &str = include_str!("adaptive_evaluate.lua");

#[derive(Debug)]
pub enum Error {
    Invalid(&'static str),
    Busy,
    Timeout,
    Closed,
    ContextCancelled,
    Redis(redis::RedisError),
}

#[derive(Clone)]
pub struct Store {
    state: Arc<State>,
}

struct State {
    connections: Arc<Vec<Arc<ConnectionSlot>>>,
    available: Arc<Notify>,
    dial_permits: Arc<Semaphore>,
    client: redis::Client,
    connection_options: ConnectionManagerConfig,
    pool_timeout: Duration,
    pool_fifo: bool,
    max_idle_conns: Option<usize>,
    idle_timeout: Option<Duration>,
    min_idle_conns: usize,
    max_lifetime: Option<Duration>,
    max_lifetime_jitter: Duration,
    client_name: Option<String>,
    namespace: String,
    deadline: Option<Duration>,
    max_retries: usize,
    min_retry_delay: Duration,
    max_retry_delay: Duration,
    closed: AtomicBool,
    increment: Script,
    compare_set: Script,
    rate_limit: Script,
    quota: Script,
    adaptive_window: Script,
    adaptive_evaluate: Script,
}

struct ConnectionSlot {
    connection: Mutex<Option<ConnectionManager>>,
    permit: Arc<Semaphore>,
    last_used: Mutex<Instant>,
    expires_at: Mutex<Option<Instant>>,
    connected: AtomicBool,
}

struct ConnectionLease {
    slot: Arc<ConnectionSlot>,
    permit: Option<OwnedSemaphorePermit>,
    dial_permit: Option<OwnedSemaphorePermit>,
    connections: Arc<Vec<Arc<ConnectionSlot>>>,
    available: Arc<Notify>,
    max_idle_conns: Option<usize>,
}

impl Store {}

#[cfg(test)]
mod tests;
