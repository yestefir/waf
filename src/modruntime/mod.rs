mod config;
mod discovery;
mod supervisor;

pub use config::{Config, ProcessConfig, parse_duration, parse_duration_allow_zero};
pub use discovery::{Spec, discover, order};
pub use supervisor::run;

pub type Error = Box<dyn std::error::Error + Send + Sync>;
type Result<T> = std::result::Result<T, Error>;
