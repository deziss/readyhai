//! REST API, agent studio endpoints, background workers, and quality gate servers.

pub mod agent_api;
pub mod auth;
pub mod badges;
pub mod eval_api;
pub mod exploits_api;
pub mod fleet;
pub mod guards;
pub mod hub;
pub mod hub_api;
pub mod network_api;
pub mod queue;
pub mod rbac;
pub mod router;
pub mod scans;
pub mod section_api;
mod settings_api;
mod toolbox_api;
pub mod types;
pub mod vulns_api;
pub mod worker;

#[cfg(test)]
mod queue_tests;
#[cfg(test)]
mod tests;

// Re-export public symbols so existing callers (main.rs, mcp.rs) experience zero breaking changes
#[allow(unused_imports)]
pub use self::agent_api::*;
#[allow(unused_imports)]
pub use self::auth::*;
#[allow(unused_imports)]
pub use self::badges::*;
#[allow(unused_imports)]
pub use self::eval_api::*;
#[allow(unused_imports)]
pub use self::exploits_api::*;
#[allow(unused_imports)]
pub use self::fleet::*;
#[allow(unused_imports)]
pub use self::guards::*;
#[allow(unused_imports)]
pub use self::network_api::*;
#[allow(unused_imports)]
pub use self::rbac::*;
pub use self::router::*;
#[allow(unused_imports)]
pub use self::scans::*;
#[allow(unused_imports)]
pub use self::types::*;
#[allow(unused_imports)]
pub use self::vulns_api::*;
#[allow(unused_imports)]
pub use self::worker::*;
