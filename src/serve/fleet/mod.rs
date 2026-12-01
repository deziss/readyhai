//! Fleet views: a per-target rollup (`GET /api/targets`) and verdict history per target
//! (`GET /api/targets/trends`). The frontend currently derives the first client-side from three
//! list endpoints; this exposes the same rollup — with the same normalisation and the same
//! "absent means null" rules — so any API consumer gets one call instead of three, and trends
//! (which the frontend cannot compute from capped lists) become possible at all.
//!
//! - [`model`]: store reads + the target rollup (no HTTP types)
//! - [`trends`]: verdict ranking + windowed history per target
//! - [`handlers`]: the two axum handlers

pub(crate) mod handlers;
mod model;
mod trends;

pub use handlers::{api_target_trends, api_targets};
