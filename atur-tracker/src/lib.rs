//! atur-tracker — request scan journal, browser companion ingest, optional MITM.

pub mod apps;
pub mod browser;
pub mod ca_trust;
pub mod color;
pub mod enrich;
pub mod event;
pub mod export;
pub mod filter;
pub mod fingerprint;
pub mod iface;
pub mod ingest;
pub mod mitm;
#[cfg(feature = "mitm")]
pub mod mitm_tunnel;
pub mod store;
pub mod view;

pub use color::decorate;
pub use event::{ColorHint, Enrichment, HeaderMapLite, Source, TrackEvent};
pub use export::{ExportFormat, export_session};
pub use filter::EventFilter;
pub use fingerprint::{
    IdentityProfile, builtin_profiles, pick as pick_identity, suggest as suggest_identities,
};
pub use ingest::{IngestHandle, start_ingest};
pub use store::{SessionStore, default_base_dir};
