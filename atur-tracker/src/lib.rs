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
pub use export::{export_session, ExportFormat};
pub use filter::EventFilter;
pub use fingerprint::{builtin_profiles, pick as pick_identity, suggest as suggest_identities, IdentityProfile};
pub use ingest::{start_ingest, IngestHandle};
pub use store::{default_base_dir, SessionStore};
