//! Ostrich: selbst gehosteter DNS-Filter (DoH, DoT, Blocklisten, Cache, Verwaltungsoberfläche).

/// Version aus Cargo.toml (SemVer).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Kurzer Commit-Hash des Builds.
pub const COMMIT: &str = env!("OSTRICH_COMMIT");

pub mod acl;
pub mod acme;
pub mod admin;
pub mod api;
pub mod app;
pub mod auth;
pub mod avatar;
pub mod backup;
pub mod backupui;
pub mod cache;
pub mod catalog;
pub mod charts;
pub mod cloudflare;
pub mod config;
pub mod countries;
pub mod ctl;
pub mod devsetup;
pub mod dns53;
pub mod filter;
pub mod geo;
pub mod ident;
pub mod inspect;
pub mod jwt;
pub mod lists;
pub mod live;
pub mod logdb;
pub mod mapdata;
pub mod mapdata_fine;
pub mod net;
pub mod oidc;
pub mod profiles;
pub mod profui;
pub mod querylog;
pub mod resolver;
pub mod safesearch;
pub mod savings;
pub mod setup;
pub mod setuplink;
pub mod sqlite;
pub mod ssoui;
pub mod state;
pub mod stats;
pub mod sync;
pub mod sysinfo;
pub mod templates;
pub mod tls;
pub mod tz;
pub mod upstream;
pub mod users;
pub mod views;
pub mod watch;
pub mod worldmap;
