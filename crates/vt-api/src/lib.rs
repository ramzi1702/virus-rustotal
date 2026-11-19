//! `vt-api` exposé en bibliothèque, pour que `main.rs` et les tests
//! d'intégration (`tests/api.rs`) construisent exactement le même `Router`.

pub mod api_types;
pub mod app;
pub mod auth;
pub mod config;
pub mod cors;
pub mod db;
pub mod error;
pub mod openapi;
pub mod routes;
pub mod security;
pub mod state;
#[cfg(test)]
mod tests;
pub mod url_check;
