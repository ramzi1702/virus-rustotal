//! Native Desktop client interface.
//!
//! Provides the entry point for starting the egui/eframe desktop client application,
//! coordinating async background scanner requests and drawing visual panels.

mod api_client;
mod app;
mod components;

fn main() {
    println!("Desktop linked with {}", vt_core::core_name());
    println!("{}", app::placeholder());
    println!("{}", api_client::placeholder());
}
