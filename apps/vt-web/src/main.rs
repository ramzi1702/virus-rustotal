//! WebAssembly Web client interface.
//!
//! Provides the entry point for starting the Leptos WebAssembly client app,
//! loading error handlers, and initializing router states.

mod api;
mod app;
mod components;
mod pages;

fn main() {
    console_error_panic_hook::set_once();
}
