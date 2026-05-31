mod api_client;
mod app;
mod components;

fn main() {
    println!("Desktop linked with {}", vt_core::core_name());
    println!("{}", app::placeholder());
    println!("{}", api_client::placeholder());
}
