mod commands;

fn main() {
    println!("CLI linked with {}", vt_core::core_name());
    println!("{}", commands::scan::placeholder());
}
