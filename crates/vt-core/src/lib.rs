pub mod analysis;
pub mod error;
pub mod fuzzy;
pub mod hashing;
pub mod metadata;
pub mod models;
pub mod yara_scan;

pub fn core_name() -> &'static str {
    "vt-core"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_works() {
        let result = core_name();
        assert_eq!(result, "vt-core");
    }
}
