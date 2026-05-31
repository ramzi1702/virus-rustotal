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
