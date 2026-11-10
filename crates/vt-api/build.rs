// Sous Windows (MSVC), le thread principal n'a que 1 Mo de pile par défaut :
// en build debug, le démarrage (compilation des règles YARA-X) le fait déborder
// (STATUS_STACK_OVERFLOW). On passe la pile du binaire vt-api à 8 Mo.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/STACK:8388608");
    }
}
