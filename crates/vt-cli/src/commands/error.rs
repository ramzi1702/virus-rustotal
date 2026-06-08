#[derive(Debug)]
#[allow(dead_code)]
pub enum InputDiscoveryError {
    PathIsNotFile(),
    DirectoryDoesNotExist(),
    InvalidExtension(),
}
