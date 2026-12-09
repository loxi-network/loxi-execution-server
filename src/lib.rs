#![deny(unsafe_code)]
#[cfg(not(target_os = "macos"))]
compile_error!("E1 pilot is macOS only");

mod auth;
mod custody;
#[cfg(test)]
#[allow(unsafe_code)]
#[path = "../tests/support/custody.rs"]
mod custody_test_support;
mod host;
mod ipc;
#[allow(unsafe_code)]
mod platform;

pub fn run(directory: &std::path::Path) -> std::io::Result<()> {
    host::run(directory)
}
