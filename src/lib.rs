#![deny(unsafe_code)]
#[cfg(not(target_os = "macos"))]
compile_error!("E1 pilot is macOS only");

mod auth;
mod host;
mod ipc;
#[allow(unsafe_code)]
mod platform;

pub fn run(directory: &std::path::Path) -> std::io::Result<()> {
    host::run(directory)
}
