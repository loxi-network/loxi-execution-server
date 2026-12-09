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
mod inventory;
#[cfg(test)]
#[path = "../tests/support/inventory.rs"]
mod inventory_test_support;
mod ipc;
#[allow(dead_code)]
mod observation;
#[allow(dead_code, unsafe_code)]
mod observation_native;
#[allow(unsafe_code)]
mod platform;

pub fn run(directory: &std::path::Path) -> std::io::Result<()> {
    host::run(directory)
}
