#![forbid(unsafe_code)]
fn main() {
    let mut args = std::env::args_os().skip(1);
    let result = match (args.next(), args.next()) {
        (Some(dir), None) => loxi_execution_server::run(std::path::Path::new(&dir)),
        _ => Err(std::io::ErrorKind::InvalidInput.into()),
    };
    if result.is_err() {
        // Never print peer-controlled data, paths, tokens or raw I/O errors.
        eprintln!("execution server refused or failed");
        std::process::exit(1);
    }
}
