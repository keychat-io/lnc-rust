#[cfg(unix)]
mod runner;

#[cfg(unix)]
fn main() {
    runner::run();
}

#[cfg(not(unix))]
fn main() {
    eprintln!("The regtest probe requires a Unix host.");
    std::process::exit(2);
}
