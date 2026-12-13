//! Prints generated passwords, one per line, for `scripts/site_compat.py`.
//!
//! ```text
//! cargo run --example site_compat_gen -- [COUNT] [LENGTH] [SYMBOLS] [MIN_BITS]
//! ```
//!
//! `SYMBOLS` is `default`, `none`, or the exact set of symbols to use.
//! Omitted arguments keep the crate defaults.

use std::io::{self, BufWriter, Write};
use std::process::ExitCode;

use totem_sigil::Password;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("site_compat_gen: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let count: usize = args.first().map_or(Ok(1000), |s| s.parse())?;

    let mut builder = Password::builder();
    if let Some(length) = args.get(1) {
        builder.length(length.parse()?);
    }
    match args.get(2).map(String::as_str) {
        None | Some("default") => {}
        Some("none") => {
            builder.symbols(false);
        }
        Some(symbols) => {
            builder.custom_symbols(symbols);
        }
    }
    if let Some(bits) = args.get(3) {
        builder.minimum_entropy_bits(bits.parse()?);
    }

    let policy = builder.build()?;
    eprintln!("entropy: {:.1} bits", policy.entropy_bits());

    let mut out = BufWriter::new(io::stdout().lock());
    for _ in 0..count {
        writeln!(out, "{}", policy.generate()?.expose())?;
    }
    out.flush()?;
    Ok(())
}
