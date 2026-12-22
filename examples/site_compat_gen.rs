//! Prints generated passwords, one per line, for `scripts/site_compat.py`.
//!
//! ```text
//! cargo run --example site_compat_gen -- [COUNT] [LENGTH] [SYMBOLS] [MIN_BITS]
//! cargo run --example site_compat_gen -- typeable [COUNT] [GROUPS] [SEPARATOR] [UPPERCASE] [DIGITS] [MIN_BITS]
//! ```
//!
//! `SYMBOLS` is `default`, `none`, or the exact set of symbols to use.
//! `GROUPS` is `default` or a dash/comma-separated list such as `6-6-7-7`.
//! Omitted arguments keep the crate defaults.

use std::io::{self, BufWriter, Write};
use std::process::ExitCode;

use totem_sigil::{Password, TypeablePassword};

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
    if args.first().map(String::as_str) == Some("typeable") {
        run_typeable(&args[1..])
    } else {
        run_password(&args)
    }
}

fn run_password(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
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

fn run_typeable(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let count: usize = args.first().map_or(Ok(1000), |s| s.parse())?;

    let mut builder = TypeablePassword::builder();
    match args.get(1).map(String::as_str) {
        None | Some("") | Some("default") => {}
        Some(raw) => {
            let groups: Vec<usize> = raw
                .split(['-', ','])
                .map(|part| part.parse::<usize>())
                .collect::<Result<_, _>>()?;
            builder.groups(&groups);
        }
    }
    if let Some(sep) = args.get(2) {
        let mut chars = sep.chars();
        let ch = chars
            .next()
            .filter(|_| chars.next().is_none())
            .ok_or("separator must be a single character")?;
        builder.separator(ch);
    }
    if let Some(upper) = args.get(3) {
        builder.uppercase(upper.parse()?);
    }
    if let Some(digits) = args.get(4) {
        builder.digits(digits.parse()?);
    }
    if let Some(bits) = args.get(5) {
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
