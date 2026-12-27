// shell-warden — the one-shot decision binary (02-letter-verdict.md).
// Letter in on stdin, verdict out on stdout. Exit codes: 0 verdict; 1 usage
// failure; 2 config invalid; 3 typed precheck failure (stderr, empty stdout).

use shell_warden::checker;
use std::io::Read;
use std::io::Write;

fn main() {
    let code = run();
    std::process::exit(code);
}

fn run() -> i32 {
    // Explicit files assemble disjoint profiles, never last-file-wins.
    let mut config_paths = Vec::new();
    let mut validate_only = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--validate-config" => validate_only = true,
            "--config" => match args.next() {
                Some(p) => config_paths.push(p),
                None => {
                    eprintln!("--config requires a path");
                    return 1;
                }
            },
            "--help" | "-h" => {
                println!(
                    "Usage: shell-warden [--config FILE]...\n\
                     Read a letter from stdin and write a {protocol} envelope.\n\
                     A failed precheck exits 3 with a typed error on stderr and empty stdout.\n\n\
                     --config FILE  Repeat to assemble disjoint profiles in argument order.\n\
                                    No override precedence: conflicting profiles/executables fail.\n\
                                    Prechecks run in file order; duplicate IDs fail.\n\
                                    Defaults must match; shared redirect policies must be identical.\n\
                                    Limits use minima and cover the complete input set.\n\
                                    Paths must be absolute after {{env:NAME}} expansion.\n\
                                    Explicit files suppress the XDG/HOME default config path.\n\
                                    Any invalid file rejects the whole set (exit 2, empty stdout).\n\
                     --version      Print version.\n\
                     --validate-config Validate the complete --config set without reading a letter or running prechecks.\n\
                     --help, -h     Print help.",
                    protocol = checker::verdict::PROTOCOL,
                );
                return 0;
            }
            "--version" => {
                println!("shell-warden {}", env!("CARGO_PKG_VERSION"));
                return 0;
            }
            other => {
                eprintln!("unknown argument \"{other}\" — usage: shell-warden [--config FILE]...");
                return 1;
            }
        }
    }

    // config: strict, fail-closed (06 §6.1; invalid ⇒ 2, no stdout)
    let paths = if config_paths.is_empty() {
        match checker::config::default_config_path() {
            Some(p) => vec![p],
            None => {
                eprintln!("no config path: HOME/XDG_CONFIG_HOME unset");
                return 2;
            }
        }
    } else {
        match config_paths
            .iter()
            .map(|p| checker::config::expand_env(p))
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(paths) => paths,
            Err(e) => {
                eprintln!("{e}");
                return 2;
            }
        }
    };
    let config = match checker::config::load_paths(&paths) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    if validate_only {
        return 0;
    }

    // letter on stdin (02 §2.2); oversize/invalid ⇒ usage failure (exit 1)
    let mut buf = Vec::new();
    if let Err(e) = std::io::stdin()
        .take(checker::letter::MAX_LETTER_BYTES as u64 + 1)
        .read_to_end(&mut buf)
    {
        eprintln!("letter unreadable: {e}");
        return 1;
    }
    let letter = match checker::letter::Letter::from_bytes(&buf) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };

    if let Err(failure) = checker::precheck::run(config.pre_checks(), &letter) {
        match failure.to_wire() {
            Ok(bytes) if std::io::stderr().write_all(&bytes).is_ok() => {
                return checker::precheck::FAILURE_EXIT;
            }
            _ => return 1,
        }
    }

    // verdict out, exactly one JSON value then EOF (02 §2.7): the closed v3
    // envelope, self-validated per 08 §8.9 before any byte reaches stdout.
    // A serialization or validation failure is a checker anomaly — exit 1,
    // stdout stays empty (fail closed; the hook degrades via onCheckerError).
    let verdict = checker::pipeline::evaluate(&config, &letter);
    let envelope = checker::verdict::VerdictEnvelope::new(verdict);
    if let Err(e) = envelope.validate_against(&letter.invocation.id, letter.commands.len()) {
        eprintln!("{} self-validation failed: {e}", checker::verdict::PROTOCOL);
        return 1;
    }
    let out = match envelope.to_wire() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    if std::io::stdout().write_all(&out).is_err() {
        eprintln!("verdict write failed");
        return 1;
    }
    0
}
