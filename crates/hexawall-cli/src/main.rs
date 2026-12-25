//! Command line interface.
//!
//! Exit codes: 0 no threats, 1 threats or suspicious files found,
//! 2 error or incomplete scan.

mod output;
mod text;

use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;

use clap::{Args, Parser, Subcommand};
use hexawall_core::{Verdict, escape_untrusted};
use hexawall_quarantine::{Error, Finding, ItemId, Vault};
use hexawall_scanner::{ScanEvent, ScanOptions, ScanSummary, installed_worker, resolve_root};

use output::{JsonReport, Printer};
use text::Language;

/// The release name, kept in one file for the program and the release tag.
pub const VERSION: &str = include_str!("../../../VERSION").trim_ascii();

#[derive(Parser)]
#[command(
    name = "hexawall",
    version = VERSION,
    about = "HexaWall malware scanner",
    after_help = "Exit codes: 0 no threats, 1 threats or suspicious files found, 2 error or incomplete scan"
)]
struct Cli {
    /// Language of the results
    #[arg(long, global = true, value_enum, default_value_t = Language::En)]
    lang: Language,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan files and folders
    Scan(ScanArgs),
    /// Show, restore, or delete files in quarantine
    #[command(subcommand)]
    Quarantine(QuarantineCommand),
}

#[derive(Subcommand)]
enum QuarantineCommand {
    /// Show the files in quarantine
    List,
    /// Put a file back
    Restore {
        /// Number shown by `list`
        id: ItemId,
        /// Folder to use instead of the original one
        #[arg(long, value_name = "FOLDER")]
        to: Option<PathBuf>,
    },
    /// Delete files for good
    Delete {
        /// Numbers shown by `list`
        #[arg(required = true)]
        ids: Vec<ItemId>,
    },
}

#[derive(Args)]
struct ScanArgs {
    /// Files or folders to scan
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    /// Print one JSON document instead of text
    #[arg(long)]
    json: bool,
    /// Also list files that could not be checked
    #[arg(short, long)]
    verbose: bool,
    /// Skip a file or folder; can be repeated
    #[arg(long, value_name = "PATH")]
    exclude: Vec<PathBuf>,
    /// Move malicious files to quarantine; suspicious ones are only reported
    #[arg(long)]
    quarantine: bool,
    /// Number of files scanned at the same time
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..=32))]
    jobs: Option<u8>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let args = match cli.command {
        Command::Scan(args) => args,
        Command::Quarantine(command) => return run_quarantine(&command, cli.lang),
    };
    match run_scan(&args, cli.lang) {
        Ok(summary) if summary.malicious + summary.suspicious > 0 => ExitCode::from(1),
        Ok(summary) if summary.is_complete() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::from(2),
        Err(e) => {
            eprintln!("hexawall: {e}");
            ExitCode::from(2)
        }
    }
}

fn run_scan(
    args: &ScanArgs,
    language: Language,
) -> Result<ScanSummary, Box<dyn std::error::Error>> {
    let mut options = ScanOptions::new(installed_worker()?, absolute(&args.paths)?);
    options.exclusions = absolute(&args.exclude)?;
    if let Some(jobs) = args.jobs {
        options.jobs = jobs.into();
    }

    let vault = args.quarantine.then(Vault::of_user).transpose()?;
    let move_away = |event: &ScanEvent| match (&vault, event) {
        (Some(vault), ScanEvent::File { path, report })
            if report.verdict() == Verdict::Malicious =>
        {
            Some(vault.quarantine(&Finding::new(path, report)))
        }
        _ => None,
    };

    let cancel = AtomicBool::new(false);
    if args.json {
        let mut report = JsonReport::default();
        let summary = hexawall_scanner::scan(&options, &cancel, |event| {
            report.add(event, move_away(event));
        })?;
        report.print(&summary)?;
        return Ok(summary);
    }

    let mut printer = Printer::new(language, args.verbose, io::stderr().is_terminal());
    let summary = hexawall_scanner::scan(&options, &cancel, |event| {
        printer.event(event);
        if let Some(result) = move_away(event) {
            printer.moved(&result);
        }
    })?;
    printer.finish(&summary);
    Ok(summary)
}

fn run_quarantine(command: &QuarantineCommand, language: Language) -> ExitCode {
    let result = Vault::of_user().and_then(|vault| match command {
        QuarantineCommand::List => vault.list().map(|list| output::quarantine(&list, language)),
        QuarantineCommand::Restore { id, to } => vault.restore(*id, to.as_deref()).map(|path| {
            let path = escape_untrusted(&path.to_string_lossy());
            output::print(&format!("{}: {path}", language.restored()));
        }),
        QuarantineCommand::Delete { ids } => ids.iter().try_for_each(|id| {
            vault.delete(*id)?;
            output::print(&format!("{}: {id}", language.deleted()));
            Ok::<_, Error>(())
        }),
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hexawall: {}", language.quarantine_error(&e));
            ExitCode::from(2)
        }
    }
}

fn absolute(paths: &[PathBuf]) -> io::Result<Vec<PathBuf>> {
    paths.iter().map(|p| resolve_root(p)).collect()
}

#[cfg(test)]
mod tests {
    use super::VERSION;

    #[test]
    fn release_name_matches_the_package_version() {
        let number = VERSION.rsplit('-').next().unwrap();
        assert_eq!(
            number,
            env!("CARGO_PKG_VERSION"),
            "update VERSION and Cargo.toml together"
        );
    }
}
