use std::io::IsTerminal;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use indicatif::{ProgressBar, ProgressStyle};

use iploc::cli::{Cli, OutputFormat};
use iploc::error::IplocError;
use iploc::render::render_report;
use iploc::{format_provider_list, run_iploc};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    if cli.list_providers {
        print!("{}", format_provider_list());
        return ExitCode::SUCCESS;
    }

    let format = cli.output_format();
    let stdout_tty = std::io::stdout().is_terminal();
    let stderr_tty = std::io::stderr().is_terminal();
    let no_color = cli.no_color || std::env::var_os("NO_COLOR").is_some();
    let use_color =
        stdout_tty && !no_color && !matches!(format, OutputFormat::Json | OutputFormat::IpOnly);

    let spinner = if stderr_tty && format == OutputFormat::Human {
        let pb = ProgressBar::new_spinner();
        let style = ProgressStyle::with_template("{spinner:.cyan} {msg}")
            .unwrap_or_else(|_| ProgressStyle::default_spinner());
        pb.set_style(style);
        pb.enable_steady_tick(Duration::from_millis(80));
        pb.set_message("Starting...");
        Some(pb)
    } else {
        None
    };

    let outcome = run_iploc(&cli, |msg| {
        if let Some(pb) = &spinner {
            pb.set_message(msg.to_string());
        }
    })
    .await;

    if let Some(pb) = &spinner {
        pb.finish_and_clear();
    }

    match outcome {
        Ok((report, all_public_failed)) => {
            let output = render_report(&report, format, cli.verbose, use_color);
            print!("{output}");
            if all_public_failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(err) => {
            let code = err.exit_code() as u8;
            match err {
                IplocError::Usage(msg) => eprintln!("error: {msg}"),
                IplocError::Runtime(msg) => eprintln!("error: {msg}"),
            }
            ExitCode::from(code)
        }
    }
}
