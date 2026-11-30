use crate::cli::OutputFormat;
use crate::model::IplocReport;

pub mod human;
pub mod json;
pub mod short;

pub fn render_report(
    report: &IplocReport,
    format: OutputFormat,
    verbose: bool,
    use_color: bool,
) -> String {
    match format {
        OutputFormat::Human => human::render(report, verbose, use_color),
        OutputFormat::Short => short::render(report, use_color),
        OutputFormat::Json => json::render(report),
        OutputFormat::IpOnly => render_ip_only(report),
    }
}

fn render_ip_only(report: &IplocReport) -> String {
    let mut lines = Vec::new();
    for res in &report.results {
        lines.push(res.ip.to_string());
    }
    if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    }
}
