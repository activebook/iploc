use crate::model::IplocReport;

pub fn render(report: &IplocReport) -> String {
    serde_json::to_string_pretty(report)
        .map(|s| format!("{s}\n"))
        .unwrap_or_else(|_| "{\"schema_version\":1,\"results\":[]}\n".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_renderer_emits_valid_ansi_free_json() {
        let report = IplocReport {
            schema_version: 1,
            generated_at: "2026-11-30T22:15:00Z".to_string(),
            proxy: None,
            results: vec![],
            notes: vec![],
        };
        let out = render(&report);
        assert!(!out.contains('\x1b'));
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["schema_version"], 1);
    }
}
