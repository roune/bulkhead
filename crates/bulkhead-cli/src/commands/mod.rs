//! Governance and analysis subcommands (`policy`, `audit`, `report`,
//! `compare`, `rollout-readiness`) defined in RFC-006 §7.1.

pub mod audit;
pub mod compare;
pub mod policy;
pub mod readiness;
pub mod report;

/// Parses a human-readable relative duration such as `7d`, `24h`, `30m`, or
/// `60s` into milliseconds.
pub fn parse_duration_ms(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 {
        return Err(format!(
            "invalid duration '{raw}': expected <number><s|m|h|d> (e.g., 7d, 24h)"
        ));
    }
    let (num_str, unit) = trimmed.split_at(trimmed.len() - 1);
    let value: u64 = num_str.parse().map_err(|_| {
        format!("invalid duration '{raw}': '{num_str}' is not a non-negative integer")
    })?;
    if value == 0 {
        return Err(format!("invalid duration '{raw}': duration must be > 0"));
    }
    let mult_ms: u64 = match unit {
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => {
            return Err(format!(
                "invalid duration unit '{unit}' in '{raw}': expected s, m, h, or d"
            ));
        }
    };
    value
        .checked_mul(mult_ms)
        .ok_or_else(|| format!("duration '{raw}' overflows"))
}
