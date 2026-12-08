//! Aligned text tables for the main crate.
//!
//! A table is a header and zero or more rows. Each column is as wide as
//! its header or its widest value. Columns are separated by two spaces.
//! The last column is right-aligned, so numeric values line up. Other
//! columns are left-aligned.

/// The bytes in one GiB for display conversion.
const GIB_BYTES: f64 = 1_073_741_824.0;
/// The bytes in one MiB for display conversion.
const MIB_BYTES: f64 = 1_048_576.0;
/// The bytes in one KiB for display conversion.
const KIB_BYTES: f64 = 1_024.0;

/// Format one table as lines.
///
/// The first line is the header. Each next line is one row. A row can
/// have fewer values than the header. A value past the header width
/// keeps the row longer than the header.
pub(crate) fn format(headers: &[&str], rows: &[Vec<String>]) -> Vec<String> {
    let mut widths: Vec<usize> = headers.iter().map(|header| header.len()).collect();
    for row in rows {
        for (index, value) in row.iter().enumerate() {
            if let Some(width) = widths.get_mut(index) {
                *width = (*width).max(value.len());
            }
        }
    }

    let header = headers
        .iter()
        .map(|text| (*text).to_owned())
        .collect::<Vec<_>>();
    let mut lines = Vec::with_capacity(rows.len() + 1);
    lines.push(format_row(&header, &widths));
    for row in rows {
        lines.push(format_row(row, &widths));
    }
    lines
}

/// Format one row with the column widths.
fn format_row(values: &[String], widths: &[usize]) -> String {
    let last = values.len().saturating_sub(1);
    let mut line = String::new();
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            line.push_str("  ");
        }
        let width = widths.get(index).copied().unwrap_or(0);
        if index == last {
            line.push_str(&format!("{value:>width$}"));
        } else {
            line.push_str(&format!("{value:<width$}"));
        }
    }
    line.trim_end().to_owned()
}

/// Format a byte count in human units.
///
/// Counts under one KiB stay exact. Larger counts use two decimals.
pub(crate) fn human_bytes(bytes: u64) -> String {
    let value = bytes as f64;
    if bytes >= 1_073_741_824 {
        format!("{:.2}GiB", value / GIB_BYTES)
    } else if bytes >= 1_048_576 {
        format!("{:.2}MiB", value / MIB_BYTES)
    } else if bytes >= 1_024 {
        format!("{:.2}KiB", value / KIB_BYTES)
    } else {
        format!("{bytes}B")
    }
}

#[cfg(test)]
mod tests {
    use super::{format, human_bytes};

    #[test]
    fn columns_follow_the_widest_value() {
        let rows = vec![
            vec!["one".to_owned(), "1".to_owned(), "10B".to_owned()],
            vec!["three".to_owned(), "22".to_owned(), "1.00KiB".to_owned()],
        ];

        let lines = format(&["NAME", "COUNT", "SIZE"], &rows);

        assert_eq!(lines.len(), 3, "one header and two rows: {lines:?}");
        assert!(lines[0].starts_with("NAME"), "header: {}", lines[0]);
        assert!(
            lines[1].starts_with("one "),
            "a short name takes the column width: {}",
            lines[1]
        );
        assert!(
            lines[2].ends_with("1.00KiB"),
            "the last column ends the row: {}",
            lines[2]
        );
    }

    #[test]
    fn the_last_column_is_right_aligned() {
        let rows = vec![
            vec!["a".to_owned(), "1".to_owned()],
            vec!["b".to_owned(), "1000".to_owned()],
        ];

        let lines = format(&["NAME", "SIZE"], &rows);

        assert_eq!(lines.len(), 3, "lines: {lines:?}");
        assert!(
            lines[1].ends_with("   1"),
            "the short number is padded on the left: {}",
            lines[1]
        );
        assert_eq!(
            lines[1].len(),
            lines[2].len(),
            "both numbers end in one column: {lines:?}"
        );
    }

    #[test]
    fn human_bytes_picks_one_unit() {
        assert_eq!(human_bytes(0), "0B");
        assert_eq!(human_bytes(1023), "1023B");
        assert_eq!(human_bytes(1024), "1.00KiB");
        assert_eq!(human_bytes(1536), "1.50KiB");
        assert_eq!(human_bytes(1024 * 1024), "1.00MiB");
        assert_eq!(human_bytes(1024 * 1024 * 1024), "1.00GiB");
    }
}
