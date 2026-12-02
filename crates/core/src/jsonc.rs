use std::io::Read;

use anyhow::{Context, Result};
use json_comments::StripComments;
use serde::de::DeserializeOwned;

/// Parse JSON with `//` / `/* */` comments and trailing commas (JSONC) into a typed value.
pub fn parse_jsonc<T: DeserializeOwned>(input: &str) -> Result<T> {
    let mut no_comments = String::with_capacity(input.len());
    StripComments::new(input.as_bytes())
        .read_to_string(&mut no_comments)
        .context("failed to strip JSONC comments")?;
    let cleaned = strip_trailing_commas(&no_comments);
    serde_json::from_str(&cleaned).context("failed to parse JSONC")
}

/// Strip comments and trailing commas from JSONC and return a `serde_json::Value`.
pub fn parse_jsonc_value(input: &str) -> Result<serde_json::Value> {
    parse_jsonc(input)
}

fn strip_trailing_commas(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut in_string = false;
    let mut escaped = false;

    for (idx, ch) in input.char_indices() {
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }

        if ch == '"' {
            in_string = true;
            out.push(ch);
            continue;
        }

        if ch == ',' {
            let mut look = idx + 1;
            while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                look += 1;
            }
            if look < bytes.len() && (bytes[look] == b'}' || bytes[look] == b']') {
                // Skip trailing comma while preserving surrounding whitespace/newlines
                continue;
            }
        }

        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Deserialize, PartialEq)]
    struct Sample {
        name: String,
        count: u32,
    }

    #[test]
    fn parses_line_and_block_comments() {
        let raw = r#"
        {
            // line comment
            "name": "berth", /* inline block */
            /*
             * multi-line comment
             */
            "count": 42
        }
        "#;
        let parsed: Sample = parse_jsonc(raw).unwrap();
        assert_eq!(
            parsed,
            Sample {
                name: "berth".into(),
                count: 42
            }
        );
    }

    #[test]
    fn preserves_url_slashes_inside_strings() {
        let raw = r#"{ "name": "https://example.org/schema.json", "count": 1 }"#;
        let parsed: Sample = parse_jsonc(raw).unwrap();
        assert_eq!(parsed.name, "https://example.org/schema.json");
    }

    #[test]
    fn supports_trailing_commas_and_preserves_commas_in_strings() {
        let raw = r#"
        {
            "name": "a, b, ] }",
            "items": [1, 2, /* comment */ ],
            "count": 7, // trailing comma before closing brace
        }
        "#;
        let val = parse_jsonc_value(raw).unwrap();
        assert_eq!(val["name"], "a, b, ] }");
        assert_eq!(val["items"].as_array().unwrap().len(), 2);
        assert_eq!(val["count"], 7);
    }
}
