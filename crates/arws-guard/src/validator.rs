#![forbid(unsafe_code)]

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack.windows(needle_lower.len()).any(|w| {
        w.iter()
            .zip(needle_lower.iter())
            .all(|(&a, &b)| a.to_ascii_lowercase() == b)
    })
}

fn path_component_safe(path: &[u8]) -> bool {
    if path.is_empty() {
        return false;
    }
    if contains_ascii_ci(path, b"..")
        || contains_ascii_ci(path, b"%2e")
        || contains_ascii_ci(path, b"%2f")
        || contains_ascii_ci(path, b"%5c")
        || contains_ascii_ci(path, b"%00")
    {
        return false;
    }
    for &b in path {
        if b == b'\\' || b < 0x20 || b == 0x7F {
            return false;
        }
    }
    true
}

fn decode_percent_pass(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%' && i + 2 < input.len() {
            if let (Some(hi), Some(lo)) = (hex_val(input[i + 1]), hex_val(input[i + 2])) {
                let dec = (hi << 4) | lo;
                if dec < 0x20 || dec == 0x7F {
                    return None;
                }
                out.push(dec);
                i += 3;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    Some(out)
}

/// Validates HTTP request-target path and optional query string.
///
/// Path rules:
/// - Must be non-empty.
/// - Blocks `..`, `%2e`, `%2f`, `%5c`, `%00`, backslash `\`, and control bytes (`< 0x20` or `0x7F`).
/// - Applies a controlled 2-pass percent-decoding check to block double-encoded traversal/separators.
///
/// Query rules:
/// - Allows `%2f` and `%2e` (e.g. encoded URLs or Git/API parameters).
/// - Blocks `%00` and control bytes (`< 0x20` or `0x7F`, including raw NUL).
pub fn validate_path_query(path: &[u8], query: Option<&[u8]>) -> bool {
    if !path_component_safe(path) {
        return false;
    }

    // Controlled 2-pass percent-decode check on path (cap length to avoid unbounded alloc).
    if path.len() > 16_384 {
        return false;
    }
    let mut current = path.to_vec();
    for _ in 0..2 {
        let Some(decoded) = decode_percent_pass(&current) else {
            return false;
        };
        if !path_component_safe(&decoded) {
            return false;
        }
        current = decoded;
    }

    if let Some(q) = query {
        if contains_ascii_ci(q, b"%00") {
            return false;
        }
        for &b in q {
            if b < 0x20 || b == 0x7F {
                return false;
            }
        }
    }

    true
}

/// Strictly parses a base-10 `Content-Length` header value with overflow protection.
///
/// Rejects empty strings, signs, whitespace, non-ASCII digits, and values exceeding `u64::MAX`.
pub fn parse_content_length(raw: &[u8]) -> Option<u64> {
    if raw.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in raw {
        if !b.is_ascii_digit() {
            return None;
        }
        let digit = u64::from(b - b'0');
        acc = acc.checked_mul(10)?.checked_add(digit)?;
    }
    Some(acc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_normal_paths_and_git_queries() {
        assert!(validate_path_query(
            b"/owner/repo.git/info/refs",
            Some(b"service=git-receive-pack")
        ));
        assert!(validate_path_query(
            b"/arapi/myaccount/avatar",
            None
        ));
        assert!(validate_path_query(
            b"/api/v1/search",
            Some(b"redirect=%2Fhome%2Fuser&ver=1%2E2")
        ));
    }

    #[test]
    fn rejects_path_traversal_and_encoded_separators() {
        assert!(!validate_path_query(b"", None));
        assert!(!validate_path_query(b"/../etc/passwd", None));
        assert!(!validate_path_query(b"/a/%2e%2e/secret", None));
        assert!(!validate_path_query(b"/a/%2E%2E/secret", None));
        assert!(!validate_path_query(b"/a/%2f/b", None));
        assert!(!validate_path_query(b"/a/%2F/b", None));
        assert!(!validate_path_query(b"/a/%5c/b", None));
        assert!(!validate_path_query(b"/a/%5C/b", None));
        assert!(!validate_path_query(b"/a\\b", None));
        assert!(!validate_path_query(b"/a/%00b", None));
        assert!(!validate_path_query(b"/a/\x01b", None));
        assert!(!validate_path_query(b"/a/\x7fb", None));
        // Double-encoded traversal
        assert!(!validate_path_query(b"/a/%252e%252e/b", None));
        assert!(!validate_path_query(b"/a/%252f/b", None));
    }

    #[test]
    fn query_allows_encoded_slash_and_dot_but_blocks_nul_and_ctrl() {
        assert!(validate_path_query(b"/login", Some(b"next=%2fapp%2fhome.html&v=1%2e0")));
        assert!(!validate_path_query(b"/login", Some(b"next=%00evil")));
        assert!(!validate_path_query(b"/login", Some(b"next=abc\x00def")));
        assert!(!validate_path_query(b"/login", Some(b"next=abc\r\ndef")));
        assert!(!validate_path_query(b"/login", Some(b"next=abc\x7fdef")));
    }

    #[test]
    fn content_length_strict_parsing() {
        assert_eq!(parse_content_length(b"0"), Some(0));
        assert_eq!(parse_content_length(b"104857600"), Some(104_857_600));
        assert_eq!(
            parse_content_length(b"18446744073709551615"),
            Some(u64::MAX)
        );
        // Overflow u64::MAX + 1
        assert_eq!(parse_content_length(b"18446744073709551616"), None);
        assert_eq!(parse_content_length(b""), None);
        assert_eq!(parse_content_length(b"-1"), None);
        assert_eq!(parse_content_length(b"+10"), None);
        assert_eq!(parse_content_length(b" 10"), None);
        assert_eq!(parse_content_length(b"10 "), None);
        assert_eq!(parse_content_length(b"12a"), None);
    }
}
