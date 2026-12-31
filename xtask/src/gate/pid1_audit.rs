// SPDX-License-Identifier: GPL-3.0-or-later
//! Gate [2/20] helper: verify PID-1 flash-helper references zero SPI-NOR/MTD paths.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<_> = entries.filter_map(Result::ok).collect();
    items.sort_by_key(|e| e.file_name());
    for entry in items {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_rs_files(&p, out);
        } else if meta.is_file() && p.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

fn strip_comments_preserving_lines(src: &str) -> String {
    let b = src.as_bytes();
    let n = b.len();
    let mut out = Vec::with_capacity(n);
    let mut i = 0usize;
    while i < n {
        if b[i] == b'/' && i + 1 < n && b[i + 1] == b'/' {
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b[i] == b'/' && i + 1 < n && b[i + 1] == b'*' {
            i += 2;
            while i < n {
                if b[i] == b'*' && i + 1 < n && b[i + 1] == b'/' {
                    i += 2;
                    break;
                }
                if b[i] == b'\n' {
                    out.push(b'\n');
                }
                i += 1;
            }
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Remove string and char literals (without eating Rust lifetimes like `'a` or `'static`)
/// so brace tracking inside `#[cfg(test)]` blocks cannot be confused by `'{'` / `'}'` or `"}"`.
fn strip_string_and_char_literals(line: &str) -> String {
    let b = line.as_bytes();
    let n = b.len();
    let mut out = Vec::with_capacity(n);
    let mut i = 0usize;
    while i < n {
        if b[i] == b'"' {
            i += 1;
            while i < n {
                if b[i] == b'\\' && i + 1 < n {
                    i += 2;
                } else if b[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if b[i] == b'\'' {
            if i + 2 < n && b[i + 1] == b'\\' {
                let mut j = i + 2;
                if j < n && b[j] == b'u' && j + 1 < n && b[j + 1] == b'{' {
                    while j < n && b[j] != b'}' {
                        j += 1;
                    }
                    if j < n {
                        j += 1;
                    }
                } else if j < n && b[j] == b'x' && j + 2 < n {
                    j += 3;
                } else {
                    j += 1;
                }
                if j < n && b[j] == b'\'' {
                    i = j + 1;
                    continue;
                }
            } else if i + 2 < n && b[i + 1] != b'\'' && b[i + 2] == b'\'' {
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_forbidden_pid1_token(line: &str) -> bool {
    let low = line.to_ascii_lowercase();
    if low.contains("spidev0")
        || low.contains("ecspi1")
        || low.contains("/dev/mtd")
        || low.contains("/sys/class/mtd")
    {
        return true;
    }
    let bytes = low.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = low[pos..].find("mtd") {
        let start = pos + rel;
        let prev_ok = start == 0 || !is_word_byte(bytes[start - 1]);
        if prev_ok {
            let mut end = start + 3;
            if low[end..].starts_with("block") {
                end += 5;
            } else {
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
            }
            if end == bytes.len() || !is_word_byte(bytes[end]) {
                return true;
            }
        }
        pos = start + 3;
    }
    false
}

pub(crate) fn audit_pid1_helper(root: &Path) -> (u8, Vec<String>) {
    let mut files = Vec::new();
    collect_rs_files(root, &mut files);
    files.sort();
    if files.is_empty() {
        return (1, vec!["MISSING_FILES".to_string()]);
    }

    let mut hits = Vec::new();
    for path in &files {
        let Ok(raw) = fs::read_to_string(path) else {
            hits.push(format!("{}:0:unreadable", path.display()));
            continue;
        };
        let stripped = strip_comments_preserving_lines(&raw);
        let (mut in_test, mut pending, mut depth) = (false, false, 0usize);
        for (idx, line) in stripped.lines().enumerate() {
            let lineno = idx + 1;
            if !in_test && line.trim_start().starts_with("#[cfg(test)]") {
                pending = true;
            }
            if pending || in_test {
                let code_only = strip_string_and_char_literals(line);
                for ch in code_only.chars() {
                    if pending && ch == '{' {
                        pending = false;
                        in_test = true;
                        depth = 1;
                    } else if pending && ch == ';' {
                        pending = false;
                    } else if in_test && ch == '{' {
                        depth += 1;
                    } else if in_test && ch == '}' {
                        depth -= 1;
                        if depth == 0 {
                            in_test = false;
                        }
                    }
                }
                continue;
            }
            if contains_forbidden_pid1_token(line) {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(path)
                    .to_string_lossy()
                    .replace('\\', "/");
                hits.push(format!("{rel}:{lineno}:{}", line.trim()));
            }
        }
    }

    if hits.is_empty() {
        (0, vec![format!("OK:{}", files.len())])
    } else {
        (1, hits)
    }
}
