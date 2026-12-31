// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust source lexer, LOC measurer, and Clippy lint-suppression scanner for `mzd-check structure`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

pub(crate) const STRUCTURAL_LINTS: &[&str] = &[
    "clippy::too_many_lines",
    "clippy::too_many_arguments",
    "clippy::cognitive_complexity",
    "clippy::struct_excessive_bools",
    "clippy::fn_params_excessive_bools",
    "clippy::large_enum_variant",
];

const BLANKET_LINTS: &[&str] = &[
    "clippy::all",
    "clippy::pedantic",
    "clippy::complexity",
    "clippy::perf",
    "clippy::nursery",
    "clippy::restriction",
    "warnings",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RsMetrics {
    pub(crate) total_loc: usize,
    pub(crate) prod_loc: usize,
    pub(crate) inline_test_loc: usize,
}

pub(crate) fn is_structural_lint(name: &str) -> bool {
    STRUCTURAL_LINTS.contains(&name)
}

pub(crate) fn count_lines(src: &str) -> usize {
    src.lines().count()
}

fn skip_block_comment(b: &[u8], mut i: usize, out: &mut Vec<u8>) -> usize {
    let n = b.len();
    let mut depth = 1usize;
    out.extend_from_slice(b"  ");
    i += 2;
    while i < n && depth > 0 {
        if b[i] == b'/' && i + 1 < n && b[i + 1] == b'*' {
            depth += 1;
            out.extend_from_slice(b"  ");
            i += 2;
        } else if b[i] == b'*' && i + 1 < n && b[i + 1] == b'/' {
            depth -= 1;
            out.extend_from_slice(b"  ");
            i += 2;
        } else {
            out.push(if b[i] == b'\n' { b'\n' } else { b' ' });
            i += 1;
        }
    }
    i
}

fn try_skip_raw_string(b: &[u8], i: usize, out: &mut Vec<u8>) -> Option<usize> {
    let n = b.len();
    let ch = b[i];
    let mut j = i;
    if matches!(ch, b'b' | b'c') && j + 1 < n && b[j + 1] == b'r' {
        j += 1;
    }
    if b[j] != b'r' {
        return None;
    }
    let mut k = j + 1;
    let mut hashes = 0usize;
    while k < n && b[k] == b'#' {
        hashes += 1;
        k += 1;
    }
    if k >= n || b[k] != b'"' {
        return None;
    }
    out.resize(out.len() + (k - i + 1), b' ');
    let mut cur = k + 1;
    while cur < n {
        if b[cur] == b'"'
            && cur + hashes < n
            && b[cur + 1..=cur + hashes].iter().all(|&c| c == b'#')
        {
            out.resize(out.len() + 1 + hashes, b' ');
            return Some(cur + 1 + hashes);
        }
        out.push(if b[cur] == b'\n' { b'\n' } else { b' ' });
        cur += 1;
    }
    Some(cur)
}

fn skip_quoted_string(b: &[u8], mut i: usize, out: &mut Vec<u8>) -> usize {
    let n = b.len();
    if b[i] != b'"' {
        out.push(b' ');
        i += 1;
    }
    out.push(b' ');
    i += 1;
    while i < n {
        if b[i] == b'\\' && i + 1 < n {
            out.push(b' ');
            out.push(if b[i + 1] == b'\n' { b'\n' } else { b' ' });
            i += 2;
        } else if b[i] == b'"' {
            out.push(b' ');
            return i + 1;
        } else {
            out.push(if b[i] == b'\n' { b'\n' } else { b' ' });
            i += 1;
        }
    }
    i
}

fn try_skip_char_literal(b: &[u8], start: usize, out: &mut Vec<u8>) -> Option<usize> {
    let n = b.len();
    let i = if b[start] == b'b' { start + 1 } else { start };
    if i + 3 < n && b[i + 1] == b'\\' {
        let mut j = i + 3;
        while j < n && b[j] != b'\'' && b[j] != b'\n' && j - i < 16 {
            j += 1;
        }
        if j < n && b[j] == b'\'' {
            out.resize(out.len() + (j - start + 1), b' ');
            return Some(j + 1);
        }
    } else if i + 2 < n
        && b[i + 1] != b'\''
        && b[i + 1] != b'\n'
        && let Ok(tail) = std::str::from_utf8(&b[i + 1..])
        && let Some(c) = tail.chars().next()
    {
        let end_q = i + 1 + c.len_utf8();
        if end_q < n && b[end_q] == b'\'' {
            out.resize(out.len() + (end_q + 1 - start), b' ');
            return Some(end_q + 1);
        }
    }
    None
}

/// Replace Rust comments and string/char literals with ASCII spaces while preserving newlines.
pub(crate) fn strip_rust_comments_and_strings(src: &str) -> String {
    let b = src.as_bytes();
    let n = b.len();
    let mut out = Vec::with_capacity(n);
    let mut i = 0usize;

    while i < n {
        let ch = b[i];
        let nxt = if i + 1 < n { b[i + 1] } else { 0 };
        if ch == b'/' && nxt == b'/' {
            while i < n && b[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        if ch == b'/' && nxt == b'*' {
            i = skip_block_comment(b, i, &mut out);
            continue;
        }
        let prev_is_ident =
            i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_' || b[i - 1] >= 0x80);
        if matches!(ch, b'r' | b'b' | b'c')
            && !prev_is_ident
            && let Some(next_i) = try_skip_raw_string(b, i, &mut out)
        {
            i = next_i;
            continue;
        }
        if ch == b'"' || (matches!(ch, b'b' | b'c') && !prev_is_ident && nxt == b'"') {
            i = skip_quoted_string(b, i, &mut out);
            continue;
        }
        if (ch == b'\'' || (ch == b'b' && !prev_is_ident && nxt == b'\''))
            && let Some(next_i) = try_skip_char_literal(b, i, &mut out)
        {
            i = next_i;
            continue;
        }
        out.push(ch);
        i += 1;
    }

    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn build_line_starts(src: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, b) in src.bytes().enumerate() {
        if b == b'\n' && idx + 1 < src.len() {
            starts.push(idx + 1);
        }
    }
    starts
}

fn offset_to_line(line_starts: &[usize], off: usize) -> usize {
    match line_starts.binary_search(&off) {
        Ok(i) => i,
        Err(i) => i.saturating_sub(1),
    }
}

fn skip_ws(b: &[u8], mut p: usize) -> usize {
    while p < b.len() && b[p].is_ascii_whitespace() {
        p += 1;
    }
    p
}

fn read_ident(b: &[u8], p: usize) -> (&str, usize) {
    let mut end = p;
    while end < b.len() && (b[end].is_ascii_alphanumeric() || b[end] == b'_') {
        end += 1;
    }
    let s = std::str::from_utf8(&b[p..end]).unwrap_or("");
    (s, end)
}

fn match_cfg_test_attr(b: &[u8], start: usize) -> bool {
    if b.get(start) != Some(&b'#') {
        return false;
    }
    let p = skip_ws(b, start + 1);
    if b.get(p) != Some(&b'[') {
        return false;
    }
    let p = skip_ws(b, p + 1);
    let (kw, p) = read_ident(b, p);
    if kw != "cfg" {
        return false;
    }
    let p = skip_ws(b, p);
    if b.get(p) != Some(&b'(') {
        return false;
    }
    let p = skip_ws(b, p + 1);
    let (arg, p2) = read_ident(b, p);
    if arg == "test" {
        return true;
    }
    if arg == "all" {
        let p3 = skip_ws(b, p2);
        if b.get(p3) == Some(&b'(') {
            let p4 = skip_ws(b, p3 + 1);
            let (inner, _) = read_ident(b, p4);
            return inner == "test";
        }
    }
    false
}

fn is_block_item_head(b: &[u8], mut p: usize) -> bool {
    let (tok, next) = read_ident(b, p);
    if tok == "pub" {
        p = skip_ws(b, next);
        if b.get(p) == Some(&b'(') {
            let mut depth = 1usize;
            p += 1;
            while p < b.len() && depth > 0 {
                if b[p] == b'(' {
                    depth += 1;
                } else if b[p] == b')' {
                    depth -= 1;
                }
                p += 1;
            }
            p = skip_ws(b, p);
        }
    }
    loop {
        let (kw, next) = read_ident(b, p);
        match kw {
            "default" | "async" | "unsafe" | "const" | "extern" => {
                p = skip_ws(b, next);
            }
            "mod" | "fn" | "struct" | "enum" | "trait" | "impl" => return true,
            _ => return false,
        }
    }
}

fn skip_attr_prefix(b: &[u8], mut p: usize) -> usize {
    let n = b.len();
    while p < n {
        p = skip_ws(b, p);
        if p < n && b[p] == b'#' {
            let j = skip_ws(b, p + 1);
            if j < n && b[j] == b'[' {
                let mut depth = 0usize;
                p = j;
                while p < n {
                    if b[p] == b'[' {
                        depth += 1;
                    } else if b[p] == b']' {
                        depth -= 1;
                        if depth == 0 {
                            p += 1;
                            break;
                        }
                    }
                    p += 1;
                }
                continue;
            }
        }
        break;
    }
    p
}

enum ItemBoundary {
    Brace(usize),
    Term(usize),
    None,
}

fn find_item_boundary(b: &[u8], pos: usize, p: usize, is_block: bool) -> ItemBoundary {
    let n = b.len();
    let (mut paren, mut bracket, mut angle) = (0usize, 0usize, 0usize);
    let mut q = p;
    while q < n {
        let c = b[q];
        let prev = if q > p { b[q - 1] } else { 0 };
        match c {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'<' if paren == 0 && bracket == 0 => angle += 1,
            b'>' if prev != b'-' && prev != b'=' && paren == 0 && bracket == 0 => {
                angle = angle.saturating_sub(1);
            }
            _ if paren == 0 && bracket == 0 && angle == 0 => {
                if c == b'{' {
                    return ItemBoundary::Brace(q);
                }
                if c == b';' || (!is_block && c == b',') {
                    return ItemBoundary::Term(q);
                }
                if !is_block && c == b'}' {
                    return ItemBoundary::Term(q.saturating_sub(1).max(pos));
                }
            }
            _ => {}
        }
        q += 1;
    }
    ItemBoundary::None
}

fn find_matching_brace(b: &[u8], open: usize) -> usize {
    let mut depth = 0usize;
    let mut r = open;
    while r < b.len() {
        if b[r] == b'{' {
            depth += 1;
        } else if b[r] == b'}' {
            depth -= 1;
            if depth == 0 {
                return r;
            }
        }
        r += 1;
    }
    open
}

fn mark_lines(mask: &mut [bool], start_line: usize, end_line: usize) {
    let stop = (end_line + 1).min(mask.len());
    for slot in mask.iter_mut().take(stop).skip(start_line) {
        *slot = true;
    }
}

pub(crate) fn measure_rs_file(src: &str) -> RsMetrics {
    let total_loc = count_lines(src);
    if total_loc == 0 {
        return RsMetrics {
            total_loc: 0,
            prod_loc: 0,
            inline_test_loc: 0,
        };
    }

    let clean = strip_rust_comments_and_strings(src);
    let b = clean.as_bytes();
    let n = b.len();
    let line_starts = build_line_starts(&clean);
    let mut test_mask = vec![false; total_loc];

    let mut pos = 0usize;
    while pos < n {
        if b[pos] != b'#' || !match_cfg_test_attr(b, pos) {
            pos += 1;
            continue;
        }
        let attr_line = offset_to_line(&line_starts, pos);
        if attr_line < test_mask.len() && test_mask[attr_line] {
            pos += 1;
            continue;
        }
        let p = skip_attr_prefix(b, pos);
        let is_block = is_block_item_head(b, p);
        match find_item_boundary(b, pos, p, is_block) {
            ItemBoundary::Term(end_pos) => {
                mark_lines(
                    &mut test_mask,
                    attr_line,
                    offset_to_line(&line_starts, end_pos),
                );
                pos = end_pos + 1;
            }
            ItemBoundary::Brace(open) => {
                let end_pos = find_matching_brace(b, open);
                mark_lines(
                    &mut test_mask,
                    attr_line,
                    offset_to_line(&line_starts, end_pos),
                );
                pos = end_pos + 1;
            }
            ItemBoundary::None => {
                pos = p.max(pos + 1);
            }
        }
    }

    let inline_test_loc = test_mask.iter().filter(|&&f| f).count();
    RsMetrics {
        total_loc,
        prod_loc: total_loc - inline_test_loc,
        inline_test_loc,
    }
}

fn extract_lint_token(seg: &str) -> Option<String> {
    let mut normalized = String::with_capacity(seg.len());
    let mut chars = seg.chars().peekable();
    while let Some(c) = chars.next() {
        if c == ':' && chars.peek() == Some(&':') {
            chars.next();
            while normalized.ends_with(char::is_whitespace) {
                normalized.pop();
            }
            normalized.push_str("::");
            while chars.peek().is_some_and(|ch| ch.is_whitespace()) {
                chars.next();
            }
        } else {
            normalized.push(c);
        }
    }
    let trimmed = normalized.trim();
    if trimmed.is_empty() || trimmed.contains('=') {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    let start = i;
    loop {
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        if i + 2 < bytes.len()
            && bytes[i] == b':'
            && bytes[i + 1] == b':'
            && (bytes[i + 2].is_ascii_alphabetic() || bytes[i + 2] == b'_')
        {
            i += 2;
        } else {
            break;
        }
    }
    Some(trimmed[start..i].to_string())
}

fn parse_attr_lint_args(attr_body: &str) -> Vec<(String, Vec<String>)> {
    let b = attr_body.as_bytes();
    let mut results = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        let prev_ident = i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
        if !prev_ident && (b[i] == b'a' || b[i] == b'e') {
            let (kw, next) = read_ident(b, i);
            if kw == "allow" || kw == "expect" {
                let p_open = skip_ws(b, next);
                if b.get(p_open) == Some(&b'(') {
                    let start = p_open + 1;
                    let mut depth = 1usize;
                    let mut p = start;
                    while p < b.len() && depth > 0 {
                        if b[p] == b'(' {
                            depth += 1;
                        } else if b[p] == b')' {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        p += 1;
                    }
                    let inner = &attr_body[start..p];
                    let lints: Vec<String> =
                        inner.split(',').filter_map(extract_lint_token).collect();
                    results.push((kw.to_string(), lints));
                    i = p + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    results
}

pub(crate) fn scan_lint_suppressions(src: &str) -> (Vec<(usize, String)>, BTreeMap<String, usize>) {
    let clean = strip_rust_comments_and_strings(src);
    let b = clean.as_bytes();
    let n = b.len();
    let line_starts = build_line_starts(&clean);
    let mut blankets = Vec::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();

    let mut i = 0usize;
    while i < n {
        if b[i] == b'#' {
            let mut j = skip_ws(b, i + 1);
            let mut is_inner = false;
            if j < n && b[j] == b'!' {
                is_inner = true;
                j = skip_ws(b, j + 1);
            }
            if j < n && b[j] == b'[' {
                let mut depth = 1usize;
                let mut k = j + 1;
                while k < n && depth > 0 {
                    if b[k] == b'[' {
                        depth += 1;
                    } else if b[k] == b']' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    k += 1;
                }
                let body = &clean[j + 1..k];
                let line_no = offset_to_line(&line_starts, i) + 1;
                for (kind, lints) in parse_attr_lint_args(body) {
                    for lint in lints {
                        if BLANKET_LINTS.contains(&lint.as_str()) {
                            let prefix = if is_inner { "#!" } else { "#" };
                            blankets.push((
                                line_no,
                                format!("forbidden blanket {prefix}[{kind}({lint})]"),
                            ));
                        } else if is_structural_lint(&lint) {
                            if is_inner {
                                blankets.push((
                                    line_no,
                                    format!(
                                        "forbidden crate/module-wide #![{kind}({lint})] (use item-level #[allow(...)])"
                                    ),
                                ));
                            } else {
                                *counts.entry(lint).or_insert(0) += 1;
                            }
                        }
                    }
                }
                i = k + 1;
                continue;
            }
        }
        i += 1;
    }
    (blankets, counts)
}
