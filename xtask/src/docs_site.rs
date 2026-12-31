// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust `docs/site/` HTML balance, anchor, local asset, and `node --check` validator
//! (`cargo xtask docs-site [--root <DIR>]`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const VOID_TAGS: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr", "path", "rect", "line", "polygon", "polyline", "circle", "ellipse", "use",
    "stop",
];

const URL_ATTRS: &[&str] = &["href", "src", "data-lb-img", "data-api-anchor"];

#[derive(Default)]
struct HtmlAudit {
    stack: Vec<(String, usize)>,
    ids: BTreeSet<String>,
    local_refs: Vec<(String, String, usize)>,
    hash_refs: Vec<(String, String, usize)>,
    http_refs: Vec<(String, String, usize)>,
    scripts: Vec<(usize, String)>,
    errors: Vec<String>,
}

fn count_newlines(s: &str) -> usize {
    s.bytes().filter(|&b| b == b'\n').count()
}

fn parse_attrs(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let b = raw.as_bytes();
    let n = b.len();
    let mut i = 0usize;
    while i < n {
        while i < n && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        if i >= n {
            break;
        }
        let name_start = i;
        while i < n && !b[i].is_ascii_whitespace() && b[i] != b'=' && b[i] != b'/' {
            i += 1;
        }
        let name = raw[name_start..i].to_ascii_lowercase();
        while i < n && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < n && b[i] == b'=' {
            i += 1;
            while i < n && b[i].is_ascii_whitespace() {
                i += 1;
            }
            let val = if i < n && (b[i] == b'"' || b[i] == b'\'') {
                let quote = b[i];
                i += 1;
                let vs = i;
                while i < n && b[i] != quote {
                    i += 1;
                }
                let slice = &raw[vs..i];
                if i < n {
                    i += 1;
                }
                slice.to_string()
            } else {
                let vs = i;
                while i < n && !b[i].is_ascii_whitespace() && b[i] != b'/' {
                    i += 1;
                }
                raw[vs..i].to_string()
            };
            if !name.is_empty() {
                map.insert(name, val);
            }
        } else if !name.is_empty() {
            map.insert(name, String::new());
        }
    }
    map
}

fn record_attrs(audit: &mut HtmlAudit, rel: &str, line: usize, attrs: &BTreeMap<String, String>) {
    if let Some(elem_id) = attrs.get("id") {
        if !elem_id.is_empty() && !audit.ids.insert(elem_id.clone()) {
            audit
                .errors
                .push(format!("{rel}:{line}: duplicate id=\"{elem_id}\""));
        }
    }
    for &attr in URL_ATTRS {
        let Some(raw) = attrs.get(attr) else {
            continue;
        };
        let val = raw.trim();
        if val.is_empty() {
            continue;
        }
        if val.starts_with("http://") {
            audit
                .http_refs
                .push((attr.to_string(), val.to_string(), line));
        } else if val.starts_with("https://")
            || val.starts_with("mailto:")
            || val.starts_with("tel:")
            || val.starts_with("data:")
            || val.starts_with("javascript:")
        {
            continue;
        } else if let Some(anchor) = val.strip_prefix('#') {
            if !anchor.is_empty() {
                audit
                    .hash_refs
                    .push((attr.to_string(), anchor.to_string(), line));
            }
        } else {
            audit
                .local_refs
                .push((attr.to_string(), val.to_string(), line));
        }
    }
}

fn find_tag_end(b: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    let mut quote: Option<u8> = None;
    while i < b.len() {
        let ch = b[i];
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
        } else if ch == b'"' || ch == b'\'' {
            quote = Some(ch);
        } else if ch == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_ci_close_tag(text: &str, from: usize, close_lower: &str) -> Option<usize> {
    let low = text[from..].to_ascii_lowercase();
    low.find(close_lower).map(|off| from + off)
}

fn parse_html_file(rel: &str, text: &str) -> HtmlAudit {
    let mut audit = HtmlAudit::default();
    let b = text.as_bytes();
    let n = b.len();
    let mut i = 0usize;
    let mut line = 1usize;

    while i < n {
        if b[i] != b'<' {
            if b[i] == b'\n' {
                line += 1;
            }
            i += 1;
            continue;
        }
        if text[i..].starts_with("<!--") {
            let end = text[i + 4..].find("-->").map_or(n, |off| i + 4 + off + 3);
            line += count_newlines(&text[i..end]);
            i = end;
            continue;
        }
        if text[i..].starts_with("<!") || text[i..].starts_with("<?") {
            let end = find_tag_end(b, i + 2).map_or(n, |p| p + 1);
            line += count_newlines(&text[i..end]);
            i = end;
            continue;
        }
        let Some(gt) = find_tag_end(b, i + 1) else {
            break;
        };
        let tag_line = line;
        let inner = text[i + 1..gt].trim();
        line += count_newlines(&text[i..=gt]);
        i = gt + 1;

        if let Some(close_rest) = inner.strip_prefix('/') {
            let tag = close_rest
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if VOID_TAGS.contains(&tag.as_str()) {
                continue;
            }
            match audit.stack.pop() {
                None => audit
                    .errors
                    .push(format!("{rel}:{tag_line}: unexpected closing </{tag}>")),
                Some((top, open_line)) if top != tag => audit.errors.push(format!(
                    "{rel}:{tag_line}: mismatched </{tag}> (expected </{top}> opened at line {open_line})"
                )),
                Some(_) => {}
            }
            continue;
        }

        let self_closing = inner.ends_with('/');
        let body = if self_closing {
            inner[..inner.len() - 1].trim_end()
        } else {
            inner
        };
        let name_end = body
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(body.len());
        let tag = body[..name_end].to_ascii_lowercase();
        if tag.is_empty() || !tag.bytes().next().is_some_and(|c| c.is_ascii_alphabetic()) {
            continue;
        }
        let attrs = parse_attrs(&body[name_end..]);
        record_attrs(&mut audit, rel, tag_line, &attrs);

        if !self_closing && !VOID_TAGS.contains(&tag.as_str()) {
            if tag == "script" || tag == "style" {
                let close_pat = format!("</{tag}");
                let close_pos = find_ci_close_tag(text, i, &close_pat);
                if let Some(cp) = close_pos {
                    let content = &text[i..cp];
                    if tag == "script" && !attrs.get("src").is_some_and(|s| !s.is_empty()) {
                        audit.scripts.push((tag_line, content.to_string()));
                    }
                    line += count_newlines(content);
                    let close_gt = find_tag_end(b, cp + 2).map_or(n, |p| p + 1);
                    line += count_newlines(&text[cp..close_gt]);
                    i = close_gt;
                } else {
                    audit.stack.push((tag, tag_line));
                }
            } else {
                audit.stack.push((tag, tag_line));
            }
        }
    }

    for (tag, open_line) in &audit.stack {
        audit
            .errors
            .push(format!("{rel}:{open_line}: unclosed <{tag}>"));
    }
    audit
}

fn collect_site_files(dir: &Path, exts: &[&str], out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<_> = entries.filter_map(Result::ok).collect();
    items.sort_by_key(|e| e.file_name());
    for ent in items {
        let p = ent.path();
        if p.is_dir() {
            collect_site_files(&p, exts, out);
        } else if p.is_file()
            && p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| exts.contains(&ext))
        {
            out.push(p);
        }
    }
}

fn verify_local_refs(site_dir: &Path, full_path: &Path, rel: &str, audit: &mut HtmlAudit) -> usize {
    let base_dir = full_path.parent().unwrap_or(site_dir);
    let mut count = 0usize;
    for (attr, val, line) in &audit.local_refs {
        count += 1;
        let path_part = val.split(['?', '#']).next().unwrap_or("").trim();
        let joined = base_dir.join(path_part);
        match fs::canonicalize(&joined) {
            Err(_) => audit.errors.push(format!(
                "{rel}:{line}: missing local asset/file referenced by {attr}=\"{val}\""
            )),
            Ok(real) if real != site_dir && !real.starts_with(site_dir) => {
                audit.errors.push(format!(
                    "{rel}:{line}: {attr}=\"{val}\" escapes docs/site/ root"
                ));
            }
            Ok(real) if !real.is_file() => audit.errors.push(format!(
                "{rel}:{line}: missing local asset/file referenced by {attr}=\"{val}\""
            )),
            Ok(_) => {}
        }
    }
    count
}

fn run_node_js_checks(
    site_dir: &Path,
    inline_scripts: &[(usize, String)],
) -> Result<usize, String> {
    let tmp_dir = std::env::temp_dir().join(format!("mzd-docs-site-js-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).map_err(|e| format!("mkdir {}: {e}", tmp_dir.display()))?;

    let mut js_files = Vec::new();
    for (idx, (line, body)) in inline_scripts.iter().enumerate() {
        let p = tmp_dir.join(format!("inline_{}_line{line}.js", idx + 1));
        fs::write(&p, body).map_err(|e| format!("write {}: {e}", p.display()))?;
        js_files.push(p);
    }
    collect_site_files(site_dir, &["js", "mjs"], &mut js_files);

    let mut checked = 0usize;
    let mut failure: Option<String> = None;
    for jsf in &js_files {
        let out = Command::new("node").arg("--check").arg(jsf).output();
        match out {
            Err(e) => {
                failure = Some(format!("required tool 'node' failed: {e}"));
                break;
            }
            Ok(res) if !res.status.success() => {
                failure = Some(format!(
                    "node --check failed for {}: {}",
                    jsf.display(),
                    String::from_utf8_lossy(&res.stderr).trim()
                ));
                break;
            }
            Ok(_) => checked += 1,
        }
    }
    let _ = fs::remove_dir_all(&tmp_dir);
    if let Some(err) = failure {
        return Err(err);
    }
    if checked == 0 {
        return Err("expected at least 1 JavaScript block/file in docs/site/".to_string());
    }
    Ok(checked)
}

pub(crate) struct DocsHtmlReport {
    pub(crate) site_dir: PathBuf,
    pub(crate) inline_scripts: Vec<(usize, String)>,
    pub(crate) summary: String,
}

pub(crate) fn verify_docs_site_html(root: &Path) -> Result<DocsHtmlReport, Vec<String>> {
    let site_raw = root.join("docs/site");
    if !site_raw.is_dir() || !site_raw.join("index.html").is_file() {
        return Err(vec![format!(
            "missing docs/site/index.html under {}",
            root.display()
        )]);
    }
    let site_dir = fs::canonicalize(&site_raw)
        .map_err(|e| vec![format!("canonicalize {}: {e}", site_raw.display())])?;

    let mut html_files = Vec::new();
    collect_site_files(&site_dir, &["html"], &mut html_files);
    html_files.sort();
    if html_files.is_empty() {
        return Err(vec!["no .html files found in docs/site/".to_string()]);
    }

    let mut all_errors = Vec::new();
    let mut inline_scripts = Vec::new();
    let mut local_ref_count = 0usize;
    let mut anchor_ref_count = 0usize;

    for full_path in &html_files {
        let rel = full_path
            .strip_prefix(&site_dir)
            .unwrap_or(full_path)
            .to_string_lossy()
            .replace('\\', "/");
        let text = fs::read_to_string(full_path).map_err(|e| vec![format!("read {rel}: {e}")])?;
        let mut audit = parse_html_file(&rel, &text);
        for (attr, val, line) in &audit.http_refs {
            audit.errors.push(format!(
                "{rel}:{line}: insecure http:// URL in {attr}=\"{val}\""
            ));
        }
        local_ref_count += verify_local_refs(&site_dir, full_path, &rel, &mut audit);
        for (attr, anchor, line) in &audit.hash_refs {
            anchor_ref_count += 1;
            if !audit.ids.contains(anchor) {
                audit.errors.push(format!(
                    "{rel}:{line}: broken in-page anchor {attr}=\"#{anchor}\" (no matching id=\"{anchor}\")"
                ));
            }
        }
        inline_scripts.extend(audit.scripts);
        all_errors.extend(audit.errors);
    }

    if !all_errors.is_empty() {
        return Err(all_errors);
    }
    let summary = format!(
        "PASS: HTML balance, {local_ref_count} local asset/file link(s), {anchor_ref_count} in-page anchor(s), and {} inline <script> block(s) extracted across {} HTML file(s)",
        inline_scripts.len(),
        html_files.len()
    );
    Ok(DocsHtmlReport {
        site_dir,
        inline_scripts,
        summary,
    })
}

pub(crate) fn verify_docs_site(root: &Path) -> Result<(String, String), Vec<String>> {
    let rep = verify_docs_site_html(root)?;
    let js_checked = run_node_js_checks(&rep.site_dir, &rep.inline_scripts).map_err(|e| vec![e])?;
    let js_msg = format!(
        "PASS: node --check validated {js_checked} JavaScript block(s)/file(s) in docs/site/"
    );
    Ok((rep.summary, js_msg))
}

pub(crate) fn run_docs_site_cli(args: &[String], default_root: &Path) -> ExitCode {
    let mut root = default_root.to_path_buf();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                let Some(v) = args.get(i).filter(|s| !s.is_empty()) else {
                    eprintln!("Error: --root requires a directory path");
                    return ExitCode::from(2);
                };
                root = PathBuf::from(v);
            }
            other => {
                eprintln!("Unknown option: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    match verify_docs_site(&root) {
        Ok((html_msg, js_msg)) => {
            println!("{html_msg}");
            println!("{js_msg}");
            ExitCode::SUCCESS
        }
        Err(errs) => {
            for e in errs {
                eprintln!("FAIL: {e}");
            }
            ExitCode::FAILURE
        }
    }
}
