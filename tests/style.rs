// SPDX-License-Identifier: AGPL-3.0-or-later
//! Project rules. `cargo test` checks them, so you need no other tool.
//!
//! 1. Each .rs and .c file starts with the SPDX line.
//! 2. A comment block has no more lines than the code that it describes.
//! 3. The license in Cargo.toml and LICENSE is AGPL-3.0-or-later.

use std::fs;
use std::path::{Path, PathBuf};

const SPDX: &str = "// SPDX-License-Identifier: AGPL-3.0-or-later";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Find the .rs and .c files below `dir`. Skip target/ and hidden directories.
fn find_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap()).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() && !name.starts_with('.') && name != "target" {
            find_sources(&entry.path(), out);
        } else if kind.is_file() && (name.ends_with(".rs") || name.ends_with(".c")) {
            out.push(entry.path());
        }
    }
}

fn sources() -> Vec<(String, String)> {
    let root = root();
    let mut paths = Vec::new();
    find_sources(&root, &mut paths);
    assert!(paths.iter().any(|p| p.ends_with("src/main.rs")), "found no sources in {}", root.display());
    paths
        .into_iter()
        .map(|p| {
            let text = fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            (p.strip_prefix(&root).unwrap().display().to_string(), text)
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Blank,
    Code,
    Comment,
}

/// Classify each line. A line with code and a trailing comment is code.
fn classify(text: &str) -> Vec<Kind> {
    let mut in_block = false;
    let mut kinds = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let t = line.trim();
        let kind = if in_block {
            in_block = !t.contains("*/");
            Kind::Comment
        } else if (n == 0 && t == SPDX) || t.is_empty() {
            Kind::Blank
        } else if t.starts_with("//") {
            Kind::Comment
        } else if let Some(rest) = t.strip_prefix("/*") {
            in_block = !rest.contains("*/");
            Kind::Comment
        } else {
            Kind::Code
        };
        kinds.push(kind);
    }
    kinds
}

/// Count the code lines up to the first blank line or comment at brace depth 0.
fn described(kinds: &[Kind], lines: &[&str]) -> usize {
    let mut depth = 0i64;
    let mut code = 0;
    for (kind, line) in kinds.iter().zip(lines) {
        if *kind != Kind::Code && depth <= 0 {
            break;
        }
        if *kind == Kind::Code {
            code += 1;
            depth += line.matches('{').count() as i64 - line.matches('}').count() as i64;
        }
    }
    code
}

#[derive(Debug, PartialEq, Eq)]
struct Violation {
    line: usize,
    comments: usize,
    code: usize,
}

/// Find the comment blocks that have more lines than the code they describe.
///
/// A block at the top of the file, or a block that starts with `//!`, describes
/// all code lines below it. Another block describes the code lines that follow
/// it, up to the next blank line or comment outside braces that open there.
fn comment_violations(text: &str) -> Vec<Violation> {
    let kinds = classify(text);
    let first: Vec<&str> = text.lines().map(str::trim_start).collect();
    let mut found = Vec::new();
    let mut i = 0;
    while i < kinds.len() {
        if kinds[i] != Kind::Comment {
            i += 1;
            continue;
        }
        let start = i;
        while i < kinds.len() && kinds[i] == Kind::Comment {
            i += 1;
        }
        let header = first[start].starts_with("//!") || kinds[..start].iter().all(|k| *k == Kind::Blank);
        let code = if header {
            kinds[i..].iter().filter(|k| **k == Kind::Code).count()
        } else {
            described(&kinds[i..], &first[i..])
        };
        let comments = i - start;
        if comments > code {
            found.push(Violation { line: start + 1, comments, code });
        }
    }
    found
}

#[test]
fn sources_start_with_spdx_line() {
    let bad: Vec<String> =
        sources().into_iter().filter(|(_, text)| text.lines().next() != Some(SPDX)).map(|(path, _)| path).collect();
    assert!(bad.is_empty(), "make this the first line:\n{SPDX}\nin these files:\n{}", bad.join("\n"));
}

#[test]
fn comments_are_not_longer_than_code() {
    let mut report = Vec::new();
    for (path, text) in sources() {
        for v in comment_violations(&text) {
            report.push(format!(
                "{path}:{}: {} comment lines describe only {} lines of code",
                v.line, v.comments, v.code
            ));
        }
    }
    assert!(report.is_empty(), "shorten these comments, or remove the blank line after them:\n{}", report.join("\n"));
}

/// Collect every file below `dir`, except build output and version control data.
fn all_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap().map(|e| e.unwrap()) {
        let name = entry.file_name().to_string_lossy().into_owned();
        let skip = [".git", ".claude", "target", "dist", "_site"].contains(&name.as_str());
        if entry.file_type().unwrap().is_dir() && !skip {
            all_files(&entry.path(), out);
        } else if entry.file_type().unwrap().is_file() {
            out.push(entry.path());
        }
    }
}

#[test]
fn no_em_dashes() {
    let root = root();
    let mut files = Vec::new();
    all_files(&root, &mut files);
    let mut bad = Vec::new();
    for path in files {
        let Ok(text) = fs::read_to_string(&path) else { continue };
        for (n, line) in text.lines().enumerate().filter(|(_, l)| l.contains('\u{2014}')) {
            bad.push(format!("{}:{}: {line}", path.strip_prefix(&root).unwrap().display(), n + 1));
        }
    }
    assert!(bad.is_empty(), "replace each em dash with a semicolon or a new sentence:\n{}", bad.join("\n"));
}

#[test]
fn debian_version_matches_cargo() {
    let root = root();
    let cargo = fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let version = cargo.lines().find_map(|l| l.strip_prefix("version = \"")).unwrap().trim_end_matches('"');
    let changelog = fs::read_to_string(root.join("debian/changelog")).unwrap();
    let first = changelog.lines().next().unwrap();
    let deb = first.split(['(', ')']).nth(1).unwrap();
    assert_eq!(deb, version.replace('-', "~"), "debian/changelog must have the Cargo.toml version, with ~ for -");
}

#[test]
fn license_is_agpl() {
    let manifest = fs::read_to_string(root().join("Cargo.toml")).unwrap();
    assert!(
        manifest.lines().any(|l| l.trim() == r#"license = "AGPL-3.0-or-later""#),
        "Cargo.toml must have license = \"AGPL-3.0-or-later\""
    );
    let license = fs::read_to_string(root().join("LICENSE")).unwrap();
    assert!(license.contains("GNU AFFERO GENERAL PUBLIC LICENSE"), "LICENSE is not the AGPL");
    assert!(license.contains("Version 3"), "LICENSE is not version 3 of the AGPL");
}

mod checker {
    use super::*;

    fn check(text: &str) -> Vec<(usize, usize, usize)> {
        comment_violations(text).into_iter().map(|v| (v.line, v.comments, v.code)).collect()
    }

    #[test]
    fn spdx_line_is_not_a_comment() {
        assert_eq!(check(&format!("{SPDX}\nfn f() {{}}\n")), []);
        assert_eq!(classify(&format!("{SPDX}\n// {SPDX}\n")), [Kind::Blank, Kind::Comment]);
    }

    #[test]
    fn comment_describes_code_up_to_blank_line() {
        assert_eq!(check("fn f() {}\n// a\n// b\nx();\n\ny();\n"), [(2, 2, 1)]);
        assert_eq!(check("fn f() {}\n// a\n// b\nx();\ny();\n\nz();\n"), []);
    }

    #[test]
    fn comment_describes_code_up_to_next_comment() {
        assert_eq!(check("fn f() {}\n// a\n// b\nx();\n// c\ny();\nz();\n"), [(2, 2, 1)]);
    }

    #[test]
    fn comment_before_blank_line_describes_nothing() {
        assert_eq!(check("fn f() {}\n// a\n\nx();\n"), [(2, 1, 0)]);
    }

    #[test]
    fn module_doc_describes_rest_of_file() {
        assert_eq!(check("fn f() {}\n//! a\n//! b\n\nx();\n\ny();\n"), []);
        assert_eq!(check("fn f() {}\n//! a\n//! b\n//! c\n\nx();\n\ny();\n"), [(2, 3, 2)]);
    }

    #[test]
    fn header_at_top_describes_rest_of_file() {
        assert_eq!(check(&format!("{SPDX}\n/* a\n * b\n */\n\nint x;\n\nint y;\nint z;\n")), []);
        assert_eq!(check(&format!("{SPDX}\n// a\n// b\n\nint x;\n")), [(2, 2, 1)]);
    }

    #[test]
    fn block_comment_lines_count() {
        assert_eq!(check("fn f() {}\n/* a\n b */\nx();\n"), [(2, 2, 1)]);
        assert_eq!(check("fn f() {}\n/* a */\nx();\n"), []);
    }

    #[test]
    fn trailing_comment_is_code() {
        assert_eq!(classify("x(); // a\n"), [Kind::Code]);
        assert_eq!(check("fn f() {}\nx(); // a\ny(); // b\n"), []);
    }

    #[test]
    fn comment_describes_whole_item() {
        assert_eq!(check("fn f() {}\n/// a\n/// b\nfn g() {\n    x();\n\n    y();\n}\n"), []);
        assert_eq!(check("fn f() {}\n/// a\n/// b\n/// c\nfn g() {\n    x();\n}\n\nfn h() {}\n"), []);
        assert_eq!(check("fn f() {}\n/// a\n/// b\n/// c\n/// d\nfn g() {\n    x();\n}\n"), [(2, 4, 3)]);
    }

    #[test]
    fn doc_comments_count() {
        assert_eq!(check("fn f() {}\n/// a\n///\n/// b\nfn g() {}\n"), [(2, 3, 1)]);
    }
}
