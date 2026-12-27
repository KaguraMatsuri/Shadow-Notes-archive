//! Render a Markdown preview of Lexical's JSON tree. The caller also retains
//! the original serialized tree, including the nodes this renderer cannot display.
use serde_json::Value;
use std::collections::BTreeSet;

type Warnings = BTreeSet<&'static str>;

pub(super) fn markdown(
    text: &str,
    files: &mut BTreeSet<String>,
    warnings: &mut Warnings,
) -> String {
    let Ok(tree) = serde_json::from_str::<Value>(text) else {
        warnings.insert("import_invalid_super");
        return text.to_owned();
    };
    if !tree["root"]["children"].is_array() {
        warnings.insert("import_invalid_super");
        return text.to_owned();
    }
    let mut output = String::new();
    render(&tree["root"], &mut output, files, warnings, false);
    output.trim_end().to_owned()
}

fn render(
    node: &Value,
    output: &mut String,
    files: &mut BTreeSet<String>,
    warnings: &mut Warnings,
    in_code: bool,
) {
    let kind = node["type"].as_str().unwrap_or_default();
    let children = node["children"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let text = node["text"].as_str().unwrap_or_default();
    let href = node["url"].as_str().filter(|url| {
        (url.starts_with("https://") || url.starts_with("http://") || url.starts_with("mailto:"))
            && !url.contains(['\n', '\r', ')', '('])
    });
    match kind {
        "root" | "paragraph" | "list" | "listitem" => {}
        "link" | "autolink" if href.is_some() => output.push('['),
        "text" | "code-highlight" => {
            if in_code {
                output.push_str(text);
            } else {
                formatted_text(output, text, node["format"].as_u64().unwrap_or(0));
            }
        }
        "heading" => {
            let level = node["tag"]
                .as_str()
                .and_then(|t| t.strip_prefix('h'))
                .and_then(|v| v.parse::<usize>().ok())
                .filter(|v| (1..=6).contains(v))
                .unwrap_or(1);
            output.push_str(&"#".repeat(level));
            output.push(' ');
        }
        "quote" => output.push_str("> "),
        "code" => {
            output.push_str("~~~");
            if let Some(language) = node["language"]
                .as_str()
                .filter(|l| !l.contains(['\n', '\r']))
            {
                output.push_str(language);
            }
            output.push('\n');
        }
        "linebreak" => output.push('\n'),
        "tab" => output.push('\t'),
        "horizontalrule" => output.push_str("\n---\n\n"),
        "snfile" => {
            if let Some(id) = node["fileUuid"]
                .as_str()
                .filter(|id| uuid::Uuid::try_parse(id).is_ok())
            {
                files.insert(id.to_owned());
                output.push_str(&format!("[{id}](attachment:{id})"));
            } else {
                warnings.insert("import_missing_attachment");
            }
        }
        _ => {
            warnings.insert("import_unsupported_node");
            output.push_str(text);
        }
    }
    for (index, child) in children.iter().enumerate() {
        if kind == "list" {
            match node["listType"].as_str() {
                Some("number") => {
                    let start = node["start"].as_u64().unwrap_or(1);
                    output.push_str(&format!("{}. ", start.saturating_add(index as u64)));
                }
                Some("check") if child["checked"] == true => output.push_str("- [x] "),
                Some("check") => output.push_str("- [ ] "),
                _ => output.push_str("- "),
            }
        }
        render(child, output, files, warnings, in_code || kind == "code");
    }
    match kind {
        "paragraph" | "heading" | "quote" => output.push_str("\n\n"),
        "code" => output.push_str("\n~~~\n\n"),
        "listitem" | "list" => output.push('\n'),
        "link" | "autolink" => {
            if let Some(url) = href {
                output.push_str("](");
                output.push_str(url);
                output.push(')');
            }
        }
        _ => {}
    }
}

fn formatted_text(output: &mut String, text: &str, flags: u64) {
    let formats = [(1, "**"), (2, "*"), (4, "~~"), (16, "\x60")];
    for (flag, marker) in formats {
        if flags & flag != 0 {
            output.push_str(marker);
        }
    }
    for ch in text.chars() {
        if flags & 16 == 0 && matches!(ch, '*' | '_' | '[' | ']' | '\\' | '<' | '>' | '\x60') {
            output.push('\\');
        }
        output.push(ch);
    }
    for (flag, marker) in formats.into_iter().rev() {
        if flags & flag != 0 {
            output.push_str(marker);
        }
    }
}
