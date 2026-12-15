//! WHATWG HTML5 streaming tokenizer extractor built on [`html5gum`].
//!
//! Uses a maintained, spec-compliant HTML5 tokenizer without a DOM tree builder,
//! guaranteeing linear-time parsing on adversarial HTML (repeated `<div/>`,
//! `<div></x>`, `<script></script>`, unclosed `<title>`, nested `<div>`s) while
//! decoding full HTML5 entities and handling UTF-8, `<textarea>`, and `<!-->` correctly.

use caliper_core::{Form, FormInput, ResourceKind, Subresource};
use html5gum::{HtmlString, State, Token, Tokenizer};
use url::Url;

/// Extracted page elements from an HTML response.
#[derive(Debug, Default)]
pub struct HtmlExtract {
    pub title: Option<String>,
    pub base_url: Option<Url>,
    pub links: Vec<String>,
    pub forms: Vec<Form>,
    pub subresources: Vec<Subresource>,
}

/// Parses an HTML document using the WHATWG HTML5 tokenizer and extracts title,
/// `<base href>`, anchor links, forms, and subresources.
pub fn extract_html(page_url: &Url, html: &str) -> HtmlExtract {
    let mut out = HtmlExtract::default();
    let mut effective_base: Option<Url> = None;
    let mut current_form: Option<Form> = None;
    let mut in_title = false;
    let mut title_buf = String::new();

    let mut tokenizer = Tokenizer::new(html);

    while let Some(Ok(token)) = tokenizer.next() {
        match token {
            Token::StartTag(tag) => {
                let tag_name = String::from_utf8_lossy(&tag.name).to_ascii_lowercase();

                // Switch tokenizer state for raw-text and RCDATA elements per HTML5 spec
                // so `<a href=...>` inside `<textarea>`, `<script>`, `<style>`, `<title>`
                // is never parsed as markup.
                match tag_name.as_str() {
                    "script" => tokenizer.set_state(State::ScriptData),
                    "style" | "xmp" | "iframe" | "noembed" | "noframes" => {
                        tokenizer.set_state(State::RawText);
                    }
                    "title" | "textarea" => tokenizer.set_state(State::RcData),
                    "plaintext" => tokenizer.set_state(State::PlainText),
                    _ => {}
                }

                let resolve_base = effective_base.as_ref().unwrap_or(page_url);

                match tag_name.as_str() {
                    "base" => {
                        if effective_base.is_none()
                            && let Some(raw_href) = attr(&tag.attributes, b"href")
                            && let Ok(u) = page_url.join(raw_href.trim())
                            && matches!(u.scheme(), "http" | "https")
                        {
                            effective_base = Some(u.clone());
                            out.base_url = Some(u);
                        }
                    }
                    "title" => {
                        if out.title.is_none() {
                            in_title = true;
                            title_buf.clear();
                        }
                    }
                    "a" => {
                        if let Some(href) = attr(&tag.attributes, b"href") {
                            out.links.push(href);
                        }
                    }
                    "form" => {
                        if let Some(prev) = current_form.take() {
                            out.forms.push(prev);
                        }
                        let raw_action = attr(&tag.attributes, b"action").unwrap_or_default();
                        let trimmed = raw_action.trim();
                        let action = if trimmed.is_empty() {
                            resolve_base.clone()
                        } else {
                            resolve_base
                                .join(trimmed)
                                .unwrap_or_else(|_| resolve_base.clone())
                        };
                        let method = attr(&tag.attributes, b"method")
                            .unwrap_or_else(|| "GET".to_string())
                            .trim()
                            .to_ascii_uppercase();
                        current_form = Some(Form {
                            action,
                            method,
                            inputs: Vec::new(),
                        });
                    }
                    "input" | "textarea" | "select" => {
                        if let Some(ref mut form) = current_form {
                            let kind = if tag_name == "input" {
                                attr(&tag.attributes, b"type")
                                    .unwrap_or_else(|| "text".to_string())
                                    .trim()
                                    .to_ascii_lowercase()
                            } else {
                                tag_name.clone()
                            };
                            form.inputs.push(FormInput {
                                name: attr(&tag.attributes, b"name"),
                                kind,
                                autocomplete: attr(&tag.attributes, b"autocomplete"),
                            });
                        }
                    }
                    "script" => {
                        if let Some(raw_src) = attr(&tag.attributes, b"src")
                            && let Ok(url) = resolve_base.join(raw_src.trim())
                        {
                            out.subresources.push(Subresource {
                                url,
                                kind: ResourceKind::Script,
                                integrity: attr(&tag.attributes, b"integrity"),
                            });
                        }
                    }
                    "link" => {
                        if let Some(rel) = attr(&tag.attributes, b"rel")
                            && rel
                                .to_ascii_lowercase()
                                .split_whitespace()
                                .any(|tok| tok == "stylesheet")
                            && let Some(raw_href) = attr(&tag.attributes, b"href")
                            && let Ok(url) = resolve_base.join(raw_href.trim())
                        {
                            out.subresources.push(Subresource {
                                url,
                                kind: ResourceKind::Stylesheet,
                                integrity: attr(&tag.attributes, b"integrity"),
                            });
                        }
                    }
                    "img" | "iframe" | "video" | "audio" | "source" => {
                        if let Some(raw_src) = attr(&tag.attributes, b"src")
                            && let Ok(url) = resolve_base.join(raw_src.trim())
                            && matches!(url.scheme(), "http" | "https")
                        {
                            out.subresources.push(Subresource {
                                url,
                                kind: ResourceKind::Other,
                                integrity: None,
                            });
                        }
                    }
                    _ => {}
                }
            }
            Token::EndTag(tag) => {
                let tag_name = String::from_utf8_lossy(&tag.name).to_ascii_lowercase();
                if tag_name == "title" && in_title {
                    in_title = false;
                    let trimmed = title_buf.trim();
                    if !trimmed.is_empty() && out.title.is_none() {
                        out.title = Some(trimmed.to_string());
                    }
                } else if tag_name == "form"
                    && let Some(form) = current_form.take()
                {
                    out.forms.push(form);
                }
            }
            Token::String(s) => {
                if in_title && title_buf.len() < 4096 {
                    title_buf.push_str(&String::from_utf8_lossy(&s));
                }
            }
            Token::Comment(_) | Token::Doctype(_) | Token::Error(_) => {}
        }
    }

    if let Some(form) = current_form.take() {
        out.forms.push(form);
    }

    out
}

fn attr(attrs: &std::collections::BTreeMap<HtmlString, HtmlString>, name: &[u8]) -> Option<String> {
    attrs
        .get(name)
        .map(|v| String::from_utf8_lossy(v).into_owned())
}

/// Extracts `//# sourceMappingURL=...` or `/*# sourceMappingURL=... */` from a JS/CSS asset.
pub fn extract_source_map_url(asset_url: &Url, body: &str) -> Option<Url> {
    let tail = if body.len() > 4096 {
        let mut idx = body.len() - 4096;
        while !body.is_char_boundary(idx) && idx < body.len() {
            idx += 1;
        }
        &body[idx..]
    } else {
        body
    };

    for line in tail.lines().rev() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("//# sourceMappingURL=")
            .or_else(|| trimmed.strip_prefix("//@ sourceMappingURL="))
        {
            let target = rest.trim();
            if !target.is_empty() && !target.starts_with("data:") {
                return asset_url.join(target).ok();
            }
        } else if let Some(rest) = trimmed.strip_prefix("/*# sourceMappingURL=") {
            let target = rest.trim_end_matches("*/").trim();
            if !target.is_empty() && !target.starts_with("data:") {
                return asset_url.join(target).ok();
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn extracts_title_forms_and_subresources() {
        let url = Url::parse("https://app.example.com/login").unwrap();
        let html = r#"
            <!doctype html>
            <html>
              <head>
                <title>Sign In &amp; Go</title>
                <script src="https://cdn.example.net/jquery-3.5.1.min.js"></script>
                <script src="/app.js" integrity="sha384-abc"></script>
                <link rel="stylesheet" href="http://insecure.cdn.test/style.css">
              </head>
              <body>
                <a href="/dashboard?a=1&amp;b=2">Dashboard</a>
                <form action="/api/login" method="post">
                  <input type="hidden" name="_csrf_token" value="xyz">
                  <input type="password" name="password">
                </form>
              </body>
            </html>
        "#;

        let extracted = extract_html(&url, html);
        assert_eq!(extracted.title.as_deref(), Some("Sign In & Go"));
        assert_eq!(extracted.links, vec!["/dashboard?a=1&b=2"]);
        assert_eq!(extracted.forms.len(), 1);
        assert_eq!(extracted.forms[0].method, "POST");
        assert_eq!(
            extracted.forms[0].action.as_str(),
            "https://app.example.com/api/login"
        );
        assert_eq!(extracted.forms[0].inputs.len(), 2);
        assert_eq!(extracted.subresources.len(), 3);
        assert_eq!(extracted.subresources[0].kind, ResourceKind::Script);
        assert!(extracted.subresources[0].integrity.is_none());
        assert_eq!(
            extracted.subresources[1].integrity.as_deref(),
            Some("sha384-abc")
        );
        assert_eq!(extracted.subresources[2].kind, ResourceKind::Stylesheet);
    }

    #[test]
    fn handles_utf8_hindi_accented_emoji_and_named_entities() {
        let url = Url::parse("https://example.com/").unwrap();
        for (html, expected_title) in [
            ("<title>Café & Crème brûlée</title>", "Café & Crème brûlée"),
            ("<title>नमस्ते & दुनिया</title>", "नमस्ते & दुनिया"),
            ("<title>🚀 & 🎉 — Launch</title>", "🚀 & 🎉 — Launch"),
            (
                "<title>Owner&rsquo;s Guide &ndash; 2026</title>",
                "Owner\u{2019}s Guide \u{2013} 2026",
            ),
        ] {
            let extracted = extract_html(&url, html);
            assert_eq!(extracted.title.as_deref(), Some(expected_title));
        }
    }

    #[test]
    fn respects_html5_textarea_rcdata_and_abrupt_comments() {
        let url = Url::parse("https://example.com/").unwrap();
        let html = r#"
            <html><body>
              <form action="/post" method="post">
                <textarea name="bio"><a href="/inside-textarea">not a link</a></textarea>
              </form>
              <!--><a href="/after-abrupt-comment">real link</a>
            </body></html>
        "#;
        let extracted = extract_html(&url, html);
        assert_eq!(extracted.links, vec!["/after-abrupt-comment"]);
        assert_eq!(extracted.forms.len(), 1);
        assert_eq!(extracted.forms[0].inputs.len(), 1);
        assert_eq!(extracted.forms[0].inputs[0].kind, "textarea");
    }

    #[test]
    fn respects_base_href_for_relative_urls() {
        let url = Url::parse("https://example.com/page").unwrap();
        let html = r#"
            <html>
              <head><base href="https://example.com/sub/dir/"></head>
              <body>
                <script src="app.js"></script>
                <form action="submit" method="post"></form>
              </body>
            </html>
        "#;
        let extracted = extract_html(&url, html);
        assert_eq!(
            extracted.base_url.as_ref().map(Url::as_str),
            Some("https://example.com/sub/dir/")
        );
        assert_eq!(
            extracted.subresources[0].url.as_str(),
            "https://example.com/sub/dir/app.js"
        );
        assert_eq!(
            extracted.forms[0].action.as_str(),
            "https://example.com/sub/dir/submit"
        );
    }

    #[test]
    fn examines_valid_page_with_200_unclosed_li_tags() {
        let url = Url::parse("https://example.com/list").unwrap();
        let mut html =
            String::from("<!doctype html><html><head><title>Menu</title></head><body><ul>");
        for i in 0..200 {
            html.push_str(&format!("<li><a href=\"/item/{i}\">Item {i}</a>"));
        }
        html.push_str(
            "</ul><form action=\"/search\" method=\"post\"><input name=\"q\"></form>\
             <script src=\"/app.js\"></script></body></html>",
        );

        let extracted = extract_html(&url, &html);
        assert_eq!(extracted.title.as_deref(), Some("Menu"));
        assert_eq!(extracted.links.len(), 200);
        assert_eq!(extracted.forms.len(), 1);
        assert_eq!(extracted.subresources.len(), 1);
    }

    #[test]
    fn handles_adversarial_megabyte_html_within_time_limit() {
        let url = Url::parse("https://example.com/adversarial").unwrap();
        let cases = [
            ("<div/>", "<div/>".repeat(200_000)),
            ("<div></x>", "<div></x>".repeat(140_000)),
            ("<script></script>", "<script></script>".repeat(105_000)),
            ("unclosed <title>", "<title>".repeat(200_000)),
            (
                "nested <div>",
                format!("{}{}", "<div>".repeat(120_000), "</div>".repeat(120_000)),
            ),
        ];

        for (label, payload) in cases {
            let start = Instant::now();
            let _ = extract_html(&url, &payload);
            let elapsed = start.elapsed();
            assert!(
                elapsed < Duration::from_secs(3),
                "adversarial HTML `{label}` ({} bytes) took {elapsed:?}",
                payload.len()
            );
        }
    }

    #[test]
    fn extracts_source_map_pragma() {
        let js_url = Url::parse("https://example.com/static/main.js").unwrap();
        let body = "console.log('hi');\n//# sourceMappingURL=main.js.map\n";
        let map_url = extract_source_map_url(&js_url, body).expect("source map");
        assert_eq!(map_url.as_str(), "https://example.com/static/main.js.map");
    }
}
