//! Message parsing for the read path.
//!
//! Raw RFC 5322 bytes in, one safe, structured view out: header summary,
//! the text body, an ammonia-sanitised HTML body (scripts, event handlers,
//! remote images and styles stripped — the webmail never renders untrusted
//! HTML raw), and attachment metadata where every attachment carries its
//! SHA-256 so the UI can display it hash-first without ever executing it.

use sha2::{Digest, Sha256};

/// One attachment's safe metadata (never its bytes).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AttachmentMeta {
    /// File name from the part headers, or `unnamed` when absent.
    pub filename: String,
    /// Normalised `type/subtype` (`application/octet-stream` fallback).
    pub content_type: String,
    /// Decoded size in bytes.
    pub size: usize,
    /// SHA-256 of the decoded bytes, lowercase hex.
    pub sha256: String,
}

/// A parsed, sanitised message ready for the webmail read view.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct ParsedMessage {
    /// `Message-ID` header when present.
    pub message_id: Option<String>,
    /// First `From` address (envelope form, no display name).
    pub from: Option<String>,
    /// Joined `To` addresses.
    pub to: Vec<String>,
    /// Joined `Cc` addresses (empty when the header is absent).
    pub cc: Vec<String>,
    /// Joined `Bcc` addresses (rarely delivered, but a header that IS
    /// present is worth showing).
    pub bcc: Vec<String>,
    /// The Date field rendered as RFC 3339 (offset preserved), when the
    /// header parses.
    pub date: Option<String>,
    /// [`ParsedMessage::date`] as seconds since the epoch — the arrival key a
    /// listing sorts by, `None` when the header is absent or unparsable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date_epoch: Option<i64>,
    /// `Subject` header.
    pub subject: Option<String>,
    /// The composer's half-typed recipient entries, as the draft saved
    /// them (a parseable address never becomes one — it is a real `To`).
    ///
    /// The field is ONE header carrying a quoted list (`"a@x", "Doe, John
    /// <j@x>"`): quoting is what lets an entry contain a comma, and a
    /// single header is what survives lettre's `raw_header` replacing any
    /// same-named predecessor instead of appending to it. Empty when the
    /// draft carries none; only drafts populate it.
    pub draft_to: Vec<String>,
    /// Plain-text body when the message has one.
    pub text: Option<String>,
    /// Ammonia-sanitised HTML body (safe to render; remote content removed).
    pub html: Option<String>,
    /// Attachment metadata, hash-first.
    pub attachments: Vec<AttachmentMeta>,
}

/// Parse and sanitise one raw message.
#[must_use]
pub fn parse(raw: &[u8]) -> Option<ParsedMessage> {
    let message = mail_parser::MessageParser::default().parse(raw)?;

    let from = message
        .from()
        .and_then(|list| list.first())
        .and_then(|addr| addr.address())
        .map(str::to_owned);

    let to = message
        .to()
        .map(|list| {
            list.mailboxes()
                .filter_map(|addr| addr.address())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let addresses = |list: Option<mail_parser::AddressList>| -> Vec<String> {
        list.map(|list| {
            list.mailboxes()
                .filter_map(|addr| addr.address())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
    };
    let cc = addresses(message.cc());
    let bcc = addresses(message.bcc());

    // Only a real `text/plain` part is the text body. `body_text` also
    // answers for an HTML part (it iterates the markup's text nodes), which
    // would make an HTML-only message look like it had a plain-text body —
    // and the roster's preview line is drawn from exactly this field.
    let text = message
        .text_body()
        .find(|part| matches!(part.kind(), mail_parser::PartKind::Text))
        .and_then(|part| part.text())
        .map(|t| t.into_owned());
    // Sanitise aggressively: no media/embed/form tags, no scripts, no
    // event handlers, and NO url schemes at all — every remote reference
    // (tracking pixels included) is dropped, so the read view loads
    // nothing from the network on the client's behalf. Only html_body
    // parts are rendered; body_html would synthesise HTML from plain text.
    let html = message
        .html_body()
        .find(|part| part.is_content_type("text", "html"))
        .and_then(|part| part.text())
        .map(|h| {
            ammonia::Builder::new()
                .rm_tags([
                    "img", "style", "iframe", "object", "embed", "form", "input", "button",
                    "video", "audio", "source",
                ])
                .url_schemes(std::collections::HashSet::new())
                .clean(&h)
                .to_string()
        });

    let mut attachments = Vec::new();
    for part in message.attachments() {
        let filename = part
            .attachment_name()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or("unnamed")
            .to_owned();
        let content_type = part
            .content_type()
            .map(|ct| match ct.subtype() {
                Some(sub) => format!("{}/{}", ct.ctype(), sub),
                None => ct.ctype().to_owned(),
            })
            .unwrap_or_else(|| "application/octet-stream".to_owned());
        let bytes = part.decoded();
        let sha256 = Sha256::digest(bytes.as_ref());
        attachments.push(AttachmentMeta {
            filename,
            content_type,
            size: bytes.len(),
            sha256: format!("{sha256:x}"),
        });
    }

    Some(ParsedMessage {
        message_id: message.message_id().map(str::to_owned),
        from,
        to,
        cc,
        bcc,
        date: message.date().map(|d| d.to_rfc3339()),
        date_epoch: message.date().and_then(epoch_of),
        subject: message.subject().map(str::to_owned),
        // One header, a quoted list: split on commas that sit OUTSIDE
        // quotes and unquote each entry, so an entry's own comma survives.
        draft_to: message
            .headers()
            .value("X-Ayane-Draft-To")
            .and_then(|value| value.as_text())
            .map(split_quoted_list)
            .unwrap_or_default(),
        text,
        html,
        attachments,
    })
}

/// The `Date:` header of a message, rendered RFC 3339, when it parses.
#[must_use]
pub fn date_header_rfc3339(raw: &str) -> Option<String> {
    mail_parser::DateTime::parse_rfc822(raw.trim()).map(|date| date.to_rfc3339())
}

/// An RFC 5322 `Date:` header's value as seconds since the epoch.
#[must_use]
pub fn date_header_epoch(raw: &str) -> Option<i64> {
    mail_parser::DateTime::parse_rfc822(raw.trim()).and_then(epoch_of)
}

/// An RFC 3339 stamp as seconds since the epoch.
#[must_use]
pub fn rfc3339_epoch(stamp: &str) -> Option<i64> {
    mail_parser::DateTime::parse_rfc3339(stamp).and_then(epoch_of)
}

/// A parsed `mail-parser` date as seconds since the epoch.
///
/// The struct is the calendar fields plus an offset, so the arithmetic is
/// days-from-civil (Howard Hinnant's) rather than a calendar library: this
/// crate already depends on `mail-parser` for the parse, and a second date
/// library to subtract a zone offset would be the tail wagging the dog. The
/// caller's failure answer is `None`, and it must not be on this path.
fn epoch_of(date: mail_parser::DateTime) -> Option<i64> {
    let offset = i64::from(date.tz_hour) * 3600 + i64::from(date.tz_minute) * 60;
    let offset = if date.tz_before_gmt { -offset } else { offset };
    let days = days_from_civil(
        i64::from(date.year),
        i64::from(date.month),
        i64::from(date.day),
    );
    let seconds = days
        .checked_mul(86_400)?
        .checked_add(i64::from(date.hour) * 3600)?
        .checked_add(i64::from(date.minute) * 60)?
        .checked_add(i64::from(date.second))?;
    seconds.checked_sub(offset)
}

/// Undo header FOLDING and nothing else.
///
/// A folded field reaches us as `... text\r\n continued ...`: the line
/// break plus the continuation's leading whitespace is layout standing for
/// a single space. Every other character is content — a run of plain spaces
/// inside an entry must survive, so this is deliberately NOT a whitespace
/// collapse (`split_whitespace` would rewrite `a  b` into `a b`, silently
/// changing what the user typed).
fn unfold(entry: &str) -> String {
    let mut out = String::with_capacity(entry.len());
    let mut rest = entry.trim();
    while let Some(idx) = rest.find(['\r', '\n']) {
        out.push_str(&rest[..idx]);
        // The break plus the continuation's leading whitespace → one space
        // (a break with no continuation text contributes nothing).
        let after = rest[idx..].trim_start_matches(['\r', '\n', ' ', '\t']);
        if !after.is_empty() && !out.ends_with(' ') {
            out.push(' ');
        }
        rest = after;
    }
    out.push_str(rest);
    out.trim().to_owned()
}

/// Split a comma-separated field whose entries are double-quoted, honouring
/// quoted commas and the `\\` / `\"` escapes the writer applies. An entry
/// with no quotes is taken verbatim up to the next comma — the shape a
/// hand-written header may carry.
///
/// Entries are then UNFOLDED, never whitespace-collapsed: `mail_parser`
/// hands us the raw CRLF of a folded header, so the break plus its
/// continuation whitespace has to become one space — while a run of plain
/// spaces inside an entry is content and must survive (`a  b` must stay
/// `a  b`, not become `a b`). Deleting the unfold step would leak raw
/// `\r\n` into a recipient.
pub fn split_quoted_list(field: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut escaped = false;
    for ch in field.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ',' if !quoted => {
                let entry = unfold(&current);
                if !entry.is_empty() {
                    out.push(entry);
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    let entry = unfold(&current);
    if !entry.is_empty() {
        out.push(entry);
    }
    out
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Hinnant's
/// `days_from_civil`).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: &str = "From: Alice <alice@example.test>\r\n\
        To: bob@example.test\r\n\
        Subject: Hello plain\r\n\
        Message-ID: <m1@example.test>\r\n\
        Content-Type: text/plain; charset=utf-8\r\n\
        \r\n\
        Just some text.\r\n";

    const MIXED: &str = "From: eve@evil.example\r\n\
        To: victim@example.test\r\n\
        Subject: click\r\n\
        MIME-Version: 1.0\r\n\
        Content-Type: multipart/mixed; boundary=\"XX\"\r\n\
        \r\n\
        --XX\r\n\
        Content-Type: text/html; charset=utf-8\r\n\
        \r\n\
        <p>hi <b>there</b><script>steal()</script>\
        <img src=\"https://track.example/pixel.gif\">\
        <a href=\"https://ok.example\">link</a></p>\r\n\
        --XX\r\n\
        Content-Type: application/pdf; name=\"invoice.pdf\"\r\n\
        Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n\
        \r\n\
        PDFBYTES\r\n\
        --XX--\r\n";

    #[test]
    fn parses_plain_messages() {
        let parsed = parse(PLAIN.as_bytes()).expect("parse");
        assert_eq!(parsed.from.as_deref(), Some("alice@example.test"));
        assert_eq!(parsed.subject.as_deref(), Some("Hello plain"));
        assert_eq!(parsed.message_id.as_deref(), Some("m1@example.test"));
        assert!(parsed
            .text
            .as_deref()
            .is_some_and(|t| t.contains("Just some text")));
        assert!(parsed.html.is_none());
        assert!(parsed.attachments.is_empty());
    }

    #[test]
    fn sanitises_html_and_hashes_attachments() {
        let parsed = parse(MIXED.as_bytes()).expect("parse");
        let html = parsed.html.as_deref().expect("html");
        assert!(html.contains("<b>there</b>"));
        assert!(!html.contains("script"));
        assert!(!html.contains("pixel.gif"));
        assert!(!html.contains("https://ok.example")); // href stripped with remote refs

        assert_eq!(parsed.attachments.len(), 1);
        let att = &parsed.attachments[0];
        assert_eq!(att.filename, "invoice.pdf");
        assert_eq!(att.content_type, "application/pdf");
        assert_eq!(att.size, 8);
        assert_eq!(att.sha256.len(), 64);
        // Deterministic: same bytes, same digest.
        let again = parse(MIXED.as_bytes()).expect("again");
        assert_eq!(again.attachments[0].sha256, att.sha256);
    }

    #[test]
    fn unparsable_input_yields_none() {
        assert!(parse(b"\x00\x01 not a message").is_none());
    }
}
