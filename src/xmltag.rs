//! Tiny helpers for the flat XML the EasyConnect server returns.
//!
//! The replies are small, flat and not always well-formed (comments after
//! values, odd encodings), so a full XML parser buys little. These helpers find
//! the first `<Tag>value</Tag>` or `<Elem attr="value">`.

/// Text content of the first `<name>...</name>`, with CDATA unwrapped and
/// whitespace trimmed. `None` if the element is missing.
pub fn tag<'a>(doc: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = doc.find(&open)? + open.len();
    let end = start + doc[start..].find(&close)?;
    let mut v = doc[start..end].trim();
    if let Some(inner) = v.strip_prefix("<![CDATA[").and_then(|s| s.strip_suffix("]]>")) {
        v = inner.trim();
    }
    Some(v)
}

/// Value of attribute `attr` on the first element named `elem`.
pub fn attr<'a>(doc: &'a str, elem: &str, attr: &str) -> Option<&'a str> {
    let mut search_from = 0;
    let open = format!("<{elem}");
    while let Some(pos) = doc[search_from..].find(&open) {
        let at = search_from + pos + open.len();
        // Must be followed by whitespace, '>' or '/': avoids <Dns> matching <DnsX>.
        let next = doc[at..].chars().next()?;
        if next.is_whitespace() || next == '>' || next == '/' {
            let end = at + doc[at..].find('>')?;
            return find_attr(&doc[at..end], attr);
        }
        search_from = at;
    }
    None
}

fn find_attr<'a>(attrs: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = attrs;
    loop {
        let idx = rest.find(name)?;
        let before_ok = idx == 0 || rest[..idx].ends_with(char::is_whitespace);
        let after = rest[idx + name.len()..].trim_start();
        if before_ok {
            if let Some(after_eq) = after.strip_prefix('=') {
                let after_eq = after_eq.trim_start();
                let quote = after_eq.chars().next()?;
                if quote == '"' || quote == '\'' {
                    let val = &after_eq[1..];
                    let end = val.find(quote)?;
                    return Some(&val[..end]);
                }
            }
        }
        rest = &rest[idx + name.len()..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_with_comment_and_cdata() {
        let doc = "<Auth>\n<TwfID>abc</TwfID> <!-- twfid from server -->\n\
                   <Extra><![CDATA[ xyz ]]></Extra><Empty></Empty></Auth>";
        assert_eq!(tag(doc, "TwfID"), Some("abc"));
        assert_eq!(tag(doc, "Extra"), Some("xyz"));
        assert_eq!(tag(doc, "Empty"), Some(""));
        assert_eq!(tag(doc, "Missing"), None);
    }

    #[test]
    fn attributes() {
        let doc = r#"<Resource><DnsX data="no"/><Dns dnsserver="10.0.0.1;10.0.0.2" data="a:b:c"/>
                     <Other allocateVip='0' /></Resource>"#;
        assert_eq!(attr(doc, "Dns", "dnsserver"), Some("10.0.0.1;10.0.0.2"));
        assert_eq!(attr(doc, "Dns", "data"), Some("a:b:c"));
        assert_eq!(attr(doc, "Other", "allocateVip"), Some("0"));
        assert_eq!(attr(doc, "Other", "vip"), None);
        assert_eq!(attr(doc, "Nope", "x"), None);
    }
}
