use std::collections::BTreeMap;

/// Lightweight, dependency-free JSON DOM for parsing LLM API responses and tool calls.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(o) => Some(o),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?.get(key)
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key)?.as_str()
    }

    pub fn to_json_string(&self) -> String {
        match self {
            JsonValue::Null => "null".to_string(),
            JsonValue::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            JsonValue::Number(n) => {
                if n.is_finite() {
                    if n.fract() == 0.0 && *n >= i64::MIN as f64 && *n <= i64::MAX as f64 {
                        format!("{}", *n as i64)
                    } else {
                        format!("{n}")
                    }
                } else {
                    "null".to_string()
                }
            }
            JsonValue::String(s) => format!("\"{}\"", escape_json_str(s)),
            JsonValue::Array(items) => {
                let parts: Vec<String> = items.iter().map(JsonValue::to_json_string).collect();
                format!("[{}]", parts.join(","))
            }
            JsonValue::Object(map) => {
                let parts: Vec<String> = map
                    .iter()
                    .map(|(k, v)| format!("\"{}\":{}", escape_json_str(k), v.to_json_string()))
                    .collect();
                format!("{{{}}}", parts.join(","))
            }
        }
    }
}

pub fn escape_json_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut parser = Parser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos < parser.bytes.len() {
        return Err(format!("trailing characters at byte {}", parser.pos));
    }
    Ok(val)
}

/// Extracts and parses the first JSON object found inside a markdown/text LLM response.
pub fn extract_json_object(text: &str) -> Option<JsonValue> {
    let trimmed = text.trim();
    if let Ok(v) = parse_json(trimmed) {
        if matches!(v, JsonValue::Object(_)) {
            return Some(v);
        }
    }

    // Try stripping ```json ... ``` fences or finding balanced `{ ... }`.
    let bytes = text.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = text[start..].find('{') {
        let obj_start = start + rel;
        let mut depth = 0i32;
        let mut in_string = false;
        let mut escaped = false;

        for (offset, &b) in bytes[obj_start..].iter().enumerate() {
            if in_string {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_string = false;
                }
                continue;
            }
            match b {
                b'"' => in_string = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        let candidate = &text[obj_start..=obj_start + offset];
                        if let Ok(v) = parse_json(candidate) {
                            return Some(v);
                        }
                        break;
                    }
                }
                _ => {}
            }
        }
        start = obj_start + 1;
    }
    None
}

const MAX_JSON_DEPTH: usize = 128;

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        let b = self.peek().ok_or_else(|| "unexpected end of JSON".to_string())?;
        match b {
            b'n' => self.parse_literal("null", JsonValue::Null),
            b't' => self.parse_literal("true", JsonValue::Bool(true)),
            b'f' => self.parse_literal("false", JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!("unexpected byte '{}' at {}", other as char, self.pos)),
        }
    }

    fn parse_literal(&mut self, lit: &str, val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(lit.as_bytes()) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("expected '{lit}' at {}", self.pos))
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let ch = self.src[self.pos..].chars().next().unwrap();
            self.pos += ch.len_utf8();
            match ch {
                '"' => return Ok(out),
                '\\' => {
                    let esc = self
                        .src
                        .get(self.pos..)
                        .and_then(|s| s.chars().next())
                        .ok_or_else(|| "unterminated escape".to_string())?;
                    self.pos += esc.len_utf8();
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{08}'),
                        'f' => out.push('\u{0C}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let code = self.parse_hex4()?;
                            // Handle UTF-16 surrogate pairs strictly (no underflow on malformed pairs).
                            if (0xD800..=0xDBFF).contains(&code) {
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err("unpaired high UTF-16 surrogate".to_string());
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(format!(
                                        "invalid low UTF-16 surrogate '\\u{low:04x}'"
                                    ));
                                }
                                let combined = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let c = char::from_u32(combined)
                                    .ok_or_else(|| "invalid Unicode scalar value".to_string())?;
                                out.push(c);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err("unpaired low UTF-16 surrogate".to_string());
                            } else {
                                let c = char::from_u32(code as u32)
                                    .ok_or_else(|| "invalid Unicode scalar value".to_string())?;
                                out.push(c);
                            }
                        }
                        other => return Err(format!("invalid escape '\\{other}'")),
                    }
                }
                c if (c as u32) < 0x20 => {
                    return Err(format!("unescaped control character U+{:04X}", c as u32));
                }
                c => out.push(c),
            }
        }
        Err("unterminated string".to_string())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "incomplete \\u escape".to_string())?;
        if !slice.iter().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid hex escape".to_string());
        }
        let hex = std::str::from_utf8(slice).map_err(|_| "invalid hex escape".to_string())?;
        self.pos += 4;
        u16::from_str_radix(hex, 16).map_err(|_| format!("invalid hex escape '{hex}'"))
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        // RFC 8259 integer part: '0' (no leading zeros) or '1'..'9' followed by digits.
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(format!("leading zero in number at {start}"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid number at {start}")),
        }
        // Optional fraction part: '.' followed by one or more digits.
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("invalid fractional number at {start}"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        // Optional exponent part: ('e' | 'E') ['+' | '-'] one or more digits.
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("invalid exponent in number at {start}"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let slice = &self.src[start..self.pos];
        let num: f64 = slice
            .parse()
            .map_err(|_| format!("invalid number '{slice}'"))?;
        if !num.is_finite() {
            return Err(format!("non-finite number '{slice}'"));
        }
        Ok(JsonValue::Number(num))
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(format!("JSON nesting depth exceeded ({MAX_JSON_DEPTH})"));
        }
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(format!("JSON nesting depth exceeded ({MAX_JSON_DEPTH})"));
        }
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(format!("expected ',' or '}}' at {}", self.pos)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_json_and_extracts_from_fenced_text() {
        let raw = r#"Sure! Here is the tool call:
```json
{"tool": "act", "uri": "db://sqlite:///app.db", "action": "query", "payload": "SELECT \"ok\"\nFROM users"}
```"#;
        let obj = extract_json_object(raw).expect("should extract JSON");
        assert_eq!(obj.get_str("tool"), Some("act"));
        assert_eq!(obj.get_str("uri"), Some("db://sqlite:///app.db"));
        assert_eq!(obj.get_str("payload"), Some("SELECT \"ok\"\nFROM users"));
    }

    #[test]
    fn enforces_rfc8259_numbers() {
        assert_eq!(parse_json("0").unwrap(), JsonValue::Number(0.0));
        assert_eq!(parse_json("-0").unwrap(), JsonValue::Number(-0.0));
        assert_eq!(parse_json("42").unwrap(), JsonValue::Number(42.0));
        assert_eq!(parse_json("-12.34e+2").unwrap(), JsonValue::Number(-1234.0));
        assert_eq!(parse_json("1.5E-2").unwrap(), JsonValue::Number(0.015));

        for invalid in [
            "+1", "01", "-01", ".5", "1.", "1e", "1e+", "-", "1e400", "NaN", "Infinity",
        ] {
            assert!(
                parse_json(invalid).is_err(),
                "expected invalid JSON number '{invalid}' to fail"
            );
        }
    }

    #[test]
    fn handles_utf16_surrogates_and_malformed_escapes_without_panicking() {
        assert_eq!(
            parse_json(r#""\uD83D\uDE00""#).unwrap(),
            JsonValue::String("😀".to_string())
        );
        // Previously panicked with u32 underflow or UTF-8 boundary panic.
        for bad in [
            r#""\uD800\u0041""#,
            r#""\uD800""#,
            r#""\uDC00""#,
            r#""\ué""#,
            r#""\u12""#,
            "\"raw\nnewline\"",
        ] {
            assert!(
                parse_json(bad).is_err(),
                "expected malformed JSON string '{bad}' to fail cleanly"
            );
        }
    }

    #[test]
    fn rejects_excessive_nesting_depth() {
        let ok_nested = format!("{}1{}", "[".repeat(64), "]".repeat(64));
        assert!(parse_json(&ok_nested).is_ok());

        let too_deep = format!("{}1{}", "[".repeat(MAX_JSON_DEPTH + 1), "]".repeat(MAX_JSON_DEPTH + 1));
        assert!(parse_json(&too_deep).is_err());

        let deep_obj = format!("{}{}", "{\"a\":".repeat(MAX_JSON_DEPTH + 1), "1".to_string() + &"}".repeat(MAX_JSON_DEPTH + 1));
        assert!(parse_json(&deep_obj).is_err());
    }
}
