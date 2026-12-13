//! A parser for the Python literal subset datasets use to print tool
//! arguments (`ast.literal_eval` input): dicts, lists, tuples, strings,
//! numbers, `True`, `False`, `None`.

use serde_json::{Map, Number, Value};

/// Maximum nesting depth accepted before rejecting an input as too deep.
const MAX_DEPTH: usize = 128;

/// Parse `text` as one Python literal, or `None` if it is not one.
pub(crate) fn parse(text: &str) -> Option<Value> {
    let mut parser = Parser {
        chars: text.chars().collect(),
        at: 0,
        depth: 0,
    };
    let value = parser.value()?;
    parser.space();
    (parser.at == parser.chars.len()).then_some(value)
}

/// Parse `text` as a Python call's arguments, `key=value, ...`, as an
/// object. `key: value` and quoted keys are read too, since datasets print
/// both; positional arguments are not.
pub(crate) fn kwargs(text: &str) -> Option<Value> {
    let mut parser = Parser {
        chars: text.chars().collect(),
        at: 0,
        depth: 0,
    };
    let mut map = Map::new();
    loop {
        parser.space();
        let key = match parser.peek()? {
            '\'' | '"' => parser.string()?,
            _ => parser.identifier()?,
        };
        if !(parser.eat('=') || parser.eat(':')) {
            return None;
        }
        map.insert(key, parser.value()?);
        if !parser.eat(',') {
            break;
        }
    }
    parser.space();
    (parser.at == parser.chars.len()).then_some(Value::Object(map))
}

struct Parser {
    chars: Vec<char>,
    at: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.at).copied()
    }

    fn space(&mut self) {
        while self.peek().is_some_and(char::is_whitespace) {
            self.at += 1;
        }
    }

    fn eat(&mut self, c: char) -> bool {
        self.space();
        if self.peek() == Some(c) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn value(&mut self) -> Option<Value> {
        if self.depth > MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        self.space();
        let result = match self.peek() {
            Some('{') => self.dict(),
            Some('[') => self.seq('[', ']'),
            Some('(') => self.seq('(', ')'),
            Some('\'' | '"') => self.string().map(Value::String),
            Some(_) => self.atom(),
            None => None,
        };
        self.depth -= 1;
        result
    }

    fn dict(&mut self) -> Option<Value> {
        self.at += 1;
        let mut map = Map::new();
        loop {
            if self.eat('}') {
                return Some(Value::Object(map));
            }
            let key = match self.value()? {
                Value::String(s) => s,
                other => other.to_string(),
            };
            if !self.eat(':') {
                return None;
            }
            let value = self.value()?;
            map.insert(key, value);
            if !self.eat(',') {
                return self.eat('}').then_some(Value::Object(map));
            }
        }
    }

    fn seq(&mut self, _open: char, close: char) -> Option<Value> {
        self.at += 1;
        let mut items = Vec::new();
        loop {
            if self.eat(close) {
                return Some(Value::Array(items));
            }
            items.push(self.value()?);
            if !self.eat(',') {
                return self.eat(close).then_some(Value::Array(items));
            }
        }
    }

    fn hex_scalar(&mut self, digits: usize) -> Option<u32> {
        let mut val = 0u32;
        for _ in 0..digits {
            let d = self.peek()?.to_digit(16)?;
            self.at += 1;
            val = (val << 4) | d;
        }
        Some(val)
    }

    fn string(&mut self) -> Option<String> {
        let quote = self.peek()?;
        self.at += 1;
        let triple =
            self.chars.get(self.at) == Some(&quote) && self.chars.get(self.at + 1) == Some(&quote);
        if triple {
            self.at += 2;
        }
        let mut out = String::new();
        loop {
            let c = self.peek()?;
            self.at += 1;
            match c {
                '\\' => {
                    let escaped = self.peek()?;
                    self.at += 1;
                    match escaped {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        'r' => out.push('\r'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000C}'),
                        '0' => out.push('\0'),
                        '\\' => out.push('\\'),
                        '\'' => out.push('\''),
                        '"' => out.push('"'),
                        '\n' => {}
                        'x' => {
                            let code = self.hex_scalar(2)?;
                            out.push(char::from_u32(code)?);
                        }
                        'u' => {
                            let code = self.hex_scalar(4)?;
                            if (0xD800..=0xDBFF).contains(&code)
                                && self.chars.get(self.at) == Some(&'\\')
                                && self.chars.get(self.at + 1) == Some(&'u')
                            {
                                self.at += 2;
                                let low = self.hex_scalar(4)?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return None;
                                }
                                let combined = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                                out.push(char::from_u32(combined)?);
                            } else {
                                out.push(char::from_u32(code)?);
                            }
                        }
                        'U' => {
                            let code = self.hex_scalar(8)?;
                            out.push(char::from_u32(code)?);
                        }
                        other => {
                            out.push('\\');
                            out.push(other);
                        }
                    }
                }
                c if c == quote => {
                    if triple {
                        if self.chars.get(self.at) == Some(&quote)
                            && self.chars.get(self.at + 1) == Some(&quote)
                        {
                            self.at += 2;
                            return Some(out);
                        }
                        out.push(c);
                    } else {
                        return Some(out);
                    }
                }
                c => out.push(c),
            }
        }
    }

    fn identifier(&mut self) -> Option<String> {
        let start = self.at;
        if !self.peek()?.is_alphabetic() && self.peek()? != '_' {
            return None;
        }
        while self.peek().is_some_and(|c| c.is_alphanumeric() || c == '_') {
            self.at += 1;
        }
        Some(self.chars[start..self.at].iter().collect())
    }

    fn atom(&mut self) -> Option<Value> {
        let start = self.at;
        while self
            .peek()
            .is_some_and(|c| c.is_alphanumeric() || matches!(c, '-' | '+' | '.' | '_'))
        {
            self.at += 1;
        }
        let word: String = self.chars[start..self.at].iter().collect();
        match word.as_str() {
            "True" => Some(Value::Bool(true)),
            "False" => Some(Value::Bool(false)),
            "None" => Some(Value::Null),
            _ => {
                if let Ok(i) = word.parse::<i64>() {
                    Some(Value::Number(i.into()))
                } else {
                    word.parse::<f64>()
                        .ok()
                        .and_then(Number::from_f64)
                        .map(Value::Number)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_python_literals() {
        assert_eq!(
            parse("{'path': \"/tmp/a\", 'n': 3, 'ok': True, 'x': None, 'l': [1, (2, 'b')]}"),
            Some(json!({"path": "/tmp/a", "n": 3, "ok": true, "x": null, "l": [1, [2, "b"]]}))
        );
        assert_eq!(parse("{}"), Some(json!({})));
        assert_eq!(parse("{'a': 'it\\'s'}"), Some(json!({"a": "it's"})));
        assert_eq!(parse("not a literal"), None);
    }

    #[test]
    fn parses_call_arguments() {
        assert_eq!(
            kwargs("query='text editor'"),
            Some(json!({"query": "text editor"}))
        );
        assert_eq!(
            kwargs("users=['Alice', 'John'], id = 20231018183200"),
            Some(json!({"users": ["Alice", "John"], "id": 20_231_018_183_200_i64}))
        );
        assert_eq!(
            kwargs("'item': 3, state: 'done'"),
            Some(json!({"item": 3, "state": "done"}))
        );
        assert_eq!(kwargs("last_chat_time < '2023-09-13'"), None);
        assert_eq!(kwargs("'positional'"), None);
    }

    #[test]
    fn rejects_deeply_nested_containers() {
        let deep_list = format!("{}{}", "[".repeat(512), "]".repeat(512));
        assert_eq!(parse(&deep_list), None);
        let deep_dict = format!(
            "{}{}",
            "{'a':".repeat(512),
            "1".to_owned() + &"}".repeat(512)
        );
        assert_eq!(parse(&deep_dict), None);
        let ok = format!("{}1{}", "[".repeat(16), "]".repeat(16));
        assert!(parse(&ok).is_some());
    }

    #[test]
    fn decodes_python_unicode_hex_escapes_and_triple_quotes() {
        assert_eq!(
            parse(r"{'msg': 'it\u2019s \x27ok\x27', 'emoji': '\U0001f600'}"),
            Some(json!({"msg": "it\u{2019}s 'ok'", "emoji": "\u{1f600}"}))
        );
        assert_eq!(
            parse("{'body': '''line 1\n'quoted'\nline 2'''}"),
            Some(json!({"body": "line 1\n'quoted'\nline 2"}))
        );
    }
}
