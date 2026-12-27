//! Text of strangers, made safe to look at.

use std::borrow::Cow;
use std::fmt::Write;

/// Whether a character shows itself. What does not can move the text around it, hide in it, or
/// give orders to a terminal.
pub fn is_visible(character: char) -> bool {
    !character.is_control()
        && !matches!(character,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
            | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{e0000}'..='\u{e0fff}')
}

/// Shows every invisible character as its code, on one line.
pub fn visible(text: &str) -> Cow<'_, str> {
    if text.chars().all(is_visible) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for character in text.chars() {
        match character {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            character if is_visible(character) => out.push(character),
            character => _ = write!(out, "\\u{{{:x}}}", u32::from(character)),
        }
    }
    Cow::Owned(out)
}

/// The same for bytes, where what is not UTF-8 becomes the sign for that.
pub fn visible_bytes(bytes: &[u8]) -> String {
    visible(&String::from_utf8_lossy(bytes)).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shows_what_hides() {
        assert_eq!(visible("plain \u{e9} \u{65e5}"), "plain \u{e9} \u{65e5}");
        assert!(matches!(visible("plain"), Cow::Borrowed(_)));
        assert_eq!(visible("a\x1b[2Jb\nc\td"), "a\\u{1b}[2Jb\\nc\\td");
        assert_eq!(
            visible("a\u{202e}b\u{200b}c\u{85}"),
            "a\\u{202e}b\\u{200b}c\\u{85}"
        );
        assert_eq!(visible_bytes(b"a\xff\x07"), "a\u{fffd}\\u{7}");
    }
}
