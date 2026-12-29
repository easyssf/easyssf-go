package ssf

import (
	"strings"
	"unicode/utf8"
)

// Text that is not Unicode. A JSON document may hold an escaped surrogate without its pair,
// "\uD800" (RFC 8259, section 8.2). A Go string cannot keep it: encoding/json reads it as
// U+FFFD, the replacement character, without an error, so that an identifier is no longer the
// one that was received, and two that differ only in such escapes become the same. What the
// Java library asks of a String (SsfUnicode.isWellFormed) is therefore asked of the JSON text
// here, before it is decoded: IsUnicodeJSON.

// IsUnicode reports whether the text is Unicode: valid UTF-8. Text decoded from JSON always is,
// see IsUnicodeJSON for what it was before.
func IsUnicode(text string) bool { return utf8.ValidString(text) }

// IsUnicodeJSON reports whether the text of a JSON document is Unicode: it is valid UTF-8 and
// every surrogate that a string of it escapes has its pair, a high one (\uD800 to \uDBFF)
// directly followed by a low one (\uDC00 to \uDFFF). It is false as well for an escape that is
// cut off. Whether the document is JSON is not checked; for the header and the claims of a SET
// before they are decoded, where encoding/json would replace an unpaired surrogate by U+FFFD
// and say nothing.
func IsUnicodeJSON(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	inString := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !inString {
			inString = c == '"'
			continue
		}
		switch c {
		case '"':
			inString = false
		case '\\':
			i++
			if i >= len(data) {
				return false
			}
			if data[i] != 'u' {
				continue
			}
			unit, ok := hex4(data, i+1)
			if !ok {
				return false
			}
			i += 4
			switch {
			case unit >= 0xD800 && unit <= 0xDBFF:
				// a high surrogate: the low one has to follow as an escape of its own
				if i+2 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
					return false
				}
				low, ok := hex4(data, i+3)
				if !ok || low < 0xDC00 || low > 0xDFFF {
					return false
				}
				i += 6
			case unit >= 0xDC00 && unit <= 0xDFFF:
				return false
			}
		}
	}
	return true
}

// replacement is U+FFFD, the replacement character.
const replacement = "\uFFFD"

func hex4(data []byte, from int) (unit int, ok bool) {
	if from+4 > len(data) {
		return 0, false
	}
	for _, c := range data[from : from+4] {
		unit <<= 4
		switch {
		case c >= '0' && c <= '9':
			unit |= int(c - '0')
		case c >= 'a' && c <= 'f':
			unit |= int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			unit |= int(c-'A') + 10
		default:
			return 0, false
		}
	}
	return unit, true
}

// Storable makes text for a person, a log message or the description of an error, fit for a
// database: U+0000, which is Unicode but which PostgreSQL takes in no text column, and every
// byte sequence that is not UTF-8 become U+FFFD, the replacement character. Not for an
// identifier, which would be another one afterwards.
func Storable(text string) string {
	if utf8.ValidString(text) && strings.IndexByte(text, 0) < 0 {
		return text
	}
	return strings.ReplaceAll(strings.ToValidUTF8(text, replacement), "\x00", replacement)
}
