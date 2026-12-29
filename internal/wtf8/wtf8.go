// Package wtf8 keeps text that is not Unicode as it was received. A JSON document may hold an
// escaped surrogate without its pair, "\uD800" (RFC 8259, section 8.2). encoding/json replaces
// it by U+FFFD, so that an identifier with one, the jti of a SET for instance, is another one
// once it was read: it could never be acknowledged as the one the transmitter sent.
//
// The functions here read and write JSON strings without that loss. A surrogate without its pair
// is kept in a Go string as the three bytes UTF-8 would have for it if it were a character
// (generalized UTF-8, 0xED 0xA0..0xBF 0x80..0xBF), which is not valid UTF-8: utf8.ValidString
// tells such a string from text, and AppendQuote writes the escape back.
package wtf8

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"
)

const replacement = "\uFFFD"

// Member is a member of a JSON object: its name, read with Unquote, and its value as it stands
// in the document.
type Member struct {
	Name  string
	Value json.RawMessage
}

// ObjectMembers are the members of a JSON object in the order of the document, the names read
// with Unquote. An error if raw is not a JSON object.
func ObjectMembers(raw []byte) ([]Member, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if opening, err := decoder.Token(); err != nil || opening != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	var members []Member
	for decoder.More() {
		start := decoder.InputOffset()
		if _, err := decoder.Token(); err != nil {
			return nil, err
		}
		// what the decoder skipped before the name: white space and the comma after a value
		literal := bytes.TrimLeft(raw[start:decoder.InputOffset()], " \t\r\n,")
		name, ok := Unquote(literal)
		if !ok {
			return nil, errors.New("the name of a member is not a JSON string")
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		members = append(members, Member{Name: name, Value: value})
	}
	if _, err := decoder.Token(); err != nil {
		return nil, err
	}
	if decoder.More() {
		return nil, errors.New("text after the JSON object")
	}
	return members, nil
}

// StringMember is the member of a JSON object that is a string, read with Unquote; false if raw
// is not an object, has no such member or it is not a string. The last one counts if the name
// is there twice, as for encoding/json.
func StringMember(raw []byte, name string) (string, bool) {
	members, err := ObjectMembers(raw)
	if err != nil {
		return "", false
	}
	for i := len(members) - 1; i >= 0; i-- {
		if members[i].Name == name {
			return Unquote(bytes.TrimSpace(members[i].Value))
		}
	}
	return "", false
}

// Unquote reads a JSON string literal, with its quotes, like encoding/json does, except that an
// escaped surrogate without its pair is kept, see the package comment; false if literal is not
// a JSON string.
func Unquote(literal []byte) (string, bool) {
	if len(literal) < 2 || literal[0] != '"' || literal[len(literal)-1] != '"' {
		return "", false
	}
	in := literal[1 : len(literal)-1]
	out := make([]byte, 0, len(in))
	for i := 0; i < len(in); {
		c := in[i]
		switch {
		case c == '"' || c < 0x20:
			return "", false
		case c != '\\':
			r, size := utf8.DecodeRune(in[i:])
			if r == utf8.RuneError && size == 1 {
				out = append(out, replacement...)
			} else {
				out = append(out, in[i:i+size]...)
			}
			i += size
			continue
		}
		if i+1 >= len(in) {
			return "", false
		}
		switch in[i+1] {
		case '"', '\\', '/':
			out = append(out, in[i+1])
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			r, ok := hex4(in[i+2:])
			if !ok {
				return "", false
			}
			i += 6
			if isHigh(r) && i+1 < len(in) && in[i] == '\\' && in[i+1] == 'u' {
				if low, ok := hex4(in[i+2:]); ok && isLow(low) {
					out = utf8.AppendRune(out, (r-0xD800)<<10+(low-0xDC00)+0x10000)
					i += 6
					continue
				}
			}
			if isHigh(r) || isLow(r) {
				out = append(out, 0xED, 0x80|byte(r>>6&0x3F), 0x80|byte(r&0x3F)) //nolint:gosec // each masked to six bits
			} else {
				out = utf8.AppendRune(out, r)
			}
			continue
		default:
			return "", false
		}
		i += 2
	}
	return string(out), true
}

// AppendQuote appends text as a JSON string literal. A surrogate without its pair, kept as
// Unquote keeps it, is written as the escape it came as, "\uD800"; bytes that are neither that
// nor UTF-8 become U+FFFD, as with encoding/json.
func AppendQuote(dst []byte, text string) []byte {
	const hex = "0123456789ABCDEF"
	dst = append(dst, '"')
	for i := 0; i < len(text); {
		c := text[i]
		if surrogate, ok := surrogateAt(text, i); ok {
			dst = append(dst, '\\', 'u', hex[surrogate>>12], hex[surrogate>>8&0xF], hex[surrogate>>4&0xF], hex[surrogate&0xF])
			i += 3
			continue
		}
		switch {
		case c == '"' || c == '\\':
			dst = append(dst, '\\', c)
			i++
		case c < 0x20:
			dst = append(dst, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xF])
			i++
		case c < utf8.RuneSelf:
			dst = append(dst, c)
			i++
		default:
			r, size := utf8.DecodeRuneInString(text[i:])
			if r == utf8.RuneError && size == 1 {
				dst = append(dst, replacement...)
			} else {
				dst = append(dst, text[i:i+size]...)
			}
			i += size
		}
	}
	return append(dst, '"')
}

// Quote is text as a JSON string literal, see AppendQuote.
func Quote(text string) string { return string(AppendQuote(nil, text)) }

// Storable makes text for a person, a log message or the description of an error, fit for a
// database: U+0000, which is Unicode but which PostgreSQL takes in no text column, and what is
// not Unicode become U+FFFD. Not for an identifier, which would be another one afterwards.
func Storable(text string) string {
	if utf8.ValidString(text) && !strings.Contains(text, "\x00") {
		return text
	}
	var out strings.Builder
	for i := 0; i < len(text); {
		if _, ok := surrogateAt(text, i); ok {
			out.WriteString(replacement)
			i += 3
			continue
		}
		r, size := utf8.DecodeRuneInString(text[i:])
		if (r == utf8.RuneError && size == 1) || r == 0 {
			out.WriteString(replacement)
		} else {
			out.WriteString(text[i : i+size])
		}
		i += size
	}
	return out.String()
}

func surrogateAt(text string, i int) (rune, bool) {
	if i+2 < len(text) && text[i] == 0xED && text[i+1] >= 0xA0 && text[i+1] <= 0xBF && text[i+2] >= 0x80 && text[i+2] <= 0xBF {
		return 0xD000 | rune(text[i+1]&0x3F)<<6 | rune(text[i+2]&0x3F), true
	}
	return 0, false
}

func isHigh(r rune) bool { return r >= 0xD800 && r <= 0xDBFF }

func isLow(r rune) bool { return r >= 0xDC00 && r <= 0xDFFF }

func hex4(in []byte) (rune, bool) {
	if len(in) < 4 {
		return 0, false
	}
	var r rune
	for _, c := range in[:4] {
		switch {
		case c >= '0' && c <= '9':
			r = r<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			r = r<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			r = r<<4 | rune(c-'A'+10)
		default:
			return 0, false
		}
	}
	return r, true
}
