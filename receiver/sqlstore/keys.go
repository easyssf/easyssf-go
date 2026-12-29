package sqlstore

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Text as the tables keep it. The Java library measures and hashes text as UTF-16, the
// encoding of its strings, and so does this package wherever a row has to be found by the
// applications of both. A Go string is bytes that are UTF-8 by convention only: bytes that are
// not are to Go what a surrogate without its pair is to Java, text that is not Unicode and that
// no column keeps.

// Key is the key of a row: the SHA-256 of what the row is looked up by, in lower-case hex, 64
// characters (SsfJdbcKeys.of in Java, with the same result). An issuer is a URL of any length,
// which is no column to put a unique index on; and a key that is hex compares the same under
// every collation, where the default ones of MySQL and MariaDB take A for a. The same parts in
// the same order give the same key, and no two lists of parts the same key.
func Key(parts ...string) string {
	var text strings.Builder
	for _, part := range parts {
		// the length, in UTF-16 code units as Java counts them, keeps ("ab", "c") apart from
		// ("a", "bc")
		text.WriteString(strconv.Itoa(utf16Length(part)))
		text.WriteByte(':')
		text.WriteString(part)
	}
	return KeyOfText(text.String())
}

// KeyOfText is the key of a text as it is, a document in a canonical form for instance: the
// SHA-256 of the text in UTF-8, in lower-case hex (SsfJdbcKeys.ofText in Java). A surrogate
// without its pair, which is no Unicode, is hashed as the three bytes its number would have,
// which is how a Go string of this library keeps it and what Java writes for it: two texts that
// differ in such a character have two keys, and the same ones in both libraries.
func KeyOfText(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// utf16Length is the length of the text in UTF-16 code units, which is how the Java library
// and the VARCHAR columns of most databases count. A surrogate without its pair, which Go keeps
// as the three bytes its number would have in UTF-8 (internal/wtf8), counts as the one unit it
// is in Java; any other byte that is not UTF-8 counts as one.
func utf16Length(text string) int {
	length := 0
	for index := 0; index < len(text); {
		if _, ok := surrogateAt(text, index); ok {
			length++
			index += 3
			continue
		}
		r, size := utf8.DecodeRuneInString(text[index:])
		if r >= 0x10000 {
			length += 2
		} else {
			length++
		}
		index += size
	}
	return length
}

// characterCount is the length of the text in characters, code points, as PostgreSQL, MySQL
// and MariaDB count a VARCHAR; a surrogate without its pair and any other byte that is not
// UTF-8 count as one.
func characterCount(text string) int {
	count := 0
	for index := 0; index < len(text); count++ {
		if _, ok := surrogateAt(text, index); ok {
			index += 3
			continue
		}
		_, size := utf8.DecodeRuneInString(text[index:])
		index += size
	}
	return count
}

// surrogateAt is the surrogate U+D800 to U+DFFF that is written at the index as the three bytes
// its number would have in UTF-8, which UTF-8 never has: how a Go string of this library keeps
// a surrogate without its pair (internal/wtf8), and what the Java library hashes for one
// (SsfJdbcKeys.ofText).
func surrogateAt(text string, index int) (uint16, bool) {
	if index+2 >= len(text) || text[index] != 0xED || text[index+1] < 0xA0 || text[index+1] > 0xBF ||
		text[index+2] < 0x80 || text[index+2] > 0xBF {
		return 0, false
	}
	return 0xD000 | uint16(text[index+1]&0x3F)<<6 | uint16(text[index+2]&0x3F), true
}

// utf16Units are the UTF-16 code units of the text. A surrogate without its pair is the unit
// it is in Java. Any other byte that is not UTF-8 becomes the surrogate U+DC80 to U+DCFF that
// carries it, without a pair: such text is not Unicode, and two that differ in such a byte stay
// apart, where the replacement character would make them one.
func utf16Units(text string) []uint16 {
	units := make([]uint16, 0, len(text))
	for index := 0; index < len(text); {
		if unit, ok := surrogateAt(text, index); ok {
			units = append(units, unit)
			index += 3
			continue
		}
		r, size := utf8.DecodeRuneInString(text[index:])
		if r == utf8.RuneError && size == 1 {
			units = append(units, 0xDC00+uint16(text[index]))
		} else {
			units = utf16.AppendRune(units, r)
		}
		index += size
	}
	return units
}

// storable makes text for a person, the description of an error, fit for a database: U+0000,
// which is Unicode but which PostgreSQL takes in no text column, and every byte that is not
// UTF-8 become U+FFFD, the replacement character (SsfUnicode.storable in Java, where the text
// that is not Unicode is a surrogate without its pair). Not for an identifier, which would be
// another one afterwards.
func storable(text string) string {
	if utf8.ValidString(text) && !strings.ContainsRune(text, 0) {
		return text
	}
	var replaced strings.Builder
	replaced.Grow(len(text))
	// ranging over a string yields U+FFFD for every byte that is not UTF-8
	for _, r := range text {
		if r == 0 {
			r = utf8.RuneError
		}
		replaced.WriteRune(r)
	}
	return replaced.String()
}

// cut cuts text to at most max UTF-16 code units, as the Java library does. Java cuts between
// code units and replaces half a surrogate pair that is left by U+FFFD; the result here is the
// same text: a character outside of the Basic Multilingual Plane that does not fit entirely
// becomes U+FFFD.
func cut(text string, maxUnits int) string {
	units := 0
	for index, r := range text {
		width := 1
		if r >= 0x10000 {
			width = 2
		}
		if units+width > maxUnits {
			if units < maxUnits {
				return text[:index] + string(utf8.RuneError)
			}
			return text[:index]
		}
		units += width
	}
	return text
}
