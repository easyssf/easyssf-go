package sqlstore

import (
	"strings"
	"testing"
)

// What JdbcSsfTokenRevocationStore.Kept and SsfUnicode of the Java library do, with the values
// the Java library computes: the applications of both share the rows.

func TestTextAColumnCannotKeepIsKeptAsTheHashTheJavaLibraryMakesOfIt(t *testing.T) {
	// the SHA-256 of the UTF-16 code units, the high byte first
	for value, hash := range map[string]string{
		strings.Repeat("s", 300):          "d7461b444dfad14e0f5c7a27f9dda13c04df7eded2f9e1e29b20233a2df268ba",
		"session-\x00-1":                  "c089c5c24d88a11a3e91d519ab9d903b5466e70a841d439cea2fccc1a909795e",
		strings.Repeat("\U0001F600", 128): "69788a834f164ac5a37e97a8c99f435a3f7f49a71cffcdf47a126aca41476fc0",
	} {
		if kept := keep(value); !kept.hashed || kept.text != hash {
			t.Fatalf("%q: %v", value, kept)
		}
	}
	// what fits is kept as it is: 255 UTF-16 code units, which 127 characters outside of the
	// Basic Multilingual Plane are not yet
	for _, value := range []string{"session-1", strings.Repeat("k", 255), strings.Repeat("\U0001F600", 127), "café"} {
		if kept := keep(value); kept.hashed || kept.text != value {
			t.Fatalf("%q: %v", value, kept)
		}
	}
	// text that is not Unicode is told apart, also from the replacement character
	a, b, replaced := keep("\xff"), keep("\xfe"), keep("�")
	if !a.hashed || !b.hashed || a == b || replaced.hashed || len(a.text) != 64 {
		t.Fatalf("%v %v %v", a, b, replaced)
	}
	if kindOf("SESSION", kept{}, kept{}) != "SESSION" || kindOf("SESSION", a, kept{}) != "SESSION/ISS" || kindOf("SUBJECT", kept{}, a) != "SUBJECT/ID" ||
		kindOf("SUBJECT", a, b) != "SUBJECT/ISS+ID" {
		t.Fatal("kinds")
	}
}

func TestTextForAPersonIsCutBetweenCharactersAndKeptWithoutWhatADatabaseRefuses(t *testing.T) {
	for _, c := range []struct {
		text     string
		max      int
		expected string
	}{
		{"abc", 3, "abc"}, {"abcd", 3, "abc"}, {"", 3, ""},
		// half a pair of surrogates is what Java is left with, and replaces
		{"ab\U0001F600", 3, "ab�"}, {"ab\U0001F600", 4, "ab\U0001F600"}, {"a\U0001F600b", 3, "a\U0001F600"},
		{"ééé", 2, "éé"},
	} {
		if actual := cut(c.text, c.max); actual != c.expected {
			t.Fatalf("%q at %d: %q", c.text, c.max, actual)
		}
	}
	for text, expected := range map[string]string{"plain": "plain", "a\x00b": "a�b", "a\xffb": "a�b", "a\xff\xfeb": "a��b", "\U0001F600": "\U0001F600"} {
		if actual := storable(text); actual != expected {
			t.Fatalf("%q: %q", text, actual)
		}
	}
}

// JdbcSsfSchemaProbeTests: what the probe of ComparesIdentifiersExactly is compared with

const probeTail = "-tail"

func foldASCII(text string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 32
		}
		return r
	}, text)
}

func TestCollationThatFoldsTheCaseOfASCIILettersOnlyIsFound(t *testing.T) {
	probe := "easyssf-probé" + probeTail
	// NOCASE of SQLite: A is a, and É is not é, so the probe in upper case as a whole is
	// another text for it and says nothing
	found := false
	for _, variant := range probeVariants(probeTail) {
		found = found || foldASCII(variant) == foldASCII(probe)
	}
	if !found || foldASCII(strings.ToUpper(probe)) == foldASCII(probe) {
		t.Fatalf("%q", probeVariants(probeTail))
	}
}

func TestCollationThatFoldsCaseOrAccentsOrSpacesIsFound(t *testing.T) {
	probe := "easyssf-probé" + probeTail
	variants := map[string]bool{}
	for _, variant := range probeVariants(probeTail) {
		if variants[variant] || variant == probe {
			t.Fatalf("%q twice, or the probe itself", variant)
		}
		variants[variant] = true
	}
	for _, expected := range []string{strings.ToUpper(probe), "easyssf-probÉ" + probeTail, "easyssf-probe" + probeTail, probe + " "} {
		if !variants[expected] {
			t.Fatalf("%q is missing", expected)
		}
	}
}

// SsfJdbcKeysTests

func TestTextsThatDifferInASurrogateWithoutItsPairHaveTwoKeys(t *testing.T) {
	// a surrogate without its pair as a Go string of this library keeps it: U+D800, U+D801 and
	// U+DC00 as the three bytes their numbers would have in UTF-8
	d800, d801, dc00 := "a\xed\xa0\x80", "a\xed\xa0\x81", "a\xed\xb0\x80"
	keys := map[string]bool{KeyOfText(d800): true, KeyOfText(d801): true, KeyOfText(dc00): true, KeyOfText("a?"): true, KeyOfText("a�"): true}
	if len(keys) != 5 || Key(d800) == Key("a?") || Key(d800) == Key(d801) {
		t.Fatal("texts that differ in a surrogate without its pair have two keys")
	}
	// the keys of the Java library: it counts such a character as one, and hashes these bytes
	if Key(d800) != KeyOfText("2:"+d800) || utf16Length(d800) != 2 || characterCount(d800) != 2 {
		t.Fatalf("%d %d", utf16Length(d800), characterCount(d800))
	}
	if units := utf16Units(d801 + "\xff\U0001F511"); len(units) != 5 || units[1] != 0xD801 || units[2] != 0xDCFF || units[3] != 0xD83D || units[4] != 0xDD11 {
		t.Fatalf("%x", units)
	}
	// text that is Unicode has the key it had, a pair of surrogates among it
	if utf16Length("a\U0001F511") != 3 || characterCount("a\U0001F511") != 2 || Key("\U0001F600") != "24faff1aa9a057446f39662a949f80749f313c976c6deb45a8e6cf41b0c80862" {
		t.Fatal(Key("\U0001F600"))
	}
}
