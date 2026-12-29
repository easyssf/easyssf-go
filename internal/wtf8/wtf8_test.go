package wtf8_test

import (
	"encoding/json"
	"testing"
	"unicode/utf8"

	"github.com/easyssf/easyssf-go/internal/wtf8"
	"github.com/easyssf/easyssf-go/ssf"
)

func TestSurrogateWithoutItsPairIsReadAndWrittenAsItCame(t *testing.T) {
	for _, literal := range []string{`"\uD800"`, `"order-\uDFFF-1"`, `"\uD800\uD800"`, `"\uDC00\uD800"`, `"a\uD83Dx"`} {
		text, ok := wtf8.Unquote([]byte(literal))
		if !ok || utf8.ValidString(text) {
			t.Fatalf("%s is kept, and is not text: %q %v", literal, text, ok)
		}
		if written := wtf8.Quote(text); written != literal {
			t.Fatalf("%s was written as %s", literal, written)
		}
		if ssf.IsUnicodeJSON([]byte(`{"jti":`+literal+`}`)) || ssf.IsUnicodeJSON([]byte(`{`+literal+`:1}`)) {
			t.Fatalf("%s is not Unicode", literal)
		}
	}
}

func TestTextIsReadLikeEncodingJSONReadsIt(t *testing.T) {
	for _, literal := range []string{`""`, `"plain"`, `"\uD83D\uDE00"`, `"😀 ü"`, `"a\"b\\c\/d\b\f\n\r\t"`, `"\u0000"`, `"\u00e9\u00E9"`} {
		var expected string
		if err := json.Unmarshal([]byte(literal), &expected); err != nil {
			t.Fatal(err)
		}
		text, ok := wtf8.Unquote([]byte(literal))
		if !ok || text != expected {
			t.Fatalf("%s: %q, expected %q", literal, text, expected)
		}
		var back string
		if err := json.Unmarshal(wtf8.AppendQuote(nil, text), &back); err != nil || back != expected {
			t.Fatalf("%s is written as %s", literal, wtf8.Quote(text))
		}
		if !ssf.IsUnicodeJSON([]byte(`[` + literal + `]`)) {
			t.Fatalf("%s is Unicode", literal)
		}
	}
	for _, literal := range []string{``, `"`, `plain`, `"a"b"`, `"\x"`, `"\u12"`, "\"a\nb\"", `"\"`} {
		if _, ok := wtf8.Unquote([]byte(literal)); ok {
			t.Fatalf("%s is not a JSON string", literal)
		}
	}
}

func TestMembersOfAnObjectComeInTheOrderOfTheDocument(t *testing.T) {
	members, err := wtf8.ObjectMembers([]byte(` { "b" : "1" , "\uD800":{"x":[1,2]},
		"a":null } `))
	if err != nil || len(members) != 3 {
		t.Fatalf("%v %v", members, err)
	}
	if members[0].Name != "b" || string(members[0].Value) != `"1"` || wtf8.Quote(members[1].Name) != `"\uD800"` ||
		string(members[1].Value) != `{"x":[1,2]}` || members[2].Name != "a" {
		t.Fatalf("%q", members)
	}
	if empty, err := wtf8.ObjectMembers([]byte(`{}`)); err != nil || len(empty) != 0 {
		t.Fatal("an empty object has no members")
	}
	for _, document := range []string{``, `[]`, `"a"`, `{"a":1`, `{"a":1} x`, `{"a"}`} {
		if _, err := wtf8.ObjectMembers([]byte(document)); err == nil {
			t.Fatalf("%s is not a JSON object", document)
		}
	}
	if jti, ok := wtf8.StringMember([]byte(`{"jti":"a","iss":"i","jti":"\uD800"}`), "jti"); !ok || wtf8.Quote(jti) != `"\uD800"` {
		t.Fatal("the last member of a name counts")
	}
	if _, ok := wtf8.StringMember([]byte(`{"jti":1}`), "jti"); ok {
		t.Fatal("not a string")
	}
}

func TestStorableReplacesWhatADatabaseDoesNotKeep(t *testing.T) {
	lone, _ := wtf8.Unquote([]byte(`"order-\uD800-2"`))
	if stored := wtf8.Storable(lone); stored != "order-\uFFFD-2" {
		t.Fatalf("%q", stored)
	}
	if stored := wtf8.Storable("order-\x00-1 \xff"); stored != "order-\uFFFD-1 \uFFFD" {
		t.Fatalf("%q", stored)
	}
	if text := "fine 😀"; wtf8.Storable(text) != text {
		t.Fatal("text stays")
	}
}
