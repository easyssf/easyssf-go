package ssf_test

import (
	"testing"

	"github.com/easyssf/easyssf-go/ssf"
)

// SsfUnicodeTests, and the loopback tests of SsfTransmitterUriPolicy

const pair = `😀`

func TestTextWithASurrogateThatHasNoPairIsNotUnicode(t *testing.T) {
	for _, document := range []string{
		`{"jti":"a\uD800"}`,
		`{"jti":"\uDC00a"}`,
		`{"jti":"\udc00a"}`,
		// a pair the wrong way round, and a high surrogate followed by another
		`{"jti":"\uDE00\uD83D"}`,
		`{"jti":"\uD83D` + pair + `"}`,
		// a high surrogate followed by something that is no escape
		`{"jti":"\uD83Dx"}`,
		// in a name, in a nested value and in the header of a SET
		`{"\uD800":1}`,
		`{"events":{"e":{"reason":["\uD800"]}}}`,
		`{"kid":"\uDBFF","alg":"RS256"}`,
		// cut off
		`{"jti":"\uD8`,
		`{"jti":"\`,
	} {
		if ssf.IsUnicodeJSON([]byte(document)) {
			t.Fatal(document)
		}
	}
	if ssf.IsUnicodeJSON([]byte("{\"jti\":\"\xed\xa0\x80\"}")) || ssf.IsUnicode("a\xed\xa0\x80") || ssf.IsUnicode("\xff") {
		t.Fatal("a surrogate as it is, which is not UTF-8")
	}
}

func TestTextWithPairedSurrogatesOrNoneIsUnicode(t *testing.T) {
	for _, document := range []string{
		``,
		`{}`,
		`{"jti":"jti-1 ä ` + pair + pair + ` 😀"}`,
		`{"jti":"\uD83D\uDE00 \ud83d\ude00"}`,
		// U+0000 is Unicode, and so is what only looks like an escape
		`{"jti":"\u0000","a":"\\uD800","b":"\\\\","c":"\"\\uDC00"}`,
		// outside of a string nothing is an escape
		`[1, 2.5e3, true, null]`,
	} {
		if !ssf.IsUnicodeJSON([]byte(document)) {
			t.Fatal(document)
		}
	}
	if !ssf.IsUnicode("") || !ssf.IsUnicode("jti-1 ä 😀 \x00") {
		t.Fatal("text")
	}
}

// What IsUnicodeJSON is for: encoding/json reads an unpaired surrogate as U+FFFD and says
// nothing, so two identifiers that differ become one.
func TestDecodedTextDoesNotTellThatASurrogateHadNoPair(t *testing.T) {
	claims, err := ssf.ParseClaims([]byte(`{"jti":"a\uD800","other":"a\uDC00"}`))
	if err != nil || claims["jti"] != "a�" || claims["jti"] != claims["other"] || !ssf.IsUnicode(claims["jti"].(string)) {
		t.Fatalf("%q %v", claims, err)
	}
}

func TestStorableReplacesWhatADatabaseDoesNotKeep(t *testing.T) {
	fine := "jti 'a\tb' 😀 é"
	if ssf.Storable(fine) != fine || ssf.Storable("") != "" {
		t.Fatal("left as it is")
	}
	for text, want := range map[string]string{
		"a\x00b":            "a�b",
		"\xed\xa0\x80a":     "�a",
		"a\xff":             "a�",
		"\x00😀\xed\xb8\x80": "�😀�",
	} {
		if got := ssf.Storable(text); got != want {
			t.Fatalf("%q: %q", text, got)
		}
	}
}

func TestLoopbackIsAnAddressAndNotANameThatLooksLikeOne(t *testing.T) {
	for _, loopback := range []string{"http://localhost:8080/x", "http://LOCALHOST", "http://idp.localhost/", "http://127.0.0.1:9000",
		"http://127.255.255.254", "http://[::1]:8080", "http://[::ffff:127.0.0.1]/"} {
		if !ssf.IsLoopback(mustURL(loopback)) {
			t.Fatal(loopback)
		}
	}
	for _, other := range []string{"http://127.attacker.example", "http://127.0.0.1.example.com", "http://127.1", "http://localhost.example.com",
		"http://10.0.0.1", "http://[::2]", "http://example.com", "/relative"} {
		if ssf.IsLoopback(mustURL(other)) {
			t.Fatal(other)
		}
	}
	if ssf.IsLoopback(nil) {
		t.Fatal("no URL")
	}
	if ssf.URLMember(ssf.Claims{"a": "https://a.example/x"}, "a").Host != "a.example" || ssf.URLMember(ssf.Claims{"a": 1}, "a") != nil ||
		ssf.URLMember(nil, "a") != nil || ssf.URLMember(ssf.Claims{"a": "://"}, "a") != nil {
		t.Fatal("a member that is a URL")
	}
}
