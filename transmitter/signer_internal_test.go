package transmitter

import (
	"errors"
	"strings"
	"testing"
)

// What a parser says of a key that is JSON may quote a value of it: the values of the private
// members are taken out, the longest first, also those of the keys of a set and of the other
// primes of an RSA key.
func TestValuesOfPrivateMembersAreTakenOutOfWhatAParserSays(t *testing.T) {
	jwk := `{"kty":"EC","d":"pr1vate","keys":[{"d":"pr1vate-and-longer","oth":[{"r":"0ther-prime","t":42}]}],"kid":"public"}`
	reason := whyNot([]byte(jwk), errors.New("unexpected pr1vate-and-longer and pr1vate next to 0ther-prime of the key public"))
	if strings.Contains(reason, "pr1vate") || strings.Contains(reason, "0ther-prime") || strings.Count(reason, "(left out)") != 3 || !strings.Contains(reason, "public") {
		t.Fatal(reason)
	}
	for _, noObject := range []string{`{"d":pr1vate}`, `"pr1vate"`, `null`, ``} {
		if reason := whyNot([]byte(noObject), errors.New("stumbled over pr1vate")); reason != "it is no JSON object" {
			t.Fatal(reason)
		}
	}
}
