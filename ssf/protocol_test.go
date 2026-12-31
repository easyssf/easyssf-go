package ssf_test

import (
	"reflect"
	"sort"
	"testing"

	"github.com/easyssf/easyssf-go/ssf"
)

// SsfDeliveryProtocolTests

func TestMembersAreGroupedByTheMessageTheyBelongTo(t *testing.T) {
	sorted := func(members []string) []string {
		copied := append([]string(nil), members...)
		sort.Strings(copied)
		return copied
	}
	// RFC 8936, section 2.2
	if members := sorted(ssf.PollRequestMembers); !reflect.DeepEqual(members, []string{"ack", "maxEvents", "returnImmediately", "setErrs"}) {
		t.Fatalf("%v", members)
	}
	// RFC 8936, section 2.3
	if members := sorted(ssf.PollResponseMembers); !reflect.DeepEqual(members, []string{"moreAvailable", "sets"}) {
		t.Fatalf("%v", members)
	}
	// RFC 8935, section 2.3
	if members := sorted(ssf.ErrorMembers); !reflect.DeepEqual(members, []string{"description", "err"}) {
		t.Fatalf("%v", members)
	}
}

func TestCodeThatIsNotKnownIsNotTaken(t *testing.T) {
	for _, code := range []any{"Bearer eyJhbGciOi", 42, nil, "", "push-credential-123"} {
		if known := ssf.KnownErrorCode(code); known != "" {
			t.Fatalf("%v: %s", code, known)
		}
	}
}

func TestCodesOfTheSpecificationsAndOfEasyssfAreKnown(t *testing.T) {
	for _, code := range []string{"invalid_key", "invalid_token", "invalid_state", "not_found"} {
		if known := ssf.KnownErrorCode(code); known != code {
			t.Fatalf("%s: %s", code, known)
		}
	}
}
