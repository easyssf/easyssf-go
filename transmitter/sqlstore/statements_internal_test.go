package sqlstore

import (
	"strings"
	"testing"
)

// SsfTransmitterJdbcStatementsTests, as far as a statement is not seen from outside

// An index on the kind alone passes the check for a full table scan but still reads every
// delivered entry of the kind on every tick.
func TestBusyOwnersAreLookedUpAmongPendingEntriesOnly(t *testing.T) {
	for _, sql := range []statements{{prefix: "EASYSSF_"}, {prefix: "EASYSSF_", postgres: true}} {
		if statement := sql.outboxSelectBusyOwners(); !strings.Contains(statement, "STATUS = 'PENDING'") {
			t.Fatal(statement)
		}
	}
}
