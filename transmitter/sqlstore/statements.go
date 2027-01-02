package sqlstore

import (
	"strconv"
	"strings"

	"github.com/easyssf/easyssf-go/sqlcore"
)

// the columns of the tables, in the order of an insert
var (
	outboxColumns = []string{"ID", "KIND", "ISSUER_KEY", "ISSUER", "OWNER_KEY", "OWNER_NAME", "CONTAINER", "DEDUP_KEY", "CORRELATION_ID",
		"ENTRY_TYPE", "STATUS", "PAYLOAD", "METADATA", "ATTEMPTS", "NEXT_ATTEMPT_AT", "LAST_ERROR", "DEAD_LETTER_CAUSE", "CREATED_AT",
		"SETTLED_AT", "CLAIM_TOKEN", "CLAIMED_UNTIL"}
	streamColumns = []string{"ISSUER_KEY", "STREAM_ID", "ISSUER", "RECEIVER_KEY", "RECEIVER", "STATUS", "STATUS_REASON", "CONFIGURATION",
		"REQUEST", "ATTRIBUTES", "CREATED_AT", "UPDATED_AT", "LAST_ACTIVITY_AT", "GENERATION"}
	subjectColumns = []string{"ISSUER_KEY", "SUBJECT_KEY", "STREAM_ID", "KIND", "SUBJECT"}
	lockColumns    = []string{"NAME_KEY", "NAME", "HOLDER", "LOCKED_UNTIL"}
)

const (
	outboxSelect = "SELECT ID, KIND, ISSUER, OWNER_NAME, CONTAINER, CORRELATION_ID, ENTRY_TYPE," +
		" STATUS, PAYLOAD, METADATA, ATTEMPTS, NEXT_ATTEMPT_AT, LAST_ERROR, DEAD_LETTER_CAUSE, CREATED_AT, SETTLED_AT," +
		" CLAIM_TOKEN, CLAIMED_UNTIL FROM "
	outboxQueued    = "('PENDING', 'HELD')"
	outboxTerminal  = "('DELIVERED', 'DEAD_LETTER')"
	outboxUnclaimed = "CLAIM_TOKEN = NULL, CLAIMED_UNTIL = NULL"
	outboxExpired   = " AND STATUS IN " + outboxQueued + " AND CREATED_AT < ? AND (CLAIM_TOKEN IS NULL OR CLAIMED_UNTIL <= ?)"
	streamSelect    = "SELECT STREAM_ID, RECEIVER, STATUS, STATUS_REASON, CONFIGURATION, REQUEST," +
		" ATTRIBUTES, CREATED_AT, UPDATED_AT, LAST_ACTIVITY_AT, GENERATION FROM "
)

// statements are the SQL statements of the stores, those of SsfTransmitterJdbcStatements of
// the Java library: plain SQL with ? placeholders, but for the two the databases differ in,
// see insertIgnoringDuplicates and outboxClaimHeads.
type statements struct {
	prefix string
	// postgres says whether the database is PostgreSQL, the one of the known databases with
	// SQL of its own (SsfJdbcDialect.POSTGRESQL in Java)
	postgres bool
}

func newStatements(ops *sqlcore.Operations, prefix string) statements {
	// refused here if it is not a name, and not with the first statement
	Tables(prefix)
	return statements{prefix: prefix, postgres: strings.EqualFold(ops.Dialect().ProductName, "PostgreSQL")}
}

func placeholders(count int) string {
	return strings.TrimSuffix(strings.Repeat("?, ", count), ", ")
}

// insertIgnoringDuplicates is an insert that leaves a row that is there as it is. On
// PostgreSQL it says so itself: a statement that fails there ends the transaction it is in.
// Elsewhere the duplicate is an error the store catches.
func (s statements) insertIgnoringDuplicates(table string, columns, keyColumns []string) string {
	insert := "INSERT INTO " + table + " (" + strings.Join(columns, ", ") + ") VALUES (" + placeholders(len(columns)) + ")"
	if s.postgres {
		insert += " ON CONFLICT (" + strings.Join(keyColumns, ", ") + ") DO NOTHING"
	}
	return insert
}

func (s statements) outboxTable() string   { return OutboxTable(s.prefix) }
func (s statements) streamTable() string   { return StreamTable(s.prefix) }
func (s statements) subjectTable() string  { return StreamSubjectTable(s.prefix) }
func (s statements) lockTable() string     { return LockTable(s.prefix) }
func (s statements) receiverTable() string { return ReceiverTable(s.prefix) }

func (s statements) outboxSettle(changes string) string {
	return "UPDATE " + s.outboxTable() + " SET " + changes + ", " + outboxUnclaimed + " WHERE ID = ? AND CLAIM_TOKEN = ? AND STATUS = 'PENDING'"
}

func forIssuer(named bool, column string) string {
	if named {
		return " AND " + column + " = ?"
	}
	return ""
}

// ---- the outbox

func (s statements) outboxInsert() string {
	return s.insertIgnoringDuplicates(s.outboxTable(), outboxColumns, []string{"DEDUP_KEY"})
}

func (s statements) outboxSelectByID() string {
	return outboxSelect + s.outboxTable() + " WHERE ID = ?"
}

func (s statements) outboxSelectByDedupKey() string {
	return outboxSelect + s.outboxTable() + " WHERE DEDUP_KEY = ?"
}

func (s statements) outboxSelectBusyOwners() string {
	// only an entry that waits is claimed, and every statement that changes the status takes
	// the claim away: saying so lets the database look at the entries that wait alone, and
	// not at every delivered one of the kind
	return "SELECT DISTINCT OWNER_KEY FROM " + s.outboxTable() +
		" WHERE KIND = ? AND STATUS = 'PENDING' AND CLAIM_TOKEN IS NOT NULL AND CLAIM_TOKEN <> ? AND CLAIMED_UNTIL > ?"
}

func (s statements) outboxSelectDue(issuer bool) string {
	return outboxSelect + s.outboxTable() + " WHERE KIND = ? AND STATUS = 'PENDING' AND NEXT_ATTEMPT_AT <= ?" +
		" AND (CLAIM_TOKEN IS NULL OR CLAIMED_UNTIL <= ?)" + forIssuer(issuer, "ISSUER_KEY") + " ORDER BY CREATED_AT, ID"
}

// outboxClaim takes one entry for a tick if it is still pending, unclaimed and of the kind the
// tick delivers; of two that try, one changes a row. The kind, as the entry was read before
// and may have gone the way of its stream since: a tick that pushes would hold an entry that
// is to be fetched, which nothing moves while it is held. Parameters: CLAIM_TOKEN,
// CLAIMED_UNTIL, ID, KIND, now.
func (s statements) outboxClaim() string {
	return "UPDATE " + s.outboxTable() + " SET CLAIM_TOKEN = ?, CLAIMED_UNTIL = ? WHERE ID = ? AND KIND = ?" +
		" AND STATUS = 'PENDING' AND (CLAIM_TOKEN IS NULL OR CLAIMED_UNTIL <= ?)"
}

func (s statements) outboxSelectHeads(issuer bool, excludedOwners int) string {
	excluded := ""
	if excludedOwners > 0 {
		excluded = " AND o.OWNER_KEY NOT IN (" + placeholders(excludedOwners) + ")"
	}
	return "SELECT o.ID FROM " + s.outboxTable() + " o WHERE o.KIND = ? AND o.STATUS = 'PENDING' AND o.NEXT_ATTEMPT_AT <= ?" +
		" AND (o.CLAIM_TOKEN IS NULL OR o.CLAIMED_UNTIL <= ?)" + forIssuer(issuer, "o.ISSUER_KEY") + excluded +
		// nothing of an owner that has an entry under way, and of the others the oldest due
		// entry only: no older one that is due as well
		" AND NOT EXISTS (SELECT 1 FROM " + s.outboxTable() + " b WHERE b.KIND = o.KIND" +
		" AND b.OWNER_KEY = o.OWNER_KEY AND b.STATUS = 'PENDING' AND ((b.CLAIM_TOKEN IS NOT NULL" +
		" AND b.CLAIMED_UNTIL > ?) OR (b.NEXT_ATTEMPT_AT <= ? AND (b.CREATED_AT < o.CREATED_AT" +
		" OR (b.CREATED_AT = o.CREATED_AT AND b.ID < o.ID))))) ORDER BY o.CREATED_AT, o.ID"
}

// outboxClaimHeads claims the heads in one statement that passes over the rows another node
// is taking, where the database can: PostgreSQL. "" for a database that cannot, where the
// heads are read and claimed one by one.
func (s statements) outboxClaimHeads(issuer bool, excludedOwners, limit int) string {
	if !s.postgres {
		return ""
	}
	return "UPDATE " + s.outboxTable() + " SET CLAIM_TOKEN = ?, CLAIMED_UNTIL = ? WHERE ID IN (" + s.outboxSelectHeads(issuer, excludedOwners) +
		" LIMIT " + strconv.Itoa(limit) + " FOR UPDATE OF o SKIP LOCKED)"
}

func (s statements) outboxSelectClaimedBy() string {
	return outboxSelect + s.outboxTable() + " WHERE KIND = ? AND CLAIM_TOKEN = ? AND CLAIMED_UNTIL = ? AND STATUS = 'PENDING' ORDER BY CREATED_AT, ID"
}

func (s statements) outboxSelectClaimed() string {
	return outboxSelect + s.outboxTable() + " WHERE ID = ? AND CLAIM_TOKEN = ? AND STATUS = 'PENDING'"
}

func (s statements) outboxMarkDelivered() string {
	return s.outboxSettle("STATUS = 'DELIVERED', ATTEMPTS = ATTEMPTS + 1, SETTLED_AT = ?, LAST_ERROR = NULL")
}

func (s statements) outboxRecordFailure() string {
	return s.outboxSettle("ATTEMPTS = ATTEMPTS + 1, NEXT_ATTEMPT_AT = ?, LAST_ERROR = ?")
}

func (s statements) outboxDefer() string {
	return s.outboxSettle("NEXT_ATTEMPT_AT = ?, LAST_ERROR = ?")
}

func (s statements) outboxMarkDeadLetter() string {
	return s.outboxSettle("STATUS = 'DEAD_LETTER', ATTEMPTS = ATTEMPTS + ?, LAST_ERROR = ?, DEAD_LETTER_CAUSE = ?, SETTLED_AT = ?")
}

func (s statements) outboxReleaseClaim() string {
	return "UPDATE " + s.outboxTable() + " SET " + outboxUnclaimed + " WHERE ID = ? AND CLAIM_TOKEN = ?"
}

func exceptTypes(count int) string {
	if count == 0 {
		return ""
	}
	return " AND (ENTRY_TYPE IS NULL OR ENTRY_TYPE NOT IN (" + placeholders(count) + "))"
}

// outboxHold holds what is pending for an owner and no tick holds, but for entries of some
// types. Parameters: KIND, OWNER_KEY, now, the types.
func (s statements) outboxHold(except int) string {
	return s.outboxHoldWhere() + " AND (CLAIM_TOKEN IS NULL OR CLAIMED_UNTIL <= ?)" + exceptTypes(except)
}

// outboxHoldClaimed holds what is pending for an owner, what a tick holds included, which is
// no tick's afterwards, but for entries of some types. Parameters: KIND, OWNER_KEY, the types.
func (s statements) outboxHoldClaimed(except int) string {
	return s.outboxHoldWhere() + exceptTypes(except)
}

func (s statements) outboxHoldWhere() string {
	return "UPDATE " + s.outboxTable() + " SET STATUS = 'HELD', " + outboxUnclaimed + " WHERE KIND = ? AND OWNER_KEY = ? AND STATUS = 'PENDING'"
}

func (s statements) outboxRelease() string {
	return "UPDATE " + s.outboxTable() + " SET STATUS = 'PENDING', NEXT_ATTEMPT_AT = ? WHERE KIND = ? AND OWNER_KEY = ? AND STATUS = 'HELD'"
}

func (s statements) outboxDiscardQueued(except int) string {
	return "DELETE FROM " + s.outboxTable() + " WHERE KIND = ? AND OWNER_KEY = ? AND STATUS IN " + outboxQueued + exceptTypes(except)
}

// outboxChangeKind moves what waits for an owner and no tick holds to another kind.
// Parameters: the new KIND, the KIND until now, OWNER_KEY, now.
func (s statements) outboxChangeKind() string {
	return s.outboxHandOver() + " AND (CLAIM_TOKEN IS NULL OR CLAIMED_UNTIL <= ?)"
}

// outboxHandOver moves what waits for an owner to another kind, what a tick holds included,
// which is no tick's afterwards. Parameters: the new KIND, the KIND until now, OWNER_KEY.
func (s statements) outboxHandOver() string {
	return "UPDATE " + s.outboxTable() + " SET KIND = ?, " + outboxUnclaimed + " WHERE KIND = ? AND OWNER_KEY = ? AND STATUS IN " + outboxQueued
}

func (s statements) outboxSelectPending() string {
	return outboxSelect + s.outboxTable() + " WHERE KIND = ? AND OWNER_KEY = ? AND STATUS = 'PENDING' ORDER BY CREATED_AT, ID"
}

func (s statements) outboxCount() string {
	return "SELECT COUNT(*) FROM " + s.outboxTable() + " WHERE KIND = ? AND OWNER_KEY = ? AND STATUS = ?"
}

func (s statements) outboxAcknowledge() string {
	return "UPDATE " + s.outboxTable() + " SET STATUS = 'DELIVERED', SETTLED_AT = ?, LAST_ERROR = NULL, " + outboxUnclaimed +
		" WHERE DEDUP_KEY = ? AND KIND = ? AND STATUS = 'PENDING'"
}

func (s statements) outboxReject() string {
	return "UPDATE " + s.outboxTable() + " SET STATUS = 'DEAD_LETTER', LAST_ERROR = ?, SETTLED_AT = ?, DEAD_LETTER_CAUSE = 'RECEIVER_ERROR', " +
		outboxUnclaimed + " WHERE DEDUP_KEY = ? AND KIND = ? AND STATUS = 'PENDING'"
}

func (s statements) outboxSelectExpired(issuer bool) string {
	return "SELECT ID FROM " + s.outboxTable() + " WHERE KIND = ?" + outboxExpired + forIssuer(issuer, "ISSUER_KEY") + " ORDER BY CREATED_AT, ID"
}

// outboxExpire gives up one entry that waited too long, if it still is of the kind it was read
// with: it may have gone the way of its stream since, to a kind whose entries may wait longer.
// Parameters: LAST_ERROR, SETTLED_AT, ID, KIND, the age, now.
func (s statements) outboxExpire() string {
	return "UPDATE " + s.outboxTable() + " SET STATUS = 'DEAD_LETTER', LAST_ERROR = ?, SETTLED_AT = ?, DEAD_LETTER_CAUSE = 'PENDING_MAX_AGE', " +
		outboxUnclaimed + " WHERE ID = ? AND KIND = ?" + outboxExpired
}

func (s statements) outboxPurge(issuer bool) string {
	return "DELETE FROM " + s.outboxTable() + " WHERE KIND = ? AND STATUS = ? AND SETTLED_AT < ?" + forIssuer(issuer, "ISSUER_KEY")
}

func (s statements) outboxRequeue() string {
	return "UPDATE " + s.outboxTable() + " SET STATUS = 'PENDING', ATTEMPTS = 0, CREATED_AT = ?, NEXT_ATTEMPT_AT = ?," +
		" SETTLED_AT = NULL, LAST_ERROR = NULL, DEAD_LETTER_CAUSE = NULL, " + outboxUnclaimed + " WHERE ID = ? AND KIND = ? AND STATUS IN " + outboxTerminal
}

func (s statements) outboxSelectByStatus(issuer bool) string {
	return outboxSelect + s.outboxTable() + " WHERE KIND = ? AND STATUS = ?" + forIssuer(issuer, "ISSUER_KEY") + " ORDER BY CREATED_AT, ID"
}

func (s statements) outboxDelete() string {
	return "DELETE FROM " + s.outboxTable() + " WHERE ID = ? AND KIND = ?"
}

func (s statements) outboxCountByStatus(issuer bool) string {
	return "SELECT STATUS, COUNT(*) FROM " + s.outboxTable() + " WHERE KIND = ?" + forIssuer(issuer, "ISSUER_KEY") + " GROUP BY STATUS"
}

// ---- the streams

func (s statements) streamSelect() string {
	return streamSelect + s.streamTable() + " WHERE ISSUER_KEY = ? AND STREAM_ID = ?"
}

func (s statements) streamSelectByReceiver() string {
	return streamSelect + s.streamTable() + " WHERE ISSUER_KEY = ? AND RECEIVER_KEY = ? ORDER BY CREATED_AT, STREAM_ID"
}

func (s statements) streamSelectAll() string {
	return streamSelect + s.streamTable() + " WHERE ISSUER_KEY = ? ORDER BY CREATED_AT, STREAM_ID"
}

func (s statements) streamInsert() string {
	return s.insertIgnoringDuplicates(s.streamTable(), streamColumns, []string{"ISSUER_KEY", "STREAM_ID"})
}

func (s statements) streamUpdate() string {
	return "UPDATE " + s.streamTable() + " SET RECEIVER_KEY = ?, RECEIVER = ?, STATUS = ?, STATUS_REASON = ?," +
		" CONFIGURATION = ?, REQUEST = ?, ATTRIBUTES = ?, CREATED_AT = ?, UPDATED_AT = ?, GENERATION = ? WHERE ISSUER_KEY = ? AND STREAM_ID = ?"
}

func (s statements) streamTouch() string {
	return "UPDATE " + s.streamTable() + " SET LAST_ACTIVITY_AT = ? WHERE ISSUER_KEY = ? AND STREAM_ID = ?"
}

func (s statements) streamDelete() string {
	return "DELETE FROM " + s.streamTable() + " WHERE ISSUER_KEY = ? AND STREAM_ID = ?"
}

// ---- the receivers

// receiverColumns are the columns of the receiver table, in the order receiverInsert sets
// them.
var receiverColumns = []string{"ISSUER_KEY", "NAME_KEY", "ISSUER", "NAME", "CLIENT_KEY", "REGISTRATION"}

func (s statements) receiverSelectByName() string {
	return "SELECT REGISTRATION FROM " + s.receiverTable() + " WHERE ISSUER_KEY = ? AND NAME_KEY = ?"
}

func (s statements) receiverSelectByClient() string {
	return "SELECT REGISTRATION FROM " + s.receiverTable() + " WHERE ISSUER_KEY = ? AND CLIENT_KEY = ?"
}

func (s statements) receiverSelectAll() string {
	return "SELECT REGISTRATION FROM " + s.receiverTable() + " WHERE ISSUER_KEY = ? ORDER BY NAME"
}

func (s statements) receiverUpdate() string {
	return "UPDATE " + s.receiverTable() + " SET CLIENT_KEY = ?, REGISTRATION = ? WHERE ISSUER_KEY = ? AND NAME_KEY = ?"
}

func (s statements) receiverInsert() string {
	return s.insertIgnoringDuplicates(s.receiverTable(), receiverColumns, []string{"ISSUER_KEY", "NAME_KEY"})
}

func (s statements) receiverDelete() string {
	return "DELETE FROM " + s.receiverTable() + " WHERE ISSUER_KEY = ? AND NAME_KEY = ?"
}

// ---- the subjects of the streams

func (s statements) subjectInsert() string {
	return s.insertIgnoringDuplicates(s.subjectTable(), subjectColumns, []string{"ISSUER_KEY", "SUBJECT_KEY", "STREAM_ID"})
}

func (s statements) subjectUpdateKind() string {
	return "UPDATE " + s.subjectTable() + " SET KIND = ? WHERE ISSUER_KEY = ? AND SUBJECT_KEY = ? AND STREAM_ID = ?"
}

func (s statements) subjectDelete() string {
	return "DELETE FROM " + s.subjectTable() + " WHERE ISSUER_KEY = ? AND SUBJECT_KEY = ? AND STREAM_ID = ?"
}

func (s statements) subjectSelectStreams(subjects int) string {
	return "SELECT DISTINCT STREAM_ID FROM " + s.subjectTable() + " WHERE ISSUER_KEY = ? AND KIND = ? AND SUBJECT_KEY IN (" + placeholders(subjects) + ")"
}

func (s statements) subjectDeleteOfStream() string {
	return "DELETE FROM " + s.subjectTable() + " WHERE ISSUER_KEY = ? AND STREAM_ID = ?"
}

// ---- the lock

func (s statements) lockAcquire() string {
	return "UPDATE " + s.lockTable() + " SET HOLDER = ?, LOCKED_UNTIL = ? WHERE NAME_KEY = ? AND (HOLDER = ? OR LOCKED_UNTIL <= ?)"
}

func (s statements) lockInsert() string {
	return s.insertIgnoringDuplicates(s.lockTable(), lockColumns, []string{"NAME_KEY"})
}

func (s statements) lockSelect() string {
	return "SELECT HOLDER, LOCKED_UNTIL FROM " + s.lockTable() + " WHERE NAME_KEY = ?"
}

func (s statements) lockRelease() string {
	return "UPDATE " + s.lockTable() + " SET LOCKED_UNTIL = 0 WHERE NAME_KEY = ? AND HOLDER = ?"
}
