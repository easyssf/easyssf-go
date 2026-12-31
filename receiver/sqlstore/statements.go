package sqlstore

import "fmt"

// The states of a row of the dedup store.
const (
	// StateInProgress is the state of a SET whose handlers are running.
	StateInProgress = "IN_PROGRESS"
	// StateProcessed is the state of a SET whose handlers are done.
	StateProcessed = "PROCESSED"
)

// StoreStatements are the SQL statements of the stores of the receiver, a field for every
// statement, each with the statement the stores run when nobody says otherwise
// (SsfReceiverJdbcStatements in Java). An installation that needs another statement replaces
// the field: a hint for the optimizer, a table that is partitioned or has columns of its own.
//
//	statements := sqlstore.NewStoreStatements("EASYSSF_")
//	statements.PollAckSelect += " /* a hint */"
//	stores := sqlstore.NewStoresWithStatements(ops, config, statements)
//
// What a statement has to keep: the stores bind the parameters by position, in the order the
// field names them, with ? placeholders that the Dialect rewrites, and read the rows of a
// query by position, in the order of the columns the field names. An insert has to be refused
// for a row that is there, as the stores tell a second delivery and a second instance by that.
// A statement that changes rows names the state a row has to be in, in its WHERE: the stores
// go by the number of rows that were changed to tell whether a claim still is theirs. Leave
// those conditions in.
//
// The statements are the same for every database the stores are tested with. What creates the
// tables, and what checks them, is not part of this: PrepareTable, Migrate and
// RequireExactIdentifiers go by the names of the tables.
type StoreStatements struct {
	// TablePrefix is the prefix of the table names, EASYSSF_ by default: the tables the stores
	// prepare and check are ProcessedSetTable, PollAckTable and RevocationTable of it.
	TablePrefix string

	// ProcessedSetInsert claims a SET. Parameters: ISSUER, JTI, STATE, STATE_CHANGED_AT.
	ProcessedSetInsert string
	// ProcessedSetSelect reads the row of a SET. Parameters: ISSUER, JTI. Columns: STATE,
	// STATE_CHANGED_AT.
	ProcessedSetSelect string
	// ProcessedSetMoveClaim moves the token of a claim forward, for a take-over and a renewal,
	// fenced by the current token. Parameters: the new STATE_CHANGED_AT, ISSUER, JTI, the
	// current STATE_CHANGED_AT.
	ProcessedSetMoveClaim string
	// ProcessedSetMarkProcessed notes the success of the handlers, fenced by the token of the
	// claim. Parameters: the new STATE_CHANGED_AT, ISSUER, JTI, the STATE_CHANGED_AT of the
	// claim.
	ProcessedSetMarkProcessed string
	// ProcessedSetDelete forgets a claim, fenced by its token. Parameters: ISSUER, JTI, the
	// STATE_CHANGED_AT of the claim.
	ProcessedSetDelete string
	// ProcessedSetDeleteExpired removes the SETs that are older than the retention.
	// Parameters: the STATE_CHANGED_AT before which a row goes.
	ProcessedSetDeleteExpired string

	// PollAckInsert records an acknowledgement or an error report. Parameters: ISSUER, JTI,
	// ERROR_CODE, ERROR_DESCRIPTION, RECORDED_AT.
	PollAckInsert string
	// PollAckSelect lists what is owed to a transmitter, oldest first; the limit is applied by
	// reading no further. Parameters: ISSUER. Columns: JTI, ERROR_CODE, ERROR_DESCRIPTION.
	PollAckSelect string
	// PollAckDelete is the statement that removes the given number of entries. Parameters:
	// ISSUER, then one JTI for each.
	PollAckDelete func(jtis int) string
	// PollAckCount counts what is owed to a transmitter. Parameters: ISSUER. Columns: the
	// count.
	PollAckCount string
	// PollAckDeleteExpired removes the entries that are older than the retention. Parameters:
	// the RECORDED_AT before which a row goes.
	PollAckDeleteExpired string

	// RevocationInsert records a revocation. Parameters: KIND, ISSUER, ID, REVOKED_AT,
	// EXPIRES_AT.
	RevocationInsert string
	// RevocationUpdate moves a revocation that is there to a later time; an event that was
	// delivered late changes no row and so does not shorten a more recent revocation. The
	// revocation is kept until the later of the two times it and the row have for that: an
	// instance that began before another one must not shorten what the other one wrote.
	// Parameters: REVOKED_AT, EXPIRES_AT, EXPIRES_AT, KIND, ISSUER, ID, REVOKED_AT.
	RevocationUpdate string
	// RevocationExtend keeps a revocation that is more recent for longer, without changing
	// since when it counts, and never for less long than it is kept already. A row that is
	// older, of the same time, or kept for as long already is not changed. That no row changed
	// therefore does not say that there is none: the store asks with RevocationSelectRow.
	// Parameters: EXPIRES_AT, KIND, ISSUER, ID, REVOKED_AT, EXPIRES_AT.
	RevocationExtend string
	// RevocationSelectRow reads the revocation there is for a session or a subject, whether it
	// still counts or not. For the store to tell, when neither update changed a row, whether
	// the row has what was to be recorded already, a row that is the same included, which a
	// driver that counts changed rows does not count (go-sql-driver/mysql). Parameters: KIND,
	// ISSUER, ID. Columns: REVOKED_AT, EXPIRES_AT.
	RevocationSelectRow string
	// RevocationSelectSession finds the revocation of a session. Parameters: KIND, ISSUER, ID,
	// the EXPIRES_AT after which a row counts. Columns: any, a row says that it is revoked.
	RevocationSelectSession string
	// RevocationSelectRevokedAt reads when a subject was revoked. Parameters: KIND, ISSUER,
	// ID, the EXPIRES_AT after which a row counts. Columns: REVOKED_AT.
	RevocationSelectRevokedAt string
	// RevocationDeleteExpired removes the revocations that expired. Parameters: the
	// EXPIRES_AT up to which a row goes.
	RevocationDeleteExpired string
}

// NewStoreStatements are the statements of the library for a prefix of the table names, see
// DefaultTablePrefix. It panics if the prefix is not valid, see ValidTablePrefix: refused here
// and not with the first statement.
func NewStoreStatements(tablePrefix string) StoreStatements {
	sets, acks, revocations := ProcessedSetTable(tablePrefix), PollAckTable(tablePrefix), RevocationTable(tablePrefix)
	return StoreStatements{
		TablePrefix: tablePrefix,

		ProcessedSetInsert: fmt.Sprintf("INSERT INTO %s (ISSUER, JTI, STATE, STATE_CHANGED_AT) VALUES (?, ?, ?, ?)", sets),
		ProcessedSetSelect: fmt.Sprintf("SELECT STATE, STATE_CHANGED_AT FROM %s WHERE ISSUER = ? AND JTI = ?", sets),
		// a take-over and a renewal both move the claim's token forward, fenced by the current one
		ProcessedSetMoveClaim: fmt.Sprintf("UPDATE %s SET STATE_CHANGED_AT = ? WHERE ISSUER = ? AND JTI = ? AND STATE = '%s' AND STATE_CHANGED_AT = ?", sets, StateInProgress),
		// processed and forget are fenced by the claim's token, the STATE_CHANGED_AT of the claim
		ProcessedSetMarkProcessed: fmt.Sprintf("UPDATE %s SET STATE = '%s', STATE_CHANGED_AT = ? WHERE ISSUER = ? AND JTI = ? AND STATE = '%s' AND STATE_CHANGED_AT = ?", sets, StateProcessed, StateInProgress),
		ProcessedSetDelete:        fmt.Sprintf("DELETE FROM %s WHERE ISSUER = ? AND JTI = ? AND STATE = '%s' AND STATE_CHANGED_AT = ?", sets, StateInProgress),
		ProcessedSetDeleteExpired: fmt.Sprintf("DELETE FROM %s WHERE STATE_CHANGED_AT < ?", sets),

		PollAckInsert: fmt.Sprintf("INSERT INTO %s (ISSUER, JTI, ERROR_CODE, ERROR_DESCRIPTION, RECORDED_AT) VALUES (?, ?, ?, ?, ?)", acks),
		// the limit is applied by reading no further, the SQL for it differs between databases
		PollAckSelect: fmt.Sprintf("SELECT JTI, ERROR_CODE, ERROR_DESCRIPTION FROM %s WHERE ISSUER = ? ORDER BY RECORDED_AT, JTI", acks),
		PollAckDelete: func(jtis int) string {
			return fmt.Sprintf("DELETE FROM %s WHERE ISSUER = ? AND JTI IN (%s)", acks, placeholders(jtis))
		},
		PollAckCount:         fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE ISSUER = ?", acks),
		PollAckDeleteExpired: fmt.Sprintf("DELETE FROM %s WHERE RECORDED_AT < ?", acks),

		RevocationInsert: fmt.Sprintf("INSERT INTO %s (KIND, ISSUER, ID, REVOKED_AT, EXPIRES_AT) VALUES (?, ?, ?, ?, ?)", revocations),
		RevocationUpdate: fmt.Sprintf("UPDATE %s SET REVOKED_AT = ?, EXPIRES_AT = CASE WHEN EXPIRES_AT > ? THEN EXPIRES_AT ELSE ? END WHERE KIND = ? AND ISSUER = ? AND ID = ? AND REVOKED_AT <= ?", revocations),
		// an event delivered late must not shorten a more recent revocation
		RevocationExtend:          fmt.Sprintf("UPDATE %s SET EXPIRES_AT = ? WHERE KIND = ? AND ISSUER = ? AND ID = ? AND REVOKED_AT > ? AND EXPIRES_AT < ?", revocations),
		RevocationSelectRow:       fmt.Sprintf("SELECT REVOKED_AT, EXPIRES_AT FROM %s WHERE KIND = ? AND ISSUER = ? AND ID = ?", revocations),
		RevocationSelectSession:   fmt.Sprintf("SELECT KIND FROM %s WHERE KIND = ? AND ISSUER = ? AND ID = ? AND EXPIRES_AT > ?", revocations),
		RevocationSelectRevokedAt: fmt.Sprintf("SELECT REVOKED_AT FROM %s WHERE KIND = ? AND ISSUER = ? AND ID = ? AND EXPIRES_AT > ?", revocations),
		RevocationDeleteExpired:   fmt.Sprintf("DELETE FROM %s WHERE EXPIRES_AT <= ?", revocations),
	}
}
