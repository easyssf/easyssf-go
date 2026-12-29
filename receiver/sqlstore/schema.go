package sqlstore

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// The tables of the stores: their DDL, the upgrades of older releases, the check that they
// compare identifiers exactly, and the scripts that ship for a migration tool. The tables are
// those of the Java library easyssf, byte for byte: an application of any of the four libraries
// can share them.

//go:embed schema.sql schema-mysql.sql schema-mariadb.sql migration/*.sql
var sqlFiles embed.FS

// DefaultTablePrefix is the default prefix of the table names.
const DefaultTablePrefix = "EASYSSF_"

// SchemaSQL are the statements that create the tables of this release, with the default table
// prefix, as a script: schema.sql of this package.
var SchemaSQL = mustRead("schema.sql")

// MySQLSchemaSQL are the statements that make MySQL compare the identifiers exactly, to run
// after those of SchemaSQL and on the tables of an installation that exists: schema-mysql.sql
// of this package. See ExactIdentifierStatements for another table prefix.
var MySQLSchemaSQL = mustRead("schema-mysql.sql")

// MariaDBSchemaSQL are the statements that make MariaDB compare the identifiers exactly, to run
// after those of SchemaSQL and on the tables of an installation that exists:
// schema-mariadb.sql of this package.
var MariaDBSchemaSQL = mustRead("schema-mariadb.sql")

// MigrationScript is a migration script as it ships, for a migration tool.
type MigrationScript struct {
	// Name is the file name, as Flyway expects it: V<number>__<topic>.sql, with a variant for a
	// database where its SQL differs (V2__exact_identifiers.mysql.sql), and
	// V<release>__<topic>.sql for the scripts of the releases before the schema had versions.
	Name string
	// SQL is the script, see Statements.
	SQL string
}

// MigrationScripts are the migration scripts of migration/ in the order of their names.
// V1__baseline.sql is the schema of release 0.9.0, where the schema got its versions, and every
// change since is a numbered script; Migrate applies them, and an installation with a
// migration tool of its own runs them from V2 on. The scripts named by a release (V0_1_0 to
// V0_4_0) are the way from the first release to that baseline.
var MigrationScripts = mustReadMigrationScripts()

// migrationNames are the migrations in their order, by the name of their script without the
// suffix. A new one is added at the end and never changed after its release.
var migrationNames = []string{"V1__baseline", "V2__exact_identifiers"}

// Where the statements and the migration scripts are, for messages.
const (
	SchemaLocation        = "schema.sql of receiver/sqlstore (sqlstore.SchemaSQL)"
	MigrationLocation     = "migration/ of receiver/sqlstore (sqlstore.MigrationScripts)"
	MySQLSchemaLocation   = "schema-mysql.sql of receiver/sqlstore (sqlstore.MySQLSchemaSQL)"
	MariaDBSchemaLocation = "schema-mariadb.sql of receiver/sqlstore (sqlstore.MariaDBSchemaSQL)"
)

const (
	processedSet  = "PROCESSED_SET"
	revocation    = "REVOCATION"
	pollAck       = "POLL_ACK"
	schemaVersion = "SCHEMA_VERSION"

	productMySQL   = "MySQL"
	productMariaDB = "MariaDB"
)

func mustRead(name string) string {
	data, err := sqlFiles.ReadFile(name)
	if err != nil {
		panic(err)
	}
	return string(data)
}

func mustReadMigrationScripts() []MigrationScript {
	// in the order of the names, which embed.FS lists them in
	entries, err := sqlFiles.ReadDir("migration")
	if err != nil {
		panic(err)
	}
	scripts := make([]MigrationScript, 0, len(entries))
	for _, entry := range entries {
		scripts = append(scripts, MigrationScript{Name: entry.Name(), SQL: mustRead("migration/" + entry.Name())})
	}
	return scripts
}

// migrationScript is the text of a migration script by its file name; ok is false if there is
// none.
func migrationScript(name string) (script string, ok bool) {
	data, err := sqlFiles.ReadFile("migration/" + name)
	return string(data), err == nil
}

// SchemaUpgrade is a column a current table has and the statement that adds it to a table of an
// older release.
type SchemaUpgrade struct {
	// Column is the name of the column.
	Column string
	// Statement is the ALTER TABLE that adds it, with a default for the rows that exist.
	Statement string
}

// ValidTablePrefix reports whether a table prefix consists of letters, digits, '_' and '.'
// only.
func ValidTablePrefix(prefix string) bool {
	for _, c := range prefix {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func prefixed(prefix, table string) string {
	if !ValidTablePrefix(prefix) {
		panic("sqlstore: the table prefix may only consist of letters, digits, '_' and '.'")
	}
	return prefix + table
}

// ProcessedSetTable is the name of the table of the JTIDedupStore. It panics if the prefix is
// not valid, see ValidTablePrefix.
func ProcessedSetTable(prefix string) string { return prefixed(prefix, processedSet) }

// RevocationTable is the name of the table of the TokenRevocationStore.
func RevocationTable(prefix string) string { return prefixed(prefix, revocation) }

// PollAckTable is the name of the table of the PollAckStore.
func PollAckTable(prefix string) string { return prefixed(prefix, pollAck) }

// SchemaVersionTable is the name of the table that says which migrations a database has seen.
// The rows of the receiver in it are the ones of the component ComponentReceiver: a transmitter
// in the same database, under the same prefix, has its own rows there, and neither applies a
// migration of the other.
func SchemaVersionTable(prefix string) string { return prefixed(prefix, schemaVersion) }

func storeTables(prefix string) []string {
	return []string{ProcessedSetTable(prefix), RevocationTable(prefix), PollAckTable(prefix)}
}

// CreateProcessedSetTable are the statements that create the table of the dedup store.
func CreateProcessedSetTable(prefix string) []string {
	table := ProcessedSetTable(prefix)
	name := strings.ReplaceAll(table, ".", "_")
	return []string{
		fmt.Sprintf("CREATE TABLE %s (\n    ISSUER VARCHAR(255) NOT NULL,\n    JTI VARCHAR(255) NOT NULL,\n    STATE VARCHAR(16) NOT NULL,\n    STATE_CHANGED_AT BIGINT NOT NULL,\n    CONSTRAINT %s_PK PRIMARY KEY (ISSUER, JTI)\n)", table, name),
		fmt.Sprintf("CREATE INDEX %s_IX1 ON %s (STATE_CHANGED_AT)", name, table),
	}
}

// ProcessedSetUpgrades are the columns later releases added to the table of the dedup store:
// STATE in 0.3.0, and STATE_CHANGED_AT in 0.4.0, which is PROCESSED_AT renamed because it records
// the claim as well as the completion.
func ProcessedSetUpgrades(prefix string) []SchemaUpgrade {
	table := ProcessedSetTable(prefix)
	return []SchemaUpgrade{
		{Column: "STATE", Statement: fmt.Sprintf("ALTER TABLE %s ADD STATE VARCHAR(16) DEFAULT 'PROCESSED' NOT NULL", table)},
		{Column: "STATE_CHANGED_AT", Statement: fmt.Sprintf("ALTER TABLE %s RENAME COLUMN PROCESSED_AT TO STATE_CHANGED_AT", table)},
	}
}

// CreateRevocationTable are the statements that create the table of the revocation store.
func CreateRevocationTable(prefix string) []string {
	table := RevocationTable(prefix)
	name := strings.ReplaceAll(table, ".", "_")
	return []string{
		fmt.Sprintf("CREATE TABLE %s (\n    KIND VARCHAR(16) NOT NULL,\n    ISSUER VARCHAR(255) NOT NULL,\n    ID VARCHAR(255) NOT NULL,\n    REVOKED_AT BIGINT NOT NULL,\n    EXPIRES_AT BIGINT NOT NULL,\n    CONSTRAINT %s_PK PRIMARY KEY (KIND, ISSUER, ID)\n)", table, name),
		fmt.Sprintf("CREATE INDEX %s_IX1 ON %s (EXPIRES_AT)", name, table),
	}
}

// CreatePollAckTable are the statements that create the table of the poll acknowledgement
// store.
func CreatePollAckTable(prefix string) []string {
	table := PollAckTable(prefix)
	name := strings.ReplaceAll(table, ".", "_")
	return []string{
		fmt.Sprintf("CREATE TABLE %s (\n    ISSUER VARCHAR(255) NOT NULL,\n    JTI VARCHAR(255) NOT NULL,\n    ERROR_CODE VARCHAR(64),\n    ERROR_DESCRIPTION VARCHAR(1024),\n    RECORDED_AT BIGINT NOT NULL,\n    CONSTRAINT %s_PK PRIMARY KEY (ISSUER, JTI)\n)", table, name),
		fmt.Sprintf("CREATE INDEX %s_IX1 ON %s (RECORDED_AT)", name, table),
	}
}

// PrepareTable makes sure a table exists, has the columns of this release and compares its
// identifiers exactly. create says whether to create a missing table and to add missing columns
// to an existing one; hint is what else the application could do, appended to the message of
// the error. A table it creates gets the statements of ExactIdentifierStatements as well; one
// that exists is not rebuilt, whatever create says: it is reported, see
// RequireExactIdentifiers, and Migrate is what rebuilds it. It fails if the table does not
// exist or lacks a column and is not to be changed, or if it takes two identifiers for one;
// the message carries the statements to run.
func PrepareTable(ctx context.Context, ops *Operations, table string, createStatements []string, upgrades []SchemaUpgrade, create bool, hint string) error {
	if err := prepareTable(ctx, ops, table, createStatements, upgrades, create, hint); err != nil {
		return err
	}
	return RequireExactIdentifiers(ctx, ops, table)
}

// prepareTable is PrepareTable without the check of the identifiers: the migration that brings
// the tables of an earlier release to the baseline runs before the one that makes them exact.
func prepareTable(ctx context.Context, ops *Operations, table string, createStatements []string, upgrades []SchemaUpgrade, create bool, hint string) error {
	orElse := ""
	if strings.TrimSpace(hint) != "" {
		orElse = ", " + hint
	}
	exists, err := ops.TableExists(ctx, table)
	if err != nil {
		return err
	}
	if !exists {
		if !create {
			return &Error{Message: fmt.Sprintf("The table %s of the easyssf receiver does not exist. Create it with the statements in %s%s.", table, SchemaLocation, orElse)}
		}
		for _, statement := range createStatements {
			if err := ops.Execute(ctx, statement); err != nil {
				return err
			}
		}
		product, err := ops.DatabaseProductName(ctx)
		if err != nil {
			return err
		}
		for _, statement := range ExactIdentifierStatements(table, product) {
			if err := ops.Execute(ctx, statement); err != nil {
				return err
			}
		}
		return nil
	}
	missing := MissingUpgrades(ctx, ops, table, upgrades)
	if len(missing) == 0 {
		return nil
	}
	if !create {
		return &Error{Message: PredatesMessage(table, missing) + orElse + "."}
	}
	for _, upgrade := range missing {
		if err := ops.Execute(ctx, upgrade.Statement); err != nil {
			// another instance starting at the same time may have added the column
			if !columnExists(ctx, ops, table, upgrade.Column) {
				return err
			}
		}
	}
	return nil
}

// idColumn is the column that holds the identifier next to the issuer; "" if the table is not
// one of the stores.
func idColumn(table string) string {
	switch {
	case strings.HasSuffix(table, revocation):
		return "ID"
	case strings.HasSuffix(table, processedSet), strings.HasSuffix(table, pollAck):
		return "JTI"
	}
	return ""
}

func identifierCollation(productName string) string {
	switch {
	case strings.EqualFold(productName, productMySQL):
		return "utf8mb4_0900_bin"
	case strings.EqualFold(productName, productMariaDB):
		return "utf8mb4_nopad_bin"
	}
	return ""
}

// ExactIdentifierStatements are the statements that make a table compare its identifiers
// exactly, for a database that does not by default. table is the name of a table of the stores
// (ProcessedSetTable, RevocationTable, PollAckTable), productName what
// Operations.DatabaseProductName returns.
//
// The statement gives the identifier columns the character set utf8mb4, which keeps all of
// Unicode, and a collation that compares by code point and does not ignore trailing spaces,
// and the description of an error in the table of the acknowledgements the same character
// set; it rebuilds the table. For MySQL the collation is utf8mb4_0900_bin (MySQL 8.0 or newer),
// for MariaDB utf8mb4_nopad_bin (MariaDB 10.2 or newer). None for any other database, and none
// for a table that is not one of the stores. MySQLSchemaSQL and MariaDBSchemaSQL hold them for
// the default table prefix.
func ExactIdentifierStatements(table, productName string) []string {
	collation, id := identifierCollation(productName), idColumn(table)
	if collation == "" || id == "" {
		return nil
	}
	characters := " CHARACTER SET utf8mb4 COLLATE " + collation
	columnType := "VARCHAR(255)" + characters + " NOT NULL"
	// a table of an installation whose default character set is not Unicode keeps neither a
	// jti outside of it nor a description that quotes one
	description := ""
	if strings.HasSuffix(table, pollAck) {
		description = ", MODIFY ERROR_DESCRIPTION VARCHAR(1024)" + characters
	}
	return []string{fmt.Sprintf("ALTER TABLE %s MODIFY ISSUER %s, MODIFY %s %s%s", table, columnType, id, columnType, description)}
}

// IdentifierError says that a table of the stores takes two identifiers for one: its columns
// compare without regard to case, accents or trailing spaces, as the default collations of
// MySQL and MariaDB do. A jti is case-sensitive (RFC 7519, section 4.1.7): on such a table the
// second of two SETs would be skipped as a duplicate, and a revocation would apply to another
// session.
type IdentifierError struct {
	// Table is the name of the table.
	Table string
	// Statements are the statements that change the table on MySQL and MariaDB; they rebuild
	// it. None for another database.
	Statements []string
}

func (e *IdentifierError) Error() string {
	run := ""
	if len(e.Statements) > 0 {
		run = "Run: " + strings.Join(e.Statements, "; ") + "; "
	}
	return fmt.Sprintf("The table %s must compare ISSUER and %s exactly, including case, accents and trailing spaces. %sSee %s or %s.",
		e.Table, idColumn(e.Table), run, MySQLSchemaLocation, MariaDBSchemaLocation)
}

// RequireExactIdentifiers checks that a table tells two identifiers apart, see
// ComparesIdentifiersExactly. PrepareTable calls it; an application that does not prepare the
// tables calls it on startup for each of the three. A table is never rebuilt on the way: an
// installation that exists schedules that itself, or has Migrate do it.
//
// It fails with an *IdentifierError if the table treats distinct identifiers as equal, with
// the statements that change it on MySQL and MariaDB, and with an *Error if the probe fails,
// as it does on a character set that does not keep its characters.
func RequireExactIdentifiers(ctx context.Context, ops *Operations, table string) error {
	exact, err := ComparesIdentifiersExactly(ctx, ops, table)
	if err != nil {
		return &Error{Message: fmt.Sprintf("Could not check Unicode support in %s. %v For character set errors see %s or %s.",
			table, err, MySQLSchemaLocation, MariaDBSchemaLocation), Cause: err}
	}
	if exact {
		return nil
	}
	// the statements for this table, which the scripts hold for the default prefix
	product, err := ops.DatabaseProductName(ctx)
	if err != nil {
		return err
	}
	return &IdentifierError{Table: table, Statements: ExactIdentifierStatements(table, product)}
}

// ComparesIdentifiersExactly inserts a temporary row to find out how the database compares
// both keys of a table. A jti is case-sensitive (RFC 7519, section 4.1.7) and compared code
// point for code point, without Unicode Normalization (section 7.1): the probe is looked for
// under names that differ in case, in an accent, in the way the accent is written, in a
// trailing space and in a zero-width space. It holds a character outside of the Basic
// Multilingual Plane, to check that the columns keep it, the description of an error included.
//
// It reports whether the database tells the probe from every variant, and fails if the table
// is not one of the stores or if the probe cannot be stored or queried.
func ComparesIdentifiersExactly(ctx context.Context, ops *Operations, table string) (bool, error) {
	id := idColumn(table)
	if id == "" {
		return false, &Error{Message: "Not a table of the easyssf receiver: " + table}
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return false, err
	}
	// with an accent, written as one character, and a character outside of the Basic
	// Multilingual Plane, which utf8mb3 of MySQL and MariaDB does not keep
	tail := "-\U0001F511-" + hex.EncodeToString(random[:])
	probe := "easyssf-prob\u00e9" + tail
	others := probeVariants(tail)
	// the probe leaves no row behind, whatever became of it and of the caller
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_, _ = ops.Update(cleanup, fmt.Sprintf("DELETE FROM %s WHERE ISSUER = ? AND %s = ?", table, id), probe, probe)
	}()
	if err := insertProbe(ctx, ops, table, probe); err != nil {
		return false, err
	}
	count := "SELECT COUNT(*) FROM " + table + " WHERE "
	found, err := ops.Query(ctx, count+"ISSUER = ? AND "+id+" = ?", 1, probe, probe)
	if err != nil {
		return false, err
	}
	if n, ok := firstInt64(found); !ok || n != 1 {
		return false, &Error{Message: fmt.Sprintf("Could not tell how the table %s of the easyssf receiver compares identifiers: the row inserted to find out is gone", table)}
	}
	among := " IN (" + placeholders(len(others)) + ")"
	args := make([]any, 0, 2*len(others)+2)
	args = append(args, probe)
	for range 2 {
		for _, other := range others {
			args = append(args, other)
		}
	}
	args = append(args, probe)
	taken, err := ops.Query(ctx, count+"(ISSUER = ? AND "+id+among+") OR (ISSUER"+among+" AND "+id+" = ?)", 1, args...)
	if err != nil {
		return false, err
	}
	n, ok := firstInt64(taken)
	return ok && n == 0, nil
}

func insertProbe(ctx context.Context, ops *Operations, table, probe string) error {
	now := time.Now().UnixMilli()
	var err error
	switch {
	case strings.HasSuffix(table, processedSet):
		_, err = ops.Update(ctx, "INSERT INTO "+table+" (ISSUER, JTI, STATE, STATE_CHANGED_AT) VALUES (?, ?, 'PROCESSED', ?)", probe, probe, now)
	case strings.HasSuffix(table, revocation):
		_, err = ops.Update(ctx, "INSERT INTO "+table+" (KIND, ISSUER, ID, REVOKED_AT, EXPIRES_AT) VALUES ('PROBE', ?, ?, ?, ?)", probe, probe, now, now+60_000)
	default:
		_, err = ops.Update(ctx, "INSERT INTO "+table+" (ISSUER, JTI, ERROR_CODE, ERROR_DESCRIPTION, RECORDED_AT) VALUES (?, ?, 'invalid_request', ?, ?)", probe, probe, probe, now)
	}
	return err
}

func firstInt64(rows []Row) (int64, bool) {
	if len(rows) == 0 {
		return 0, false
	}
	return rows[0].Int64(0)
}

func placeholders(count int) string {
	return strings.TrimSuffix(strings.Repeat("?, ", count), ", ")
}

// probeVariants are what a database that compares exactly tells from the probe easyssf-probé
// with the given tail: the probe in upper case; in upper case but for the accented letter, as a
// collation that folds the case of ASCII letters only takes it, NOCASE of SQLite for instance,
// which the first variant alone does not find; with only that letter in upper case; without
// the accent; with the accent as a character of its own; with a trailing space; and with a
// zero-width space (JdbcSsfSchema.probeVariants in Java).
func probeVariants(tail string) []string {
	probe := "easyssf-prob\u00e9" + tail
	return []string{
		strings.ToUpper(probe),
		asciiUpper(probe),
		"easyssf-prob\u00c9" + tail,
		"easyssf-probe" + tail,
		"easyssf-probe\u0301" + tail,
		probe + " ",
		"easyssf-\u200Bprob\u00e9" + tail,
	}
}

// MaxIdentifierLength is the most characters the columns ISSUER, JTI and ID keep, in UTF-16
// code units as the Java library counts them.
const MaxIdentifierLength = 255

// RequireStorableIssuer refuses an issuer, or what a poller is known by in its place, that the
// column ISSUER cannot keep, and says so: the database would refuse the row with an error that
// names neither the limit nor the table, or keep the start of it only, as MySQL does outside of
// its strict mode, which would be the issuer of another row; SQLite would keep all of it, in a
// row the other libraries that share the table cannot write
// (JdbcSsfSchema.requireStorableIssuer in Java).
//
// PostgreSQL, MySQL and MariaDB count a character outside of the Basic Multilingual Plane as
// one for a VARCHAR, which Java has as two: an issuer of MaxIdentifierLength characters with
// such a character is kept by them and not refused. Any other database is held to the count of
// Java, UTF-16 code units, as the Java library holds it.
//
// The message does not quote the issuer: for a poller it may be its poll endpoint, a URL that
// may hold a secret in its query, and the message is logged and kept as the last error of the
// poller.
//
// The stores ask this with every access and offer it as RequireStorableIssuer(issuer), which
// receiver.New calls for the issuer of every transmitter.
func RequireStorableIssuer(ops *Operations, issuer, table string) error {
	units := utf16Length(issuer)
	if units <= MaxIdentifierLength {
		return nil
	}
	characters := characterCount(issuer)
	if characters <= MaxIdentifierLength && countsCharacters(ops.dialect.ProductName) {
		return nil
	}
	counted := ""
	if characters != units {
		counted = fmt.Sprintf(", %d as Java counts them,", units)
	}
	return &Error{Message: fmt.Sprintf("An issuer of %d characters%s cannot be kept in the table %s, which keeps %d: a transmitter with "+
		"such an issuer, or a poller that is known by such a poll endpoint, cannot use the database stores of the receiver",
		characters, counted, table, MaxIdentifierLength)}
}

// countsCharacters reports whether a database counts the length of a VARCHAR in characters,
// and not in the units of UTF-16 Java has them in. The dialect tells: MySQL and MariaDB both
// do, whichever of the two the server is.
func countsCharacters(productName string) bool {
	return strings.EqualFold(productName, "PostgreSQL") || strings.EqualFold(productName, "MySQL") || strings.EqualFold(productName, "MariaDB")
}

func asciiUpper(text string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' {
			return r - 'a' + 'A'
		}
		return r
	}, text)
}

// MissingUpgrades are the upgrades whose column the existing table lacks.
func MissingUpgrades(ctx context.Context, ops *Operations, table string, upgrades []SchemaUpgrade) []SchemaUpgrade {
	var missing []SchemaUpgrade
	for _, upgrade := range upgrades {
		if !columnExists(ctx, ops, table, upgrade.Column) {
			missing = append(missing, upgrade)
		}
	}
	return missing
}

// PredatesMessage is the message that a table predates this release, with the statements to
// run.
func PredatesMessage(table string, missing []SchemaUpgrade) string {
	columns := make([]string, 0, len(missing))
	statements := make([]string, 0, len(missing))
	for _, upgrade := range missing {
		columns = append(columns, upgrade.Column)
		statements = append(statements, upgrade.Statement)
	}
	return fmt.Sprintf("The table %s of the easyssf receiver predates this release and lacks the column(s) [%s]. Run [%s] or the migration scripts in %s",
		table, strings.Join(columns, ", "), strings.Join(statements, ", "), MigrationLocation)
}

// Statements splits a script (SchemaSQL, a migration script) into its statements: the comment
// lines removed, separated at ';', whitespace normalised. A script holds statements that end
// with a semicolon and comments on lines of their own that start with "--"; no statement holds
// a semicolon.
func Statements(script string) []string {
	var withoutComments strings.Builder
	for _, line := range strings.Split(script, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "--") {
			continue
		}
		withoutComments.WriteString(line)
		withoutComments.WriteString("\n")
	}
	var statements []string
	for _, statement := range strings.Split(withoutComments.String(), ";") {
		normalised := strings.Join(strings.Fields(statement), " ")
		if normalised != "" {
			statements = append(statements, normalised)
		}
	}
	return statements
}

func columnExists(ctx context.Context, ops *Operations, table, column string) bool {
	_, err := ops.Query(ctx, fmt.Sprintf("SELECT %s FROM %s WHERE 1 = 0", column, table), 1)
	return err == nil
}
