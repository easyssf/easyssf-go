// Package sqlstore holds the database stores of the easyssf receiver on database/sql: processed
// SETs, revocations and the acknowledgements a poller owes, in the three tables the Java, .NET
// and Rust libraries use (EASYSSF_PROCESSED_SET, EASYSSF_REVOCATION, EASYSSF_POLL_ACK), so that
// applications of any of the four can share one database. A port of easyssf-receiver-jdbc of
// the Java library and of easyssf-receiver-sqlx of the Rust port.
//
// The stores are plain SQL: ? placeholders in the order of the arguments, VARCHAR and BIGINT,
// timestamps as milliseconds since the epoch, no vendor syntax; a result limit is applied by
// reading no further, never with LIMIT. The Dialect rewrites the placeholders for PostgreSQL,
// which database/sql does not do, and tells a duplicate key from other failures. SQLite
// (modernc.org/sqlite, no cgo), PostgreSQL (pgx stdlib), MySQL and MariaDB (go-sql-driver) are
// known; another database gets a Dialect of its own. What runs the statements and migrates a
// schema is shared with the stores of a transmitter and is in package sqlcore; its types are
// handed on here under the names they always had.
//
// The tables keep identifiers: the issuer and the jti of a SET, the id of a session, a subject.
// These are compared exactly, a jti is case-sensitive (RFC 7519, section 4.1.7). The default
// collations of MySQL and MariaDB compare without regard to case or accents and would take two
// of them for one, so the stores refuse such a table (RequireExactIdentifiers); Migrate and the
// scripts schema-mysql.sql and schema-mariadb.sql change it. The schema has versions: Migrate
// applies the numbered scripts of migration/ and notes them in EASYSSF_SCHEMA_VERSION.
//
//	ops := sqlstore.NewOperations(db, sqlstore.PostgreSQL)
//	stores := sqlstore.NewStores(ops, config)
//	if err := stores.PrepareTables(ctx); err != nil { ... }   // checks or migrates the tables, per easyssf.receiver.data
//	cleanup := stores.Cleanup()                               // purges expired rows every data.cleanup-interval
//	cleanup.Start(ctx)
//	rcv, err := receiver.New(config, stores.Options()...)
package sqlstore

import (
	"time"

	"github.com/easyssf/easyssf-go/sqlcore"
)

// The types of package sqlcore, which a receiver and a transmitter share, under the names this
// package has had for them.
type (
	// DB is what the stores need of a database, see sqlcore.DB.
	DB = sqlcore.DB
	// Dialect says what differs between databases, see sqlcore.Dialect.
	Dialect = sqlcore.Dialect
	// Error says that a statement of a store failed, see sqlcore.Error.
	Error = sqlcore.Error
	// Row is a row of a result, see sqlcore.Row.
	Row = sqlcore.Row
	// Operations runs the statements of the stores, see sqlcore.Operations.
	Operations = sqlcore.Operations
	// Migration is a step from one version of a schema to the next, see sqlcore.Migration.
	Migration = sqlcore.Migration
	// Applier says whether a migration is applied already, see sqlcore.Applier.
	Applier = sqlcore.Applier
	// Migrator applies numbered migrations and notes them in a version table, see
	// sqlcore.Migrator.
	Migrator = sqlcore.Migrator
)

// The dialects of the databases the stores are tested on, see package sqlcore.
var (
	// SQLite is the dialect of SQLite.
	SQLite = sqlcore.SQLite
	// PostgreSQL is the dialect of PostgreSQL.
	PostgreSQL = sqlcore.PostgreSQL
	// MySQL is the dialect of MySQL.
	MySQL = sqlcore.MySQL
	// MariaDB is the dialect of MariaDB.
	MariaDB = sqlcore.MariaDB
)

// The components whose migrations a version table keeps apart, see package sqlcore.
const (
	// ComponentCommon is the component of what a receiver and a transmitter share.
	ComponentCommon = sqlcore.ComponentCommon
	// ComponentReceiver is the component of the stores of a receiver.
	ComponentReceiver = sqlcore.ComponentReceiver
	// ComponentTransmitter is the component of the stores of a transmitter.
	ComponentTransmitter = sqlcore.ComponentTransmitter
	// DefaultMigrationPatience is how long a node waits for a migration another node has
	// started.
	DefaultMigrationPatience = sqlcore.DefaultMigrationPatience
)

// DialectFor is the dialect for the name of a database/sql driver, see sqlcore.DialectFor.
func DialectFor(driverName string) (dialect Dialect, ok bool) { return sqlcore.DialectFor(driverName) }

// IsDuplicateKey reports whether an insert violated a unique constraint, see
// sqlcore.IsDuplicateKey.
func IsDuplicateKey(err error) bool { return sqlcore.IsDuplicateKey(err) }

// NewOperations runs statements on the database with the dialect, see sqlcore.NewOperations.
func NewOperations(db DB, dialect Dialect) *Operations { return sqlcore.NewOperations(db, dialect) }

// Placeholders rewrites the ? placeholders of a statement for the dialect, see
// sqlcore.Placeholders.
func Placeholders(sql string, arguments int, dialect Dialect) (string, error) {
	return sqlcore.Placeholders(sql, arguments, dialect)
}

// NewMigrator is a migrator for the migrations of a component, see sqlcore.NewMigrator.
func NewMigrator(ops *Operations, versionTable, component string) (*Migrator, error) {
	return sqlcore.NewMigrator(ops, versionTable, component)
}

// MigrationsFromScripts reads migrations from numbered scripts, see
// sqlcore.MigrationsFromScripts.
func MigrationsFromScripts(names []string, productName string, read func(name string) (script string, ok bool), statement func(string) string) ([]Migration, error) {
	return sqlcore.MigrationsFromScripts(names, productName, read, statement)
}

// ScriptVariant is the part of the name of a script that is for one database, see
// sqlcore.ScriptVariant.
func ScriptVariant(productName string) string { return sqlcore.ScriptVariant(productName) }

// PrefixStatement gives a statement the table prefix of an installation, see
// sqlcore.PrefixStatement.
func PrefixStatement(statement, defaultPrefix, tablePrefix string) string {
	return sqlcore.PrefixStatement(statement, defaultPrefix, tablePrefix)
}

// Statements splits a script into its statements, see sqlcore.Statements.
func Statements(script string) []string { return sqlcore.Statements(script) }

// ValidTablePrefix reports whether a table prefix consists of letters, digits, '_' and '.'
// only.
func ValidTablePrefix(prefix string) bool { return sqlcore.ValidTablePrefix(prefix) }

// Key is the key of a row, the SHA-256 of what the row is looked up by, see sqlcore.Key.
func Key(parts ...string) string { return sqlcore.Key(parts...) }

// KeyOfText is the key of a text as it is, see sqlcore.KeyOfText.
func KeyOfText(text string) string { return sqlcore.KeyOfText(text) }

func utf16Length(text string) int       { return sqlcore.UTF16Length(text) }
func characterCount(text string) int    { return sqlcore.CharacterCount(text) }
func utf16Units(text string) []uint16   { return sqlcore.UTF16Units(text) }
func storable(text string) string       { return sqlcore.Storable(text) }
func cut(text string, units int) string { return sqlcore.Cut(text, units) }
func millis(t time.Time) int64          { return t.UnixMilli() }
func fromMillis(ms int64) time.Time     { return time.UnixMilli(ms).UTC() }
