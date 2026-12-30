// Package sqlstore holds the database stores of the easyssf transmitter on database/sql: the
// streams, the subjects registered with them, the outbox, the lock and the registrations of
// receivers, in the tables of easyssf-transmitter-jdbc of the Java library (EASYSSF_STREAM,
// EASYSSF_STREAM_SUBJECT, EASYSSF_OUTBOX, EASYSSF_LOCK, EASYSSF_RECEIVER), so that
// applications of both can share one database.
//
// Everything that is looked up is looked up by a column ending in _KEY, the SHA-256 of what it
// stands for in lower-case hex (sqlcore.Key): an issuer is a URL of any length, and the default
// collations of MySQL and MariaDB take 'A' for 'a', which a jti or a receiver name must not be.
// The readable columns next to them are for whoever looks at the tables. Times are milliseconds
// since the epoch in the outbox, where entries are ordered by them, and seconds for streams.
//
// The schema has versions: Migrate applies the numbered scripts of migration/ and notes them
// in EASYSSF_SCHEMA_VERSION under the component of the transmitter, next to the rows of a
// receiver in the same database.
//
//	ops := sqlcore.NewOperations(db, sqlcore.PostgreSQL)
//	stores := sqlstore.NewStores(ops, sqlstore.DefaultTablePrefix)
//	if _, err := sqlstore.Prepare(ctx, ops, sqlstore.DefaultTablePrefix, true); err != nil { ... }
//	tx, err := transmitter.New(settings, signer, stores.Options(transmitter.Options{}))
//
// With these stores several nodes are one transmitter: a stream a receiver created at one is
// known to all, a SET is pushed by one of them, and what a node that stops leaves is taken up
// by another when its claim has run out.
package sqlstore

import (
	"context"
	"embed"
	"fmt"

	"github.com/easyssf/easyssf-go/sqlcore"
)

//go:embed schema.sql migration/*.sql
var sqlFiles embed.FS

// DefaultTablePrefix is the prefix of the table names, the same as for the tables of the
// receiver.
const DefaultTablePrefix = sqlcore.DefaultTablePrefix

// SchemaSQL is the script that creates the tables, for PostgreSQL, MySQL, MariaDB and SQLite
// alike: the file of the Java library, byte for byte. An installation that manages its schema
// with a migration tool takes the script from there.
var SchemaSQL = mustRead("schema.sql")

// the migrations in their order, by the name of their script without the suffix. A new one is
// added at the end and never changed after its release
var migrationNames = []string{"V1__baseline", "V2__stream_generation", "V3__outbox_settled_index", "V4__outbox_issuer_index"}

const (
	outbox        = "OUTBOX"
	lock          = "LOCK"
	stream        = "STREAM"
	streamSubject = "STREAM_SUBJECT"
	receiver      = "RECEIVER"
)

func mustRead(name string) string {
	content, err := sqlFiles.ReadFile(name)
	if err != nil {
		panic(err)
	}
	return string(content)
}

func migrationScript(name string) (string, bool) {
	content, err := sqlFiles.ReadFile("migration/" + name)
	if err != nil {
		return "", false
	}
	return string(content), true
}

// OutboxTable is the name of the table of the OutboxStore. It panics if the prefix is not
// valid, see sqlcore.ValidTablePrefix.
func OutboxTable(prefix string) string { return sqlcore.Prefixed(prefix, outbox) }

// LockTable is the name of the table of the Lock.
func LockTable(prefix string) string { return sqlcore.Prefixed(prefix, lock) }

// StreamTable is the name of the table of the StreamStore.
func StreamTable(prefix string) string { return sqlcore.Prefixed(prefix, stream) }

// StreamSubjectTable is the name of the table of the StreamSubjectStore.
func StreamSubjectTable(prefix string) string { return sqlcore.Prefixed(prefix, streamSubject) }

// ReceiverTable is the name of the table of the receiver registrations, which the Java library
// uses.
func ReceiverTable(prefix string) string { return sqlcore.Prefixed(prefix, receiver) }

// SchemaVersionTable is the name of the table that says which migrations a database has seen.
// The rows of the transmitter in it are the ones of the component
// sqlcore.ComponentTransmitter: a receiver in the same database, under the same prefix, has
// its own rows there, and neither applies a migration of the other.
func SchemaVersionTable(prefix string) string {
	return sqlcore.Prefixed(prefix, sqlcore.SchemaVersionTableName)
}

// Tables are the names of the tables of the transmitter, without the version table.
func Tables(prefix string) []string {
	return []string{OutboxTable(prefix), LockTable(prefix), StreamTable(prefix), StreamSubjectTable(prefix), ReceiverTable(prefix)}
}

// Statements are the statements of SchemaSQL, with the prefix of an installation.
func Statements(prefix string) []string {
	Tables(prefix)
	statements := sqlcore.Statements(SchemaSQL)
	for index, statement := range statements {
		statements[index] = sqlcore.PrefixStatement(statement, DefaultTablePrefix, prefix)
	}
	return statements
}

// Migrations are the migrations of the transmitter of this release in their order, read from
// the numbered scripts, with the table prefix of the installation:
//
//  1. The tables as they were when the schema got its versions.
//  2. How often a stream was disabled: the column GENERATION of the streams.
//
// A migration is never changed once it is released: what changes later is one more.
// productName is the name of the database (Operations.DatabaseProductName), which chooses the
// variant of a script where there is one; it may be "".
func Migrations(prefix, productName string) ([]sqlcore.Migration, error) {
	Tables(prefix)
	return sqlcore.MigrationsFromScripts(migrationNames, productName, migrationScript, func(statement string) string {
		return sqlcore.PrefixStatement(statement, DefaultTablePrefix, prefix)
	})
}

func migrator(ops *sqlcore.Operations, prefix string) (*sqlcore.Migrator, error) {
	return sqlcore.NewMigrator(ops, SchemaVersionTable(prefix), sqlcore.ComponentTransmitter)
}

// Migrate brings the tables to the schema of this release: creates them in a database that is
// new, and applies the migrations a database has not seen (JdbcSsfTransmitterSchema.migrate in
// Java). Safe to call from every node on every start; of several that call it at once, one
// does the work.
//
// Tables that are there without rows of the transmitter in the version table are taken to be
// at version 1, the schema as it was when it got its versions. It returns the migrations that
// were applied by this call. ops wants an *sql.DB.
func Migrate(ctx context.Context, ops *sqlcore.Operations, prefix string) ([]sqlcore.Migration, error) {
	product, err := ops.DatabaseProductName(ctx)
	if err != nil {
		return nil, err
	}
	migrations, err := Migrations(prefix, product)
	if err != nil {
		return nil, err
	}
	versions, err := migrator(ops, prefix)
	if err != nil {
		return nil, err
	}
	// decided by the node that applies version 1 and by no other: one that looked before would
	// take the tables another node is just creating for old ones
	return versions.Migrate(ctx, migrations, func(ctx context.Context, migration sqlcore.Migration) (bool, error) {
		if migration.Version != 1 {
			return false, nil
		}
		return ops.TableExists(ctx, OutboxTable(prefix))
	})
}

// Mismatch says whether the tables are at the schema of this release, without changing
// anything: for an installation that applies the scripts by other means. It returns what is
// wrong, in a sentence; "" if nothing is, and also if the version table has no row of the
// transmitter, as a migration tool keeps the versions in a table of its own.
func Mismatch(ctx context.Context, ops *sqlcore.Operations, prefix string) (string, error) {
	versions, err := migrator(ops, prefix)
	if err != nil {
		return "", err
	}
	started, err := versions.Started(ctx)
	if err != nil || !started {
		return "", err
	}
	product, err := ops.DatabaseProductName(ctx)
	if err != nil {
		return "", err
	}
	migrations, err := Migrations(prefix, product)
	if err != nil {
		return "", err
	}
	return versions.Mismatch(ctx, migrations)
}

// MissingTables are the tables of the transmitter that are not there, for an application that
// does not have them created on startup and refuses to start without them.
func MissingTables(ctx context.Context, ops *sqlcore.Operations, prefix string) ([]string, error) {
	var missing []string
	for _, table := range Tables(prefix) {
		exists, err := ops.TableExists(ctx, table)
		if err != nil {
			return nil, err
		}
		if !exists {
			missing = append(missing, table)
		}
	}
	return missing, nil
}

// Prepare has the tables of the transmitter in place before its stores are used: created and
// brought to the schema of this release (Migrate) if createTables says so, or required to be
// there (MissingTables) and, where the library brought them to a version, at the one of this
// release (Mismatch). An installation with a migration tool of its own has no rows in the
// version table and is trusted. It returns the migrations that were applied.
func Prepare(ctx context.Context, ops *sqlcore.Operations, prefix string, createTables bool) ([]sqlcore.Migration, error) {
	if createTables {
		return Migrate(ctx, ops, prefix)
	}
	missing, err := MissingTables(ctx, ops, prefix)
	if err != nil {
		return nil, err
	}
	if len(missing) > 0 {
		return nil, &sqlcore.Error{Message: fmt.Sprintf("The table %s of the SSF transmitter is missing: create it with the script schema.sql of "+
			"the package transmitter/sqlstore, or let the transmitter create its tables", missing[0])}
	}
	mismatch, err := Mismatch(ctx, ops, prefix)
	if err != nil {
		return nil, err
	}
	if mismatch != "" {
		return nil, &sqlcore.Error{Message: "The tables of the SSF transmitter are not at the schema of this release: " + mismatch +
			". Apply the scripts under migration/ of the package transmitter/sqlstore"}
	}
	return nil, nil
}
