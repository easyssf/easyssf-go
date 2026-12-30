package sqlstore

import (
	"context"
)

// Migrations are the migrations of the receiver of this release in their order, read from the
// numbered scripts of MigrationScripts, with the table prefix of the installation:
//
//  1. The tables as release 0.9.0 has them.
//  2. The identifiers are compared exactly: the statements of ExactIdentifierStatements for
//     MySQL and MariaDB, which rebuild the tables; nothing for a database that compares exactly
//     by default.
//
// A migration is never changed once it is released: what changes later is one more.
// productName is the name of the database (Operations.DatabaseProductName), which chooses the
// statements where they differ; it may be "". It panics on a table prefix that is not valid,
// see ValidTablePrefix.
func Migrations(tablePrefix, productName string) ([]Migration, error) {
	// refuses a prefix that is no part of a name
	storeTables(tablePrefix)
	return MigrationsFromScripts(migrationNames, productName, migrationScript, func(statement string) string {
		return PrefixStatement(statement, DefaultTablePrefix, tablePrefix)
	})
}

func receiverMigrator(ops *Operations, tablePrefix string) (*Migrator, error) {
	return NewMigrator(ops, SchemaVersionTable(tablePrefix), ComponentReceiver)
}

// Migrate brings the tables of the stores to the schema of this release: creates them in a
// database that is new, and applies the migrations a database has not seen
// (JdbcSsfSchema.migrate in Java). Safe to call from every node on every start; of several that
// call it at once, one does the work, see Migrator. It creates all three tables, also the one
// of a store the application does not use.
//
// Tables that are there without rows of the receiver in the version table are from a release
// before the schema had versions. They are brought to where release 0.9.0 left them, which is
// version 1: a table that is missing is created and a column an older release lacks is added.
// What came after that is applied as for any other database. On MySQL and MariaDB that is the
// migration that makes the tables compare identifiers exactly: it rebuilds them, which takes
// as long as they are large, and fails on a table whose rows are the same once they are
// compared exactly.
//
// It returns the migrations that were applied by this call, and fails if a migration fails or
// one that was started has not finished. ops wants an *sql.DB, see DB.
func Migrate(ctx context.Context, ops *Operations, tablePrefix string) ([]Migration, error) {
	product, err := ops.DatabaseProductName(ctx)
	if err != nil {
		return nil, err
	}
	migrations, err := Migrations(tablePrefix, product)
	if err != nil {
		return nil, err
	}
	migrator, err := receiverMigrator(ops, tablePrefix)
	if err != nil {
		return nil, err
	}
	// decided by the node that applies version 1 and by no other: one that looked before would
	// take the tables another node is just creating for old ones
	return migrator.Migrate(ctx, migrations, func(ctx context.Context, migration Migration) (bool, error) {
		if migration.Version != 1 {
			return false, nil
		}
		old := false
		for _, table := range storeTables(tablePrefix) {
			exists, err := ops.TableExists(ctx, table)
			if err != nil {
				return false, err
			}
			old = old || exists
		}
		if !old {
			return false, nil
		}
		if err := prepareTable(ctx, ops, ProcessedSetTable(tablePrefix), CreateProcessedSetTable(tablePrefix), ProcessedSetUpgrades(tablePrefix), true, ""); err != nil {
			return false, err
		}
		if err := prepareTable(ctx, ops, RevocationTable(tablePrefix), CreateRevocationTable(tablePrefix), nil, true, ""); err != nil {
			return false, err
		}
		if err := prepareTable(ctx, ops, PollAckTable(tablePrefix), CreatePollAckTable(tablePrefix), nil, true, ""); err != nil {
			return false, err
		}
		return true, nil
	})
}

// Mismatch says whether the tables are at the schema of this release, without changing
// anything: for an installation that applies the scripts by other means
// (JdbcSsfSchema.mismatch in Java). It returns what is wrong, in a sentence; "" if nothing is,
// and also if the version table has no row of the receiver, as a migration tool keeps the
// versions in a table of its own.
func Mismatch(ctx context.Context, ops *Operations, tablePrefix string) (string, error) {
	migrator, err := receiverMigrator(ops, tablePrefix)
	if err != nil {
		return "", err
	}
	started, err := migrator.Started(ctx)
	if err != nil || !started {
		return "", err
	}
	product, err := ops.DatabaseProductName(ctx)
	if err != nil {
		return "", err
	}
	migrations, err := Migrations(tablePrefix, product)
	if err != nil {
		return "", err
	}
	return migrator.Mismatch(ctx, migrations)
}
