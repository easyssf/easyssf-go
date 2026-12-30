package sqlstore_test

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/easyssf/easyssf-go/sqlcore"
	"github.com/easyssf/easyssf-go/transmitter/sqlstore"
)

func mustURL(t *testing.T, text string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(text)
	must(t, err)
	return parsed
}

// The schema tests of JdbcSsfStreamStoresTests and SsfTransmitterJdbcStatementsTests

func TestTablePrefixThatIsNotANameIsRefused(t *testing.T) {
	for _, bad := range []string{"MY-", "MY ", "x; DROP TABLE"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("%q", bad)
				}
			}()
			sqlstore.Tables(bad)
		}()
	}
	if tables := sqlstore.Tables("MY_"); len(tables) != 5 || tables[0] != "MY_OUTBOX" || sqlstore.SchemaVersionTable("MY_") != "MY_SCHEMA_VERSION" {
		t.Fatalf("%v", tables)
	}
}

func TestMigrationsLeadToTheSchemaOfTheFullScript(t *testing.T) {
	migrations, err := sqlstore.Migrations(prefix, "")
	must(t, err)
	if len(migrations) != 4 || migrations[0].Version != 1 || migrations[1].Version != 2 || !strings.Contains(migrations[1].Statements[0], "GENERATION") ||
		migrations[2].Version != 3 || !strings.Contains(migrations[2].Statements[0], "OUTBOX_SETTLED") ||
		migrations[3].Version != 4 || !strings.Contains(migrations[3].Statements[0], "OUTBOX_ISSUER") {
		t.Fatalf("%v", migrations)
	}
	// what the first creates is the full script but for what came later
	var full []string
	for _, statement := range sqlstore.Statements(prefix) {
		// the indexes of the third and the fourth version are statements of their own
		if statement != migrations[2].Statements[0] && statement != migrations[3].Statements[0] {
			full = append(full, statement)
		}
	}
	if len(full) != len(migrations[0].Statements) || len(full) != len(sqlstore.Statements(prefix))-2 {
		t.Fatalf("%d %d", len(full), len(migrations[0].Statements))
	}
	for index, statement := range full {
		if baseline := migrations[0].Statements[index]; statement != baseline && strings.ReplaceAll(statement, " GENERATION BIGINT,", "") != baseline {
			t.Fatalf("%s\n%s", statement, baseline)
		}
	}
	for _, db := range databases(t) {
		applied, err := sqlstore.Migrate(ctx, db.ops, prefix)
		if err != nil || len(applied) != 4 {
			t.Fatalf("%s: %v %v", db.name, applied, err)
		}
		// each once, also from a node that starts later
		if again, err := sqlstore.Migrate(ctx, db.ops, prefix); err != nil || len(again) != 0 {
			t.Fatalf("%s: %v %v", db.name, again, err)
		}
		if mismatch, err := sqlstore.Mismatch(ctx, db.ops, prefix); err != nil || mismatch != "" {
			t.Fatalf("%s: %q %v", db.name, mismatch, err)
		}
		if _, err := db.ops.Query(ctx, "SELECT GENERATION FROM "+sqlstore.StreamTable(prefix)+" WHERE 1 = 0", 1); err != nil {
			t.Fatalf("%s: %v", db.name, err)
		}
	}
}

func TestTablesThatAreThereWithoutAVersionTableAreTakenForTheFirstVersion(t *testing.T) {
	for _, db := range databases(t) {
		migrations, _ := sqlstore.Migrations(prefix, db.ops.Dialect().ProductName)
		for _, statement := range migrations[0].Statements {
			must(t, db.ops.Execute(ctx, statement))
		}
		// applied by other means: no rows of the transmitter, and the tables are trusted
		if mismatch, err := sqlstore.Mismatch(ctx, db.ops, prefix); err != nil || mismatch != "" {
			t.Fatalf("%s: %q %v", db.name, mismatch, err)
		}
		applied, err := sqlstore.Migrate(ctx, db.ops, prefix)
		if err != nil || len(applied) != 3 || applied[0].Version != 2 || applied[1].Version != 3 || applied[2].Version != 4 {
			t.Fatalf("%s: %v %v", db.name, applied, err)
		}
	}
}

func TestTablesThatAreNotThereAreNamed(t *testing.T) {
	for _, db := range databases(t) {
		missing, err := sqlstore.MissingTables(ctx, db.ops, prefix)
		if err != nil || len(missing) != 5 {
			t.Fatalf("%s: %v %v", db.name, missing, err)
		}
		var refused *sqlcore.Error
		if _, err := sqlstore.Prepare(ctx, db.ops, prefix, false); !errors.As(err, &refused) || !strings.Contains(err.Error(), sqlstore.OutboxTable(prefix)) {
			t.Fatalf("%s: %v", db.name, err)
		}
		// created under the prefix of the application, next to the tables of another
		if applied, err := sqlstore.Prepare(ctx, db.ops, "MY_", true); err != nil || len(applied) != 4 {
			t.Fatalf("%s: %v %v", db.name, applied, err)
		}
		if _, err := sqlstore.Prepare(ctx, db.ops, "MY_", false); err != nil {
			t.Fatalf("%s: %v", db.name, err)
		}
		if missing, _ := sqlstore.MissingTables(ctx, db.ops, prefix); len(missing) != 5 {
			t.Fatalf("%s: %v", db.name, missing)
		}
	}
}

func TestComponentsShareTheVersionTableAndApplyOnlyTheirOwnMigrations(t *testing.T) {
	for _, db := range databases(t) {
		// a receiver in the same database, under the same prefix, has rows of its own
		other, err := sqlcore.NewMigrator(db.ops, sqlstore.SchemaVersionTable(prefix), sqlcore.ComponentReceiver)
		must(t, err)
		applied, err := other.Migrate(ctx, []sqlcore.Migration{{Version: 1, Description: "of the receiver", Statements: []string{"CREATE TABLE EASYSSF_LOCK (X INT)"}}},
			func(_ context.Context, _ sqlcore.Migration) (bool, error) { return true, nil })
		if err != nil || len(applied) != 0 {
			t.Fatalf("%s: %v %v", db.name, applied, err)
		}
		if applied, err := sqlstore.Migrate(ctx, db.ops, prefix); err != nil || len(applied) != 4 {
			t.Fatalf("%s: %v %v", db.name, applied, err)
		}
		if version, ok, err := other.Version(ctx); err != nil || !ok || version != 1 {
			t.Fatalf("%s: %d %v %v", db.name, version, ok, err)
		}
	}
}
