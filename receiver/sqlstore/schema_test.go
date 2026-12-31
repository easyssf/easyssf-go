package sqlstore_test

// The tests of AbstractJdbcSsfStoresTests of the Java library on the schema, its versions and
// the identifiers the tables keep, and SsfJdbcScriptsTests and SsfJdbcKeysTests of
// easyssf-core. On the databases of stores_test.go.

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/easyssf/easyssf-go/receiver"
	"github.com/easyssf/easyssf-go/receiver/sqlstore"
	"github.com/easyssf/easyssf-go/ssf"
)

const issuer = "https://t.example"

func tokenOf(iss, jti string) *ssf.EventToken {
	return ssf.EventTokenFromClaims(ssf.Claims{"jti": jti, "iss": iss, "iat": float64(1), "events": ssf.Claims{"e": ssf.Claims{}}})
}

func versions(t *testing.T, ops *sqlstore.Operations, tablePrefix string) *sqlstore.Migrator {
	t.Helper()
	migrator, err := sqlstore.NewMigrator(ops, sqlstore.SchemaVersionTable(tablePrefix), sqlstore.ComponentReceiver)
	must(t, err)
	return migrator
}

func versionsOf(migrations []sqlstore.Migration) []int {
	numbers := make([]int, 0, len(migrations))
	for _, migration := range migrations {
		numbers = append(numbers, migration.Version)
	}
	return numbers
}

func assertVersion(t *testing.T, db database, tablePrefix string, expected int) {
	t.Helper()
	version, ok, err := versions(t, db.ops, tablePrefix).Version(ctx)
	if err != nil || !ok || version != expected {
		t.Fatalf("%s: the schema is at version %d (%v, %v), not at %d", db.name, version, ok, err, expected)
	}
}

func assertNoMismatch(t *testing.T, db database, tablePrefix string) {
	t.Helper()
	if mismatch, err := sqlstore.Mismatch(ctx, db.ops, tablePrefix); err != nil || mismatch != "" {
		t.Fatalf("%s: %q %v", db.name, mismatch, err)
	}
}

// assertStoresWork says that the stores work on the tables, which on MySQL and MariaDB says
// that identifiers are compared exactly: a store refuses a table that does not.
func assertStoresWork(t *testing.T, db database, tablePrefix string, create bool) {
	t.Helper()
	dedup := sqlstore.NewJTIDedupStore(db.ops, tablePrefix)
	if err := dedup.PrepareTable(ctx, create, ""); err != nil {
		t.Fatalf("%s: %v", db.name, err)
	}
	if !claimState(t, dedup, token("jti-1")).IsGranted() {
		t.Fatalf("%s: not claimed", db.name)
	}
	acks := sqlstore.NewPollAckStore(db.ops, tablePrefix)
	if err := acks.PrepareTable(ctx, create, ""); err != nil {
		t.Fatalf("%s: %v", db.name, err)
	}
	must(t, acks.Record(ctx, issuer, receiver.Ack("jti-1")))
	if size, err := acks.Size(ctx, issuer); err != nil || size != 1 {
		t.Fatalf("%s: %d %v", db.name, size, err)
	}
	revocations := sqlstore.NewTokenRevocationStore(db.ops, tablePrefix, time.Minute)
	if err := revocations.PrepareTable(ctx, create, ""); err != nil {
		t.Fatalf("%s: %v", db.name, err)
	}
	must(t, revocations.RevokeSession(ctx, issuer, "s"))
}

func normalized(statements []string) string {
	all := make([]string, 0, len(statements))
	for _, statement := range statements {
		all = append(all, strings.Join(strings.Fields(statement), " "))
	}
	return strings.Join(all, "\n")
}

func createStatements(tablePrefix string) []string {
	return slices.Concat(sqlstore.CreateProcessedSetTable(tablePrefix), sqlstore.CreateRevocationTable(tablePrefix), sqlstore.CreatePollAckTable(tablePrefix))
}

var storeTables = []string{"EASYSSF_PROCESSED_SET", "EASYSSF_REVOCATION", "EASYSSF_POLL_ACK"}

// SsfJdbcScriptsTests

var scripts = map[string]string{
	"V1__baseline.sql":          "-- the tables\nCREATE TABLE X_A (ID INT);\n\nCREATE INDEX X_A_ID\n    ON X_A (ID);\n",
	"V2__larger_text.sql":       "-- nothing to do here\n",
	"V2__larger_text.mysql.sql": "-- patience: PT30M\nALTER TABLE X_A MODIFY ID BIGINT;\n",
}

func readScript(name string) (string, bool) {
	script, ok := scripts[name]
	return script, ok
}

func scriptMigrations(t *testing.T, product string) []sqlstore.Migration {
	t.Helper()
	migrations, err := sqlstore.MigrationsFromScripts([]string{"V1__baseline", "V2__larger_text"}, product, readScript,
		func(statement string) string { return strings.ReplaceAll(statement, "X_", "MY_") })
	must(t, err)
	return migrations
}

func TestNameThatIsNotOneOfAMigrationIsRefused(t *testing.T) {
	if _, err := sqlstore.MigrationsFromScripts([]string{"baseline"}, "", readScript, nil); err == nil || !strings.Contains(err.Error(), "baseline") {
		t.Fatalf("%v", err)
	}
}

func TestMigrationWithoutAScriptIsRefused(t *testing.T) {
	if _, err := sqlstore.MigrationsFromScripts([]string{"V3__missing"}, "", readScript, nil); err == nil || !strings.Contains(err.Error(), "V3__missing.sql") {
		t.Fatalf("%v", err)
	}
}

func TestPatienceThatIsNoDurationIsRefused(t *testing.T) {
	read := func(string) (string, bool) { return "-- patience: soon\nSELECT 1;\n", true }
	if _, err := sqlstore.MigrationsFromScripts([]string{"V1__slow"}, "", read, nil); err == nil || !strings.Contains(err.Error(), "soon") {
		t.Fatalf("%v", err)
	}
}

func TestScriptsBecomeMigrationsWithTheirNumberWordsAndStatements(t *testing.T) {
	migrations := scriptMigrations(t, "PostgreSQL")
	if !slices.Equal(versionsOf(migrations), []int{1, 2}) || migrations[0].Description != "baseline" || migrations[1].Description != "larger text" {
		t.Fatalf("%v", migrations)
	}
	// the whitespace of a statement is normalised, see Statements
	if !slices.Equal(migrations[0].Statements, []string{"CREATE TABLE MY_A (ID INT)", "CREATE INDEX MY_A_ID ON MY_A (ID)"}) || len(migrations[1].Statements) != 0 {
		t.Fatalf("%v", migrations)
	}
}

func TestVariantOfADatabaseTakesThePlaceOfTheScriptForAllAndSaysHowLongItTakes(t *testing.T) {
	larger := scriptMigrations(t, "MySQL")[1]
	if !slices.Equal(larger.Statements, []string{"ALTER TABLE MY_A MODIFY ID BIGINT"}) || larger.Patience != 30*time.Minute {
		t.Fatalf("%v", larger)
	}
	// and no other database takes it
	if other := scriptMigrations(t, "MariaDB")[1]; len(other.Statements) != 0 || other.Patience != 0 {
		t.Fatalf("%v", other)
	}
}

func TestSchemaOfAPrefixQualifiesTablesAndNotTheNamesOfConstraintsAndIndexes(t *testing.T) {
	table := "CREATE TABLE EASYSSF_A (ID INT, CONSTRAINT EASYSSF_A_PK PRIMARY KEY (ID))"
	for _, c := range []struct{ statement, tablePrefix, expected string }{
		// PostgreSQL refuses a qualified name for either
		{table, "ssf.APP_", "CREATE TABLE ssf.APP_A (ID INT, CONSTRAINT ssf_APP_A_PK PRIMARY KEY (ID))"},
		{"create unique index if not exists EASYSSF_A_IX1 on EASYSSF_A (ID)", "ssf.EASYSSF_", "create unique index if not exists ssf_EASYSSF_A_IX1 on ssf.EASYSSF_A (ID)"},
		{"ALTER TABLE EASYSSF_A ADD CONSTRAINT EASYSSF_A_UK UNIQUE (ID)", "ssf.EASYSSF_", "ALTER TABLE ssf.EASYSSF_A ADD CONSTRAINT ssf_EASYSSF_A_UK UNIQUE (ID)"},
		// a prefix without a schema is the prefix of every name, as it was
		{table, "APP_", "CREATE TABLE APP_A (ID INT, CONSTRAINT APP_A_PK PRIMARY KEY (ID))"},
		{table, "EASYSSF_", table},
	} {
		if actual := sqlstore.PrefixStatement(c.statement, "EASYSSF_", c.tablePrefix); actual != c.expected {
			t.Fatalf("%s: %s", c.tablePrefix, actual)
		}
	}
}

func TestDatabaseIsNamedAsTheVariantsOfScriptsAre(t *testing.T) {
	for product, variant := range map[string]string{"Microsoft SQL Server": "sqlserver", "Oracle": "oracle", "PostgreSQL": "postgresql",
		"MariaDB": "mariadb", "MySQL": "mysql", "H2": "h2", "DB2": "unknown", "SQLite": "unknown", "": "unknown"} {
		if actual := sqlstore.ScriptVariant(product); actual != variant {
			t.Fatalf("%s: %s", product, actual)
		}
	}
}

// SsfJdbcKeysTests

func TestPartsThatMakeTheSameTextAreKeptApart(t *testing.T) {
	if sqlstore.Key("ab", "c") == sqlstore.Key("a", "bc") || sqlstore.Key("a", "b") == sqlstore.Key("b", "a") || sqlstore.Key("A") == sqlstore.Key("a") {
		t.Fatal("the same key")
	}
}

func TestKeyIsTheSameForTheSamePartsAndLowerCaseHex(t *testing.T) {
	key := sqlstore.Key("https://issuer.example", "acme")
	if key != sqlstore.Key("https://issuer.example", "acme") || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(key) {
		t.Fatal(key)
	}
	// the length of each part and the part
	if sqlstore.Key("ab", "c") != sqlstore.KeyOfText("2:ab1:c") || sqlstore.Key("ab", "c") != "430fb1b4ac43316eca81fab27a1930ab8eff8fef6a1dc7903dce44bbc2790dc5" {
		t.Fatal(sqlstore.Key("ab", "c"))
	}
	// the length as the Java library counts it, in UTF-16 code units: U+1F600 is two
	if sqlstore.Key("\U0001F600") != "24faff1aa9a057446f39662a949f80749f313c976c6deb45a8e6cf41b0c80862" {
		t.Fatal(sqlstore.Key("\U0001F600"))
	}
}

func TestKeyOfATextIsItsSha256(t *testing.T) {
	if key := sqlstore.KeyOfText("abc"); key != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatal(key)
	}
}

// SsfReceiverJdbcStatements

func TestPrefixThatIsNoNameIsRefusedBeforeAnyStatementIsMade(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("a bad prefix panics")
		}
	}()
	sqlstore.NewStoreStatements("X; DROP TABLE Y")
}

func TestStatementHasAPlaceholderForEveryParameterItNames(t *testing.T) {
	statements := sqlstore.NewStoreStatements("APP_")
	if !strings.HasPrefix(statements.ProcessedSetInsert, "INSERT INTO APP_PROCESSED_SET") || statements.TablePrefix != "APP_" {
		t.Fatal(statements.ProcessedSetInsert)
	}
	for statement, parameters := range map[string]int{
		statements.ProcessedSetInsert: 4, statements.ProcessedSetSelect: 2, statements.ProcessedSetMoveClaim: 4, statements.ProcessedSetMarkProcessed: 4,
		statements.ProcessedSetDelete: 3, statements.ProcessedSetDeleteExpired: 1,
		statements.PollAckInsert: 5, statements.PollAckSelect: 1, statements.PollAckDelete(3): 1 + 3, statements.PollAckCount: 1, statements.PollAckDeleteExpired: 1,
		statements.RevocationInsert: 5, statements.RevocationUpdate: 7, statements.RevocationExtend: 6, statements.RevocationSelectRow: 3, statements.RevocationSelectSession: 4,
		statements.RevocationSelectRevokedAt: 4, statements.RevocationDeleteExpired: 1,
	} {
		if strings.Count(statement, "?") != parameters {
			t.Fatalf("%s: not %d parameters", statement, parameters)
		}
	}
}

// intercepted is a database that tells a listener of every statement, before and after it.
type intercepted struct {
	db     sqlstore.DB
	listen func(sql, phase string) error
}

func (i *intercepted) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if err := i.listen(query, "before"); err != nil {
		return nil, err
	}
	result, err := i.db.ExecContext(ctx, query, args...)
	_ = i.listen(query, "after")
	return result, err
}

func (i *intercepted) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	if err := i.listen(query, "before"); err != nil {
		return nil, err
	}
	rows, err := i.db.QueryContext(ctx, query, args...)
	_ = i.listen(query, "after")
	return rows, err
}

func interceptedOps(ops *sqlstore.Operations, listen func(sql, phase string) error) *sqlstore.Operations {
	return sqlstore.NewOperations(&intercepted{db: ops.DB(), listen: listen}, ops.Dialect())
}

func TestStoresRunTheStatementsOfTheInstallation(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		var mu sync.Mutex
		var ran []string
		recording := interceptedOps(db.ops, func(sql, phase string) error {
			if phase == "before" {
				mu.Lock()
				defer mu.Unlock()
				ran = append(ran, sql)
			}
			return nil
		})
		ranOneThatEndsWith := func(suffix string) bool {
			mu.Lock()
			defer mu.Unlock()
			return slices.ContainsFunc(ran, func(sql string) bool { return strings.HasSuffix(sql, suffix) })
		}
		statements := sqlstore.NewStoreStatements(prefix)
		statements.RevocationSelectSession += " /* app */"
		statements.PollAckCount += " /* app */"
		statements.ProcessedSetSelect += " /* app */"

		revocations := sqlstore.NewTokenRevocationStoreWithStatements(recording, statements, 10*time.Minute)
		must(t, revocations.RevokeSession(ctx, issuer, "session-1"))
		// the statement of the installation, and it does what the store asked for
		if revoked, err := revocations.IsSessionRevoked(ctx, issuer, "session-1"); err != nil || !revoked {
			t.Fatalf("%s: %v", db.name, err)
		}
		if revoked, _ := revocations.IsSessionRevoked(ctx, issuer, "session-2"); revoked || !ranOneThatEndsWith("/* app */") {
			t.Fatalf("%s: %v", db.name, ran)
		}

		acks := sqlstore.NewPollAckStoreWithStatements(recording, statements)
		must(t, acks.Record(ctx, issuer, receiver.Ack("jti-1")))
		if size, err := acks.Size(ctx, issuer); err != nil || size != 1 || !ranOneThatEndsWith(" /* app */") {
			t.Fatalf("%s: %d %v", db.name, size, err)
		}

		dedup := sqlstore.NewJTIDedupStoreWithStatements(recording, statements)
		if !claimState(t, dedup, token("jti-1")).IsGranted() {
			t.Fatal(db.name)
		}
		// the second delivery is told by the insert that is refused, and then looked up
		if claimState(t, dedup, token("jti-1")).IsGranted() {
			t.Fatal(db.name)
		}
		// rewritten for the placeholders of PostgreSQL
		if !ranOneThatEndsWith("WHERE ISSUER = ? AND JTI = ? /* app */") && !ranOneThatEndsWith("WHERE ISSUER = $1 AND JTI = $2 /* app */") {
			t.Fatalf("%s: %v", db.name, ran)
		}
		// and the stores of a configuration take them as well
		stores := sqlstore.NewStoresWithStatements(recording, receiver.DefaultConfig(), statements)
		if size, err := stores.PollAckStore().Size(ctx, issuer); err != nil || size != 1 {
			t.Fatalf("%s: %d %v", db.name, size, err)
		}
	}
}

// The schema and its versions

func TestMigrationsAreReadFromTheNumberedScriptsAndAreWhatTheStoresCreate(t *testing.T) {
	onAny, err := sqlstore.Migrations(prefix, "PostgreSQL")
	must(t, err)
	if !slices.Equal(versionsOf(onAny), []int{1, 2}) || onAny[0].Description != "baseline" || onAny[1].Description != "exact identifiers" {
		t.Fatalf("%v", onAny)
	}
	// the baseline is the tables as the stores create them
	if normalized(onAny[0].Statements) != normalized(createStatements(prefix)) {
		t.Fatalf("%v", onAny[0].Statements)
	}
	// nothing to run where identifiers are compared exactly by default
	if len(onAny[1].Statements) != 0 {
		t.Fatalf("%v", onAny[1].Statements)
	}
	if onSQLite, _ := sqlstore.Migrations(prefix, "SQLite"); len(onSQLite) != 2 || len(onSQLite[1].Statements) != 0 {
		t.Fatalf("%v", onSQLite)
	}
	for _, product := range []string{"MySQL", "MariaDB"} {
		migrations, err := sqlstore.Migrations(prefix, product)
		must(t, err)
		statements := make([]string, 0, len(storeTables))
		for _, table := range storeTables {
			statements = append(statements, sqlstore.ExactIdentifierStatements(table, product)...)
		}
		// it rebuilds the tables: the nodes that wait for it wait longer
		if exact := migrations[1]; normalized(exact.Statements) != normalized(statements) || exact.Patience != 30*time.Minute {
			t.Fatalf("%s: %v", product, exact)
		}
	}
	// and with the prefix of the installation
	prefixed, err := sqlstore.Migrations("MY_", "MySQL")
	must(t, err)
	for _, migration := range prefixed {
		if len(migration.Statements) == 0 {
			t.Fatalf("%v", migration)
		}
		for _, statement := range migration.Statements {
			if !strings.Contains(statement, "MY_") || strings.Contains(statement, "EASYSSF_") {
				t.Fatal(statement)
			}
		}
	}
}

func TestMigratorRefusesNamesThatAreNone(t *testing.T) {
	ops := databases(t)[0].ops
	for _, c := range [][2]string{{"X; DROP TABLE Y", "receiver"}, {"", "receiver"}, {"EASYSSF_SCHEMA_VERSION", "Receiver"}, {"EASYSSF_SCHEMA_VERSION", ""}} {
		if _, err := sqlstore.NewMigrator(ops, c[0], c[1]); err == nil {
			t.Fatalf("%v", c)
		}
	}
	migrator := versions(t, ops, prefix)
	for _, migrations := range [][]sqlstore.Migration{
		{{Version: 0, Description: "none"}},
		{{Version: 1, Description: " "}},
		{{Version: 1, Description: "one"}, {Version: 1, Description: "one again"}},
	} {
		if _, err := migrator.Migrate(ctx, migrations, nil); err == nil {
			t.Fatalf("%v", migrations)
		}
	}
	if exists, _ := ops.TableExists(ctx, "EASYSSF_SCHEMA_VERSION"); exists {
		t.Fatal("nothing is created for migrations that are refused")
	}
}

func TestMigrationThatFailsStaysStartedAndIsRefusedUntilSomebodyLooked(t *testing.T) {
	for _, db := range databases(t) {
		migrator := versions(t, db.ops, prefix)
		migrator.Patience = 20 * time.Millisecond
		migrations := []sqlstore.Migration{
			{Version: 1, Description: "one", Statements: []string{"CREATE TABLE EASYSSF_POLL_ACK (ISSUER VARCHAR(255))"}},
			{Version: 2, Description: "broken", Statements: []string{"ALTER TABLE NO_SUCH_TABLE_OF_OURS ADD X INTEGER"}},
			{Version: 3, Description: "three"},
		}
		applied, err := migrator.Migrate(ctx, migrations, nil)
		var failure *sqlstore.Error
		if !errors.As(err, &failure) || !strings.Contains(err.Error(), "Migration 2 of 'receiver' (broken) failed at: ALTER TABLE NO_SUCH_TABLE_OF_OURS") ||
			!strings.Contains(err.Error(), "remove the row of version 2") || !slices.Equal(versionsOf(applied), []int{1}) {
			t.Fatalf("%s: %v %v", db.name, applied, err)
		}
		assertVersion(t, db, prefix, 1)
		if mismatch, _ := migrator.Mismatch(ctx, migrations); !strings.Contains(mismatch, "migration 2 of 'receiver' (broken) was started and did not finish") {
			t.Fatalf("%s: %s", db.name, mismatch)
		}
		// every later start refuses, and applies nothing after it
		if _, err := migrator.Migrate(ctx, migrations, nil); err == nil || !strings.Contains(err.Error(), "was started and did not finish") {
			t.Fatalf("%s: %v", db.name, err)
		}
		// until somebody removed its row: the migration is applied again
		_, err = db.ops.Update(ctx, "DELETE FROM EASYSSF_SCHEMA_VERSION WHERE COMPONENT = ? AND VERSION = ?", "receiver", 2)
		must(t, err)
		migrations[1].Statements = nil
		applied, err = migrator.Migrate(ctx, migrations, nil)
		if err != nil || !slices.Equal(versionsOf(applied), []int{2, 3}) {
			t.Fatalf("%s: %v %v", db.name, applied, err)
		}
		if mismatch, err := migrator.Mismatch(ctx, migrations); err != nil || mismatch != "" {
			t.Fatalf("%s: %s %v", db.name, mismatch, err)
		}
		if mismatch, _ := migrator.Mismatch(ctx, append(migrations, sqlstore.Migration{Version: 4, Description: "four"})); !strings.Contains(mismatch, "migration 4 of 'receiver' (four) was not applied") {
			t.Fatalf("%s: %s", db.name, mismatch)
		}
	}
}

func TestBaselineNotesMigrationsWithoutRunningThem(t *testing.T) {
	for _, db := range databases(t) {
		migrator := versions(t, db.ops, prefix)
		if started, err := migrator.Started(ctx); err != nil || started {
			t.Fatalf("%s: %v", db.name, err)
		}
		if _, ok, err := migrator.Version(ctx); err != nil || ok {
			t.Fatalf("%s: %v", db.name, err)
		}
		if mismatch, _ := migrator.Mismatch(ctx, nil); mismatch != "there is no table EASYSSF_SCHEMA_VERSION" {
			t.Fatalf("%s: %s", db.name, mismatch)
		}
		migrations := []sqlstore.Migration{{Version: 1, Description: "one", Statements: []string{"NOT A STATEMENT"}}}
		must(t, migrator.Baseline(ctx, migrations))
		must(t, migrator.Baseline(ctx, migrations))
		assertVersion(t, db, prefix, 1)
		if applied, err := migrator.Migrate(ctx, migrations, nil); err != nil || len(applied) != 0 {
			t.Fatalf("%s: %v %v", db.name, applied, err)
		}
	}
}

func TestNewDatabaseIsBroughtToTheSchemaOfTheReleaseByItsMigrations(t *testing.T) {
	for _, db := range databases(t) {
		assertNoMismatch(t, db, prefix)
		applied, err := sqlstore.Migrate(ctx, db.ops, prefix)
		if err != nil || !slices.Equal(versionsOf(applied), []int{1, 2}) {
			t.Fatalf("%s: %v %v", db.name, applied, err)
		}
		assertVersion(t, db, prefix, 2)
		assertNoMismatch(t, db, prefix)
		assertStoresWork(t, db, prefix, false)
		// and every later start finds nothing to do
		if applied, err := sqlstore.Migrate(ctx, db.ops, prefix); err != nil || len(applied) != 0 {
			t.Fatalf("%s: %v %v", db.name, applied, err)
		}
	}
}

// Two nodes start on a new database. The second looks at the version table before the first
// has noted anything there, and goes on when the first has created its first table: it must
// not take that table for one of a release before the schema had versions and create the
// others, as the first node then fails on them and leaves its migration started and never
// finished.
func TestNodeThatStartsWhileAnotherCreatesTheTablesWaitsForIt(t *testing.T) {
	for _, db := range databases(t) {
		// makes the version table, so that both nodes read it and neither creates it
		must(t, versions(t, db.ops, prefix).Baseline(ctx, nil))
		// the product name is asked for once, before the nodes start
		db.product(t)
		secondLooked, firstCreatedATable := make(chan struct{}), make(chan struct{})
		var closeSecondLooked, closeFirstCreated sync.Once
		var callsOfTheSecond atomic.Int32
		var secondDone, secondSawNoVersions atomic.Bool
		first := interceptedOps(db.ops, func(sql, phase string) error {
			if phase == "after" && strings.HasPrefix(sql, "CREATE TABLE") {
				created := false
				closeFirstCreated.Do(func() { close(firstCreatedATable); created = true })
				if created {
					// gives the second node the time to do what it does with that table
					seen := callsOfTheSecond.Load()
					for deadline := time.Now().Add(5 * time.Second); !secondDone.Load() && callsOfTheSecond.Load() < seen+3 && time.Now().Before(deadline); {
						runtime.Gosched()
					}
				}
			}
			return nil
		})
		second := interceptedOps(db.ops, func(sql, phase string) error {
			if phase == "after" {
				callsOfTheSecond.Add(1)
				if strings.Contains(sql, "FINISHED_AT FROM") {
					secondSawNoVersions.Store(true)
				}
				return nil
			}
			// it has read the versions and found none: now the first node starts. Before the
			// next statement and not after the query, whose rows hold the one connection of
			// SQLite until they are read
			if secondSawNoVersions.Load() {
				closeSecondLooked.Do(func() {
					close(secondLooked)
					<-firstCreatedATable
				})
			}
			return nil
		})
		var nodes sync.WaitGroup
		var errorOfFirst, errorOfSecond error
		nodes.Add(2)
		go func() {
			defer nodes.Done()
			defer secondDone.Store(true)
			_, errorOfSecond = sqlstore.Migrate(ctx, second, prefix)
		}()
		go func() {
			defer nodes.Done()
			<-secondLooked
			_, errorOfFirst = sqlstore.Migrate(ctx, first, prefix)
		}()
		nodes.Wait()
		if errorOfFirst != nil || errorOfSecond != nil {
			t.Fatalf("%s: %v, %v", db.name, errorOfFirst, errorOfSecond)
		}
		assertNoMismatch(t, db, prefix)
		assertVersion(t, db, prefix, 2)
		assertStoresWork(t, db, prefix, false)
	}
}

func TestNodeGivesUpOnAMigrationAnotherOneDoesNotFinish(t *testing.T) {
	for _, db := range databases(t) {
		migrator := versions(t, db.ops, prefix)
		must(t, migrator.Baseline(ctx, nil))
		// as a node that crashed left it
		_, err := db.ops.Update(ctx, "INSERT INTO EASYSSF_SCHEMA_VERSION (COMPONENT, VERSION, DESCRIPTION, STARTED_AT) VALUES (?, ?, ?, ?)", "receiver", 1, "baseline", time.Now().UnixMilli())
		must(t, err)
		migrator.Patience = 30 * time.Millisecond
		if _, err := migrator.Migrate(ctx, []sqlstore.Migration{{Version: 1, Description: "baseline"}}, nil); err == nil ||
			!strings.Contains(err.Error(), "Migration 1 of 'receiver' (baseline) was started and did not finish") {
			t.Fatalf("%s: %v", db.name, err)
		}
		// a migration says itself how long it is waited for, and a caller that gives up is told
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		_, err = migrator.Migrate(cancelled, []sqlstore.Migration{{Version: 1, Description: "baseline", Patience: time.Hour}}, nil)
		if db.name == "sqlite" && !errors.Is(err, context.Canceled) {
			t.Fatalf("%s: %v", db.name, err)
		}
		if err == nil {
			t.Fatalf("%s: waited for a migration that does not finish", db.name)
		}
		// and the receiver refuses the tables for it
		if mismatch, _ := sqlstore.Mismatch(ctx, db.ops, prefix); !strings.Contains(mismatch, "was started and did not finish") {
			t.Fatalf("%s: %s", db.name, mismatch)
		}
	}
}

// A prefix that names a schema, SSFQ.EASYSSF_: the tables are in that schema, and a constraint
// and an index are not named with it, which PostgreSQL refuses.
func TestTablesAreCreatedInTheSchemaAPrefixNames(t *testing.T) {
	for _, db := range databases(t) {
		if db.name == "sqlite" {
			// a schema of SQLite is a database that is attached
			continue
		}
		// MySQL and MariaDB have no CASCADE there, and no schema to drop on a first run
		_ = db.ops.Execute(ctx, "DROP SCHEMA IF EXISTS SSFQ CASCADE")
		_ = db.ops.Execute(ctx, "DROP SCHEMA IF EXISTS SSFQ")
		if err := db.ops.Execute(ctx, "CREATE SCHEMA SSFQ"); err != nil {
			t.Logf("%s: the user of this database may not create a schema: %v", db.name, err)
			continue
		}
		qualified := "SSFQ." + prefix
		applied, err := sqlstore.Migrate(ctx, db.ops, qualified)
		if err != nil || !slices.Equal(versionsOf(applied), []int{1, 2}) {
			t.Fatalf("%s: %v %v", db.name, applied, err)
		}
		assertNoMismatch(t, db, qualified)
		if exists, _ := db.ops.TableExists(ctx, "SSFQ.EASYSSF_PROCESSED_SET"); !exists {
			t.Fatalf("%s: no table in the schema", db.name)
		}
		// and none outside of it
		if exists, _ := db.ops.TableExists(ctx, "EASYSSF_PROCESSED_SET"); exists {
			t.Fatalf("%s: a table outside of the schema", db.name)
		}
		assertStoresWork(t, db, qualified, false)
		if applied, err := sqlstore.Migrate(ctx, db.ops, qualified); err != nil || len(applied) != 0 {
			t.Fatalf("%s: %v %v", db.name, applied, err)
		}
		_ = db.ops.Execute(ctx, "DROP SCHEMA IF EXISTS SSFQ CASCADE")
		_ = db.ops.Execute(ctx, "DROP SCHEMA IF EXISTS SSFQ")
	}
}

func TestTablesOfRelease090AreTakenForTheBaselineAndMigratedFromThere(t *testing.T) {
	for _, db := range databases(t) {
		// as 0.9.0 created them: nothing said about how identifiers are compared
		for _, statement := range createStatements(prefix) {
			must(t, db.ops.Execute(ctx, statement))
		}
		_, err := db.ops.Update(ctx, "INSERT INTO EASYSSF_PROCESSED_SET (ISSUER, JTI, STATE, STATE_CHANGED_AT) VALUES (?, ?, ?, ?)", issuer, "kept", "PROCESSED", time.Now().UnixMilli())
		must(t, err)

		// the baseline is noted, not run: creating the tables again would fail
		applied, err := sqlstore.Migrate(ctx, db.ops, prefix)
		if err != nil || !slices.Equal(versionsOf(applied), []int{2}) {
			t.Fatalf("%s: %v %v", db.name, applied, err)
		}
		assertVersion(t, db, prefix, 2)
		assertStoresWork(t, db, prefix, false)
		// with the rows it had
		if rows := count(t, db.ops, "EASYSSF_PROCESSED_SET"); rows != 2 {
			t.Fatalf("%s: %d", db.name, rows)
		}
	}
}

func TestTablesOfTheFirstReleaseAreBroughtToTheBaselineFirst(t *testing.T) {
	for _, db := range databases(t) {
		// 0.1.0: no state of a SET, and no table of acknowledgements
		for _, statement := range sqlstore.Statements(script(t, "V0_1_0__processed_sets_and_revocations.sql")) {
			must(t, db.ops.Execute(ctx, statement))
		}
		if exists, _ := db.ops.TableExists(ctx, "EASYSSF_POLL_ACK"); exists {
			t.Fatal(db.name)
		}
		applied, err := sqlstore.Migrate(ctx, db.ops, prefix)
		if err != nil || !slices.Equal(versionsOf(applied), []int{2}) {
			t.Fatalf("%s: %v %v", db.name, applied, err)
		}
		if missing := sqlstore.MissingUpgrades(ctx, db.ops, "EASYSSF_PROCESSED_SET", sqlstore.ProcessedSetUpgrades(prefix)); len(missing) != 0 {
			t.Fatalf("%s: %v", db.name, missing)
		}
		assertStoresWork(t, db, prefix, false)
	}
}

func TestReceiverAppliesItsOwnMigrationsAndLeavesTheOnesOfATransmitterAlone(t *testing.T) {
	for _, db := range databases(t) {
		// a transmitter in the same database, under the same prefix, with a migration of its own
		// that is at version 3 and one that failed
		transmitter, err := sqlstore.NewMigrator(db.ops, sqlstore.SchemaVersionTable(prefix), sqlstore.ComponentTransmitter)
		must(t, err)
		if _, err := transmitter.Migrate(ctx, []sqlstore.Migration{{Version: 1, Description: "one"}, {Version: 2, Description: "two"}, {Version: 3, Description: "three"},
			{Version: 4, Description: "broken", Statements: []string{"ALTER TABLE NO_SUCH_TABLE_OF_OURS ADD X INTEGER"}}}, nil); err == nil {
			t.Fatalf("%s: the migration of the transmitter did not fail", db.name)
		}
		// the receiver starts at its own version 1, and is not held up
		applied, err := sqlstore.Migrate(ctx, db.ops, prefix)
		if err != nil || !slices.Equal(versionsOf(applied), []int{1, 2}) {
			t.Fatalf("%s: %v %v", db.name, applied, err)
		}
		assertVersion(t, db, prefix, 2)
		if version, ok, err := transmitter.Version(ctx); err != nil || !ok || version != 3 {
			t.Fatalf("%s: %d %v", db.name, version, err)
		}
		assertNoMismatch(t, db, prefix)
		assertStoresWork(t, db, prefix, false)
	}
}

func TestStoresMigrateTheTablesTheyMayChangeAndRefuseTheOnesThatAreBehindOtherwise(t *testing.T) {
	for _, db := range databases(t) {
		// the tables of 0.9.0, where the receiver may not change them and has never versioned
		// them: taken at the word of the installation, and refused on MySQL and MariaDB for the
		// identifiers they take for the same
		for _, statement := range createStatements(prefix) {
			must(t, db.ops.Execute(ctx, statement))
		}
		config := receiver.DefaultConfig()
		config.Data.InitializeSchema = receiver.SchemaNever
		err := sqlstore.NewStores(db.ops, config).PrepareTables(ctx)
		var inexact *sqlstore.IdentifierError
		if db.changeable(t) {
			if !errors.As(err, &inexact) || inexact.Table != "EASYSSF_PROCESSED_SET" || len(inexact.Statements) != 1 {
				t.Fatalf("%s: %v", db.name, err)
			}
		} else if err != nil {
			t.Fatalf("%s: %v", db.name, err)
		}
		// where it may change them, it brings them to the schema of the release
		config.Data.InitializeSchema = receiver.SchemaAlways
		must(t, sqlstore.NewStores(db.ops, config).PrepareTables(ctx))
		assertVersion(t, db, prefix, 2)
		must(t, sqlstore.NewStores(db.ops, config).PrepareTables(ctx))
		config.Data.InitializeSchema = receiver.SchemaNever
		must(t, sqlstore.NewStores(db.ops, config).PrepareTables(ctx))
		// tables the library versioned have to be at the version of the release
		_, err = db.ops.Update(ctx, "DELETE FROM EASYSSF_SCHEMA_VERSION WHERE COMPONENT = ? AND VERSION = ?", "receiver", 2)
		must(t, err)
		err = sqlstore.NewStores(db.ops, config).PrepareTables(ctx)
		if err == nil || !strings.Contains(err.Error(), "not at the schema of this release: migration 2 of 'receiver' (exact identifiers) was not applied") ||
			!strings.Contains(err.Error(), "migration/") || !strings.Contains(err.Error(), "initialize-schema") {
			t.Fatalf("%s: %v", db.name, err)
		}
	}
}

// The identifiers

func TestSchemaFilesForMySQLAndMariaDBMatchTheStatementsThatMakeThemCompareIdentifiersExactly(t *testing.T) {
	for _, c := range []struct{ product, script, collation string }{
		{"MySQL", sqlstore.MySQLSchemaSQL, "utf8mb4_0900_bin"}, {"MariaDB", sqlstore.MariaDBSchemaSQL, "utf8mb4_nopad_bin"},
	} {
		expected := make([]string, 0, len(storeTables))
		for _, table := range storeTables {
			expected = append(expected, sqlstore.ExactIdentifierStatements(table, c.product)...)
		}
		actual := sqlstore.Statements(c.script)
		if len(actual) != 3 || normalized(actual) != normalized(expected) {
			t.Fatalf("%s: %v\n%v", c.product, actual, expected)
		}
		for _, statement := range actual {
			if !strings.Contains(statement, c.collation) {
				t.Fatalf("%s: %s", c.product, statement)
			}
		}
	}
	if len(sqlstore.ExactIdentifierStatements(storeTables[0], "PostgreSQL")) != 0 || len(sqlstore.ExactIdentifierStatements(storeTables[0], "")) != 0 ||
		len(sqlstore.ExactIdentifierStatements("SOME_TABLE", "MySQL")) != 0 {
		t.Fatal("statements for a database or a table that has none")
	}
	if _, err := sqlstore.ComparesIdentifiersExactly(ctx, databases(t)[0].ops, "SOME_TABLE"); err == nil || !strings.Contains(err.Error(), "Not a table of the easyssf receiver") {
		t.Fatalf("%v", err)
	}
}

func TestSetsWhoseIdentifiersDifferOnlyInCaseOrAccentsAreDifferentSets(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		store := sqlstore.NewJTIDedupStore(db.ops, prefix)
		// RFC 7519, section 4.1.7: a jti is a case-sensitive string
		for _, set := range []*ssf.EventToken{token("order-A"), token("order-a"), token("ord\u00e9r-a"), tokenOf("https://IDP.example", "order-A")} {
			if !claimState(t, store, set).IsGranted() {
				t.Fatalf("%s: %s of %s was taken for another", db.name, set.JTI(), set.Issuer())
			}
		}
		if rows := count(t, db.ops, "EASYSSF_PROCESSED_SET"); rows != 4 {
			t.Fatalf("%s: %d", db.name, rows)
		}
		if claimState(t, store, token("order-a")).IsGranted() {
			t.Fatal(db.name)
		}
	}
}

func pendingJTIs(t *testing.T, store *sqlstore.PollAckStore, iss string) []string {
	t.Helper()
	pending, err := store.Pending(ctx, iss, 10)
	must(t, err)
	jtis := make([]string, 0, len(pending))
	for _, ack := range pending {
		jtis = append(jtis, ack.JTI)
	}
	slices.Sort(jtis)
	return jtis
}

func TestAcknowledgementsWhoseIdentifiersDifferOnlyInCaseAreKeptAndRemovedApart(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		store := sqlstore.NewPollAckStore(db.ops, prefix)
		must(t, store.Record(ctx, issuer, receiver.Ack("order-A")))
		must(t, store.Record(ctx, issuer, receiver.Ack("order-a")))
		must(t, store.Record(ctx, "https://IDP.example", receiver.Ack("order-A")))
		if jtis := pendingJTIs(t, store, issuer); !slices.Equal(jtis, []string{"order-A", "order-a"}) {
			t.Fatalf("%s: %v", db.name, jtis)
		}
		must(t, store.Remove(ctx, issuer, []string{"order-A"}))
		if jtis := pendingJTIs(t, store, issuer); !slices.Equal(jtis, []string{"order-a"}) {
			t.Fatalf("%s: %v", db.name, jtis)
		}
		if size, _ := store.Size(ctx, "https://IDP.example"); size != 1 {
			t.Fatalf("%s: %d", db.name, size)
		}
	}
}

func sessionRevoked(t *testing.T, store *sqlstore.TokenRevocationStore, iss, session string) bool {
	t.Helper()
	revoked, err := store.IsSessionRevoked(ctx, iss, session)
	must(t, err)
	return revoked
}

func subjectRevokedAt(t *testing.T, store *sqlstore.TokenRevocationStore, iss, subject string) time.Time {
	t.Helper()
	revokedAt, err := store.SubjectRevokedAt(ctx, iss, subject)
	must(t, err)
	return revokedAt
}

func TestRevocationOfASessionDoesNotRevokeOneWhoseIdDiffersOnlyInCase(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		store := sqlstore.NewTokenRevocationStore(db.ops, prefix, time.Hour)
		now := time.UnixMilli(time.Now().UnixMilli()).UTC()
		must(t, store.RevokeSession(ctx, issuer, "session-A"))
		must(t, store.RevokeSubject(ctx, issuer, "Alice", now))
		if !sessionRevoked(t, store, issuer, "session-A") || sessionRevoked(t, store, issuer, "session-a") || sessionRevoked(t, store, "https://IDP.example", "session-A") {
			t.Fatalf("%s: a session whose id differs in case", db.name)
		}
		if !subjectRevokedAt(t, store, issuer, "alice").IsZero() || !subjectRevokedAt(t, store, issuer, "Alice").Equal(now) {
			t.Fatalf("%s: a subject whose id differs in case", db.name)
		}
	}
}

func TestExistingTablesRequireExplicitCollationChanges(t *testing.T) {
	identifiers := regexp.MustCompile(`(ISSUER|JTI|ID) VARCHAR\(255\) NOT NULL`)
	for _, db := range databases(t) {
		createTables(t, db.ops)
		type table struct {
			name    string
			create  []string
			prepare func(create bool) error
		}
		tables := []table{
			{"EASYSSF_PROCESSED_SET", sqlstore.CreateProcessedSetTable(prefix), func(create bool) error {
				return sqlstore.NewJTIDedupStore(db.ops, prefix).PrepareTable(ctx, create, "")
			}},
			{"EASYSSF_REVOCATION", sqlstore.CreateRevocationTable(prefix), func(create bool) error {
				return sqlstore.NewTokenRevocationStore(db.ops, prefix, time.Hour).PrepareTable(ctx, create, "")
			}},
			{"EASYSSF_POLL_ACK", sqlstore.CreatePollAckTable(prefix), func(create bool) error {
				return sqlstore.NewPollAckStore(db.ops, prefix).PrepareTable(ctx, create, "")
			}},
		}
		if len(db.inexact) == 0 {
			t.Fatalf("%s: no type that compares inexactly to try", db.name)
		}
		for _, inexact := range db.inexact {
			for _, table := range tables {
				name := db.name + ": " + table.name + " as " + inexact
				if exact, err := sqlstore.ComparesIdentifiersExactly(ctx, db.ops, table.name); err != nil || !exact {
					t.Fatalf("%s: %v", name, err)
				}
				must(t, db.ops.Execute(ctx, "DROP TABLE "+table.name))
				// the table as a database with such a collation creates it
				for _, statement := range table.create {
					must(t, db.ops.Execute(ctx, identifiers.ReplaceAllString(statement, "$1 "+inexact+" NOT NULL")))
				}
				// even with creation enabled, startup must not rebuild an existing table
				err := table.prepare(true)
				var refused *sqlstore.IdentifierError
				var failed *sqlstore.Error
				if !errors.As(err, &refused) && !errors.As(err, &failed) {
					t.Fatalf("%s: %v", name, err)
				}
				// the statements as they are run, not as a list is printed
				if !strings.Contains(err.Error(), table.name) || !strings.Contains(err.Error(), "schema-mariadb.sql") || !strings.Contains(err.Error(), "schema-mysql.sql") ||
					strings.Contains(err.Error(), "[ALTER") {
					t.Fatalf("%s: %v", name, err)
				}
				if refused != nil && (refused.Table != table.name || db.changeable(t) != (len(refused.Statements) == 1) ||
					db.changeable(t) != strings.Contains(err.Error(), "Run: ALTER TABLE "+table.name+" MODIFY ISSUER")) {
					t.Fatalf("%s: %v", name, err)
				}
				// the probe leaves no row behind
				if rows := count(t, db.ops, table.name); rows != 0 {
					t.Fatalf("%s: %d rows", name, rows)
				}
				if db.changeable(t) {
					migrateIdentifiers(t, db.ops, table.name)
					if exact, err := sqlstore.ComparesIdentifiersExactly(ctx, db.ops, table.name); err != nil || !exact {
						t.Fatalf("%s: %v", name, err)
					}
					must(t, table.prepare(false))
				} else {
					must(t, db.ops.Execute(ctx, "DROP TABLE "+table.name))
					must(t, table.prepare(true))
				}
			}
		}
	}
}

func TestProbeThatFailsForAnotherReasonThanItsCharactersDoesNotPassForATableToChange(t *testing.T) {
	timeout := errors.New("query timed out")
	for _, db := range databases(t) {
		createTables(t, db.ops)
		for _, failing := range []string{"INSERT", " IN ("} {
			timingOut := interceptedOps(db.ops, func(sql, phase string) error {
				if phase == "before" && (strings.HasPrefix(sql, "ALTER") || strings.HasPrefix(sql, "CREATE") || strings.HasPrefix(sql, "DROP")) {
					t.Errorf("%s: the table must not be changed: %s", db.name, sql)
				}
				if phase == "before" && strings.Contains(sql, failing) {
					return timeout
				}
				return nil
			})
			err := sqlstore.RequireExactIdentifiers(ctx, timingOut, "EASYSSF_POLL_ACK")
			var failed *sqlstore.Error
			var refused *sqlstore.IdentifierError
			if !errors.As(err, &failed) || errors.As(err, &refused) || !errors.Is(err, timeout) || !strings.Contains(err.Error(), "Could not check Unicode support in EASYSSF_POLL_ACK") {
				t.Fatalf("%s, %s: %v", db.name, failing, err)
			}
			// the probe leaves no row behind
			if rows := count(t, db.ops, "EASYSSF_POLL_ACK"); rows != 0 {
				t.Fatalf("%s, %s: %d rows", db.name, failing, rows)
			}
		}
	}
}

func TestIdentifiersOutsideOfTheBasicMultilingualPlaneAreKept(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		// "one" and U+1F600, which utf8mb3 of MySQL and MariaDB does not keep
		jti := "one\U0001F600"
		dedup := sqlstore.NewJTIDedupStore(db.ops, prefix)
		if !claimState(t, dedup, token(jti)).IsGranted() || claimState(t, dedup, token(jti)).IsGranted() {
			t.Fatal(db.name)
		}
		acks := sqlstore.NewPollAckStore(db.ops, prefix)
		must(t, acks.Record(ctx, issuer, receiver.Ack(jti)))
		if jtis := pendingJTIs(t, acks, issuer); !slices.Equal(jtis, []string{jti}) {
			t.Fatalf("%s: %q", db.name, jtis)
		}
		revocations := sqlstore.NewTokenRevocationStore(db.ops, prefix, time.Hour)
		must(t, revocations.RevokeSession(ctx, issuer, jti))
		if !sessionRevoked(t, revocations, issuer, jti) {
			t.Fatal(db.name)
		}
	}
}

func TestIdentifiersThatDifferInATrailingSpaceOrInTheWayAnAccentIsWrittenAreDifferentOnes(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		dedup := sqlstore.NewJTIDedupStore(db.ops, prefix)
		// a jti is compared as it is, code point for code point (RFC 7519, section 4.1.7, and
		// section 7.1 on comparing strings: no Unicode Normalization)
		for _, set := range []*ssf.EventToken{token("order-X"), token("order-X "), token("caf\u00e9"), token("cafe\u0301"), token("ca\u200Bf\u00e9"), tokenOf(issuer+" ", "order-X")} {
			if !claimState(t, dedup, set).IsGranted() {
				t.Fatalf("%s: %q of %q was taken for another", db.name, set.JTI(), set.Issuer())
			}
		}
		if rows := count(t, db.ops, "EASYSSF_PROCESSED_SET"); rows != 6 {
			t.Fatalf("%s: %d", db.name, rows)
		}
		if claimState(t, dedup, token("order-X ")).IsGranted() {
			t.Fatal(db.name)
		}

		acks := sqlstore.NewPollAckStore(db.ops, prefix)
		for _, jti := range []string{"order-X", "order-X ", "caf\u00e9", "cafe\u0301"} {
			must(t, acks.Record(ctx, issuer, receiver.Ack(jti)))
		}
		must(t, acks.Remove(ctx, issuer, []string{"order-X", "caf\u00e9"}))
		if jtis := pendingJTIs(t, acks, issuer); !slices.Equal(jtis, []string{"cafe\u0301", "order-X "}) {
			t.Fatalf("%s: %q", db.name, jtis)
		}

		revocations := sqlstore.NewTokenRevocationStore(db.ops, prefix, time.Hour)
		must(t, revocations.RevokeSession(ctx, issuer, "session-X"))
		must(t, revocations.RevokeSession(ctx, issuer, "caf\u00e9"))
		if sessionRevoked(t, revocations, issuer, "session-X ") || sessionRevoked(t, revocations, issuer, "cafe\u0301") || !sessionRevoked(t, revocations, issuer, "caf\u00e9") {
			t.Fatal(db.name)
		}
	}
}

func TestErrorDescriptionADatabaseDoesNotKeepIsStoredWithTheCharactersReplaced(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		store := sqlstore.NewPollAckStore(db.ops, prefix)
		// U+0000, which PostgreSQL takes in no text column, a description cut in the middle of
		// a character that is two UTF-16 code units, and text that is not Unicode: in Go a
		// byte that is not UTF-8, where Java has a surrogate without its pair
		must(t, store.Record(ctx, issuer, receiver.AckError("jti-1", receiver.InvalidRequest, "The SET has the jti 'a\x00b'")))
		must(t, store.Record(ctx, issuer, receiver.AckError("jti-2", receiver.InvalidRequest, strings.Repeat("x", 1023)+"\U0001F600")))
		must(t, store.Record(ctx, issuer, receiver.AckError("jti-3", receiver.InvalidRequest, "half \xff of a pair")))
		must(t, store.Record(ctx, issuer, receiver.AckError("jti-4", receiver.InvalidRequest, strings.Repeat("\U0001F600", 600))))
		pending, err := store.Pending(ctx, issuer, 10)
		must(t, err)
		descriptions := map[string]string{}
		for _, ack := range pending {
			descriptions[ack.JTI] = ack.Description
		}
		if descriptions["jti-1"] != "The SET has the jti 'a\uFFFDb'" || descriptions["jti-2"] != strings.Repeat("x", 1023)+"\uFFFD" ||
			descriptions["jti-3"] != "half \uFFFD of a pair" || descriptions["jti-4"] != strings.Repeat("\U0001F600", 512) {
			t.Fatalf("%s: %q", db.name, descriptions)
		}
	}
}

func TestLegacyErrorDescriptionRequiresExplicitMigration(t *testing.T) {
	for _, db := range databases(t) {
		if !db.changeable(t) {
			continue
		}
		createTables(t, db.ops)
		description := "The SET has the jti 'a\uFFFDb \u0436 \U0001F600'"
		// the identifiers were made exact by the statements of an earlier snapshot, the
		// description is as the installation created it
		must(t, db.ops.Execute(ctx, "ALTER TABLE EASYSSF_POLL_ACK MODIFY ERROR_DESCRIPTION VARCHAR(1024) CHARACTER SET latin1"))
		store := sqlstore.NewPollAckStore(db.ops, prefix)
		var failed *sqlstore.Error
		if err := store.PrepareTable(ctx, false, ""); !errors.As(err, &failed) || !strings.Contains(err.Error(), "EASYSSF_POLL_ACK") {
			t.Fatalf("%s: %v", db.name, err)
		}
		migrateIdentifiers(t, db.ops, "EASYSSF_POLL_ACK")
		must(t, store.PrepareTable(ctx, false, ""))
		must(t, store.Record(ctx, issuer, receiver.AckError("jti-\u0436", receiver.InvalidRequest, description)))
		pending, err := store.Pending(ctx, issuer, 10)
		if err != nil || len(pending) != 1 || pending[0].JTI != "jti-\u0436" || pending[0].Description != description {
			t.Fatalf("%s: %q %v", db.name, pending, err)
		}
	}
}

// The revocations of ids a column cannot keep

// the SHA-256 of 300 times "s" in UTF-16, the high byte first, as the Java library keeps it
const hashOfLongSession = "d7461b444dfad14e0f5c7a27f9dda13c04df7eded2f9e1e29b20233a2df268ba"

func kinds(t *testing.T, ops *sqlstore.Operations, column, value string) []string {
	t.Helper()
	rows, err := ops.Query(ctx, "SELECT KIND FROM EASYSSF_REVOCATION WHERE "+column+" = ?", -1, value)
	must(t, err)
	found := make([]string, 0, len(rows))
	for _, row := range rows {
		found = append(found, row.String(0))
	}
	slices.Sort(found)
	return found
}

func TestSessionWhoseIdLooksLikeTheHashOfAnotherIsNotRevokedWithIt(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		store := sqlstore.NewTokenRevocationStore(db.ops, prefix, time.Hour)
		now := time.UnixMilli(time.Now().UnixMilli()).UTC()
		longSession := strings.Repeat("s", 300)
		must(t, store.RevokeSession(ctx, issuer, longSession))
		must(t, store.RevokeSubject(ctx, issuer, longSession, now))
		if found := kinds(t, db.ops, "ID", hashOfLongSession); !slices.Equal(found, []string{"SESSION/ID", "SUBJECT/ID"}) {
			t.Fatalf("%s: %v", db.name, found)
		}
		// the text the row of the long id holds is the id of another session
		if sessionRevoked(t, store, issuer, hashOfLongSession) || !subjectRevokedAt(t, store, issuer, hashOfLongSession).IsZero() ||
			isRevoked(t, store, revokedClaims(issuer, hashOfLongSession, hashOfLongSession, now.Add(-time.Second))) {
			t.Fatalf("%s: revoked with the session whose hash it is", db.name)
		}
		if !sessionRevoked(t, store, issuer, longSession) || !isRevoked(t, store, revokedClaims(issuer, "", longSession, now.Add(time.Minute))) ||
			isRevoked(t, store, revokedClaims(issuer, longSession, "", now.Add(time.Minute))) {
			t.Fatalf("%s: the long session", db.name)
		}
		// which can be revoked on its own
		must(t, store.RevokeSession(ctx, issuer, hashOfLongSession))
		if !sessionRevoked(t, store, issuer, hashOfLongSession) || count(t, db.ops, "EASYSSF_REVOCATION") != 3 {
			t.Fatal(db.name)
		}
		// an issuer is kept the same way
		longIssuer := "https://idp.example/" + strings.Repeat("t", 300)
		must(t, store.RevokeSession(ctx, longIssuer, "session-1"))
		must(t, store.RevokeSession(ctx, longIssuer, longSession))
		hashed := kinds(t, db.ops, "KIND", "SESSION/ISS")
		rows, err := db.ops.Query(ctx, "SELECT ISSUER FROM EASYSSF_REVOCATION WHERE KIND = ?", -1, "SESSION/ISS")
		must(t, err)
		if len(hashed) != 1 || len(rows) != 1 || len(rows[0].String(0)) != 64 {
			t.Fatalf("%s: %v %v", db.name, hashed, rows)
		}
		hashOfLongIssuer := rows[0].String(0)
		if sessionRevoked(t, store, hashOfLongIssuer, "session-1") || sessionRevoked(t, store, longIssuer, hashOfLongSession) || !sessionRevoked(t, store, longIssuer, longSession) {
			t.Fatalf("%s: the long issuer", db.name)
		}
		if found := kinds(t, db.ops, "ISSUER", hashOfLongIssuer); !slices.Equal(found, []string{"SESSION/ISS", "SESSION/ISS+ID"}) {
			t.Fatalf("%s: %v", db.name, found)
		}
	}
}

func TestRevocationsOfEarlierReleasesStayInEffectWhateverTheIdLooksLike(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		now := time.UnixMilli(time.Now().UnixMilli()).UTC()
		// 0.9.0 kept every id as it is, under the kinds SESSION and SUBJECT
		ids := []string{"ordinary", "easyssf:sha256:abc", "easyssf:sha256:" + strings.Repeat("0", 64), strings.Repeat("0", 64), "SESSION/ID"}
		for _, id := range ids {
			for _, kind := range []string{"SESSION", "SUBJECT"} {
				_, err := db.ops.Update(ctx, "INSERT INTO EASYSSF_REVOCATION (KIND, ISSUER, ID, REVOKED_AT, EXPIRES_AT) VALUES (?, ?, ?, ?, ?)",
					kind, issuer, id, now.UnixMilli(), now.Add(time.Hour).UnixMilli())
				must(t, err)
			}
		}
		store := sqlstore.NewTokenRevocationStore(db.ops, prefix, time.Hour)
		for _, id := range ids {
			if !sessionRevoked(t, store, issuer, id) || !subjectRevokedAt(t, store, issuer, id).Equal(now) ||
				!isRevoked(t, store, revokedClaims(issuer, id, "", now.Add(-time.Second))) {
				t.Fatalf("%s: %s", db.name, id)
			}
		}
		// and are renewed in their row
		must(t, store.RevokeSession(ctx, issuer, "easyssf:sha256:abc"))
		if rows := count(t, db.ops, "EASYSSF_REVOCATION"); rows != int64(2*len(ids)) {
			t.Fatalf("%s: %d", db.name, rows)
		}
	}
}

func TestSessionsAndSubjectsWhoseIdAColumnCannotKeepAreRevokedLikeAnyOther(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		store := sqlstore.NewTokenRevocationStore(db.ops, prefix, time.Hour)
		now := time.UnixMilli(time.Now().UnixMilli()).UTC()
		// longer than the column, and U+0000, which PostgreSQL keeps in no text column
		longSession := strings.Repeat("s", 300)
		nulSession := "session-\x00-1"
		longSubject := "https://idp.example/users/" + strings.Repeat("u", 300)
		must(t, store.RevokeSession(ctx, issuer, longSession))
		must(t, store.RevokeSession(ctx, issuer, nulSession))
		must(t, store.RevokeSubject(ctx, issuer, longSubject, now))
		// revoked again: the same row
		must(t, store.RevokeSession(ctx, issuer, longSession))
		if rows := count(t, db.ops, "EASYSSF_REVOCATION"); rows != 3 {
			t.Fatalf("%s: %d", db.name, rows)
		}
		if !sessionRevoked(t, store, issuer, longSession) || !sessionRevoked(t, store, issuer, nulSession) || !subjectRevokedAt(t, store, issuer, longSubject).Equal(now) ||
			!isRevoked(t, store, revokedClaims(issuer, longSubject, "", now.Add(-time.Second))) {
			t.Fatalf("%s: not revoked", db.name)
		}
		// not the ones that share what a column would have kept of them
		for _, other := range []string{strings.Repeat("s", 301), strings.Repeat("s", 255), "session-\x00-2", "session-"} {
			if sessionRevoked(t, store, issuer, other) {
				t.Fatalf("%s: %q", db.name, other)
			}
		}
		if !subjectRevokedAt(t, store, issuer, longSubject+"x").IsZero() {
			t.Fatal(db.name)
		}
		// an issuer is kept the same way
		longIssuer := "https://idp.example/" + strings.Repeat("t", 300)
		must(t, store.RevokeSession(ctx, longIssuer, "session-1"))
		if !sessionRevoked(t, store, longIssuer, "session-1") || sessionRevoked(t, store, longIssuer+"x", "session-1") {
			t.Fatal(db.name)
		}
		// an id of 255 characters is kept as it is, and so is one of 255 UTF-16 code units,
		// which is how the Java library counts
		must(t, store.RevokeSession(ctx, issuer, strings.Repeat("k", 255)))
		if found := kinds(t, db.ops, "ID", strings.Repeat("k", 255)); !slices.Equal(found, []string{"SESSION"}) {
			t.Fatalf("%s: %v", db.name, found)
		}
		// 127 characters outside of the Basic Multilingual Plane are 254 code units, 128 are 256
		must(t, store.RevokeSession(ctx, issuer, strings.Repeat("\U0001F600", 127)))
		must(t, store.RevokeSession(ctx, issuer, strings.Repeat("\U0001F600", 128)))
		if found := kinds(t, db.ops, "ID", strings.Repeat("\U0001F600", 127)); !slices.Equal(found, []string{"SESSION"}) {
			t.Fatalf("%s: %v", db.name, found)
		}
		if found := kinds(t, db.ops, "ID", "69788a834f164ac5a37e97a8c99f435a3f7f49a71cffcdf47a126aca41476fc0"); !slices.Equal(found, []string{"SESSION/ID"}) {
			t.Fatalf("%s: %v", db.name, found)
		}
		// text that is not Unicode, as the sid of an access token may be: told apart
		must(t, store.RevokeSession(ctx, issuer, "sid-\xff"))
		if !sessionRevoked(t, store, issuer, "sid-\xff") || sessionRevoked(t, store, issuer, "sid-\xfe") || sessionRevoked(t, store, issuer, "sid-\uFFFD") {
			t.Fatalf("%s: text that is not Unicode", db.name)
		}
	}
}
