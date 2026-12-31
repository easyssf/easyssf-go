package sqlstore_test

// AbstractJdbcSsfStoresTests and DataSourceSsfJdbcOperationsTests of the Java library, on SQLite
// always, and on PostgreSQL, MySQL and MariaDB when EASYSSF_DATABASE_TESTS=true and
// EASYSSF_POSTGRES_URL / EASYSSF_MYSQL_URL / EASYSSF_MARIADB_URL name the databases. The tests
// of the schema, its versions and the identifiers are in schema_test.go.

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"

	"github.com/easyssf/easyssf-go/receiver"
	"github.com/easyssf/easyssf-go/receiver/sqlstore"
	"github.com/easyssf/easyssf-go/ssf"
)

const prefix = "EASYSSF_"

var ctx = context.Background()

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock { return &testClock{now: time.Now()} }

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// sharedDatabases serialises the tests on PostgreSQL, MySQL and MariaDB: go test runs the tests
// of a package in parallel only when asked, but the databases are shared by all of them, each
// dropping and creating the same tables. SQLite is in memory and private to the test.
var sharedDatabases sync.Mutex

type database struct {
	name string
	ops  *sqlstore.Operations
	// inexact are column types that take two identifiers for one on this database
	inexact []string
}

// product is the name of the database product.
func (d database) product(t *testing.T) string {
	t.Helper()
	product, err := d.ops.DatabaseProductName(ctx)
	must(t, err)
	return product
}

// changeable says whether the library has the statements that make a table of this database
// compare identifiers exactly.
func (d database) changeable(t *testing.T) bool {
	product := d.product(t)
	return product == "MySQL" || product == "MariaDB"
}

var testTables = []string{"EASYSSF_PROCESSED_SET", "EASYSSF_REVOCATION", "EASYSSF_POLL_ACK", "EASYSSF_SCHEMA_VERSION",
	"X_PROCESSED_SET", "MY_PROCESSED_SET", "MY_REVOCATION", "MY_POLL_ACK", "MY_SCHEMA_VERSION"}

// databases are every database the tests run on, each empty: SQLite in memory always, the
// others when opted in.
func databases(t *testing.T) []database {
	t.Helper()
	sqlite, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	sqlite.SetMaxOpenConns(1)
	t.Cleanup(func() { sqlite.Close() })
	// NOCASE folds the letters of ASCII, RTRIM ignores trailing spaces
	all := []database{{"sqlite", sqlstore.NewOperations(sqlite, sqlstore.SQLite), []string{"VARCHAR(255) COLLATE NOCASE", "VARCHAR(255) COLLATE RTRIM"}}}
	if os.Getenv("EASYSSF_DATABASE_TESTS") != "true" {
		return all
	}
	sharedDatabases.Lock()
	t.Cleanup(sharedDatabases.Unlock)
	for _, candidate := range []struct {
		name, driver, env string
		dialect           sqlstore.Dialect
		inexact           []string
	}{
		// a collation that ignores case, and one that is sensitive to case and accents but takes
		// the two ways to write a letter with an accent for the same
		{"postgres", "pgx", "EASYSSF_POSTGRES_URL", sqlstore.PostgreSQL, []string{"VARCHAR(255) COLLATE EASYSSF_IGNORES_CASE", "VARCHAR(255) COLLATE EASYSSF_UNICODE"}},
		// the default collation of MySQL 8, named so that the test does not depend on the one of
		// the server; the binary one of MySQL 5.7, which ignores trailing spaces; one that is
		// sensitive to case and accents, but takes the two ways to write a letter with an accent
		// for the same; and the character sets of an old installation, which do not keep every
		// identifier: latin1 cannot be compared with one outside of it, ascii does not keep the
		// accent of the probe, utf8mb3 no character outside of the Basic Multilingual Plane
		{"mysql", "mysql", "EASYSSF_MYSQL_URL", sqlstore.MySQL, []string{
			"VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci", "VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin",
			"VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs", "VARCHAR(255) CHARACTER SET latin1 COLLATE latin1_bin",
			"VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin", "VARCHAR(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_bin"}},
		// the same for MariaDB, whose default collation before 11.5 is utf8mb4_general_ci
		{"mariadb", "mysql", "EASYSSF_MARIADB_URL", sqlstore.MariaDB, []string{
			"VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci", "VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin",
			"VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_uca1400_nopad_as_cs", "VARCHAR(255) CHARACTER SET latin1 COLLATE latin1_bin",
			"VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin", "VARCHAR(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_nopad_bin"}},
	} {
		url := os.Getenv(candidate.env)
		if url == "" {
			continue
		}
		db, err := sql.Open(candidate.driver, url)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		ops := sqlstore.NewOperations(db, candidate.dialect)
		for _, table := range testTables {
			must(t, ops.Execute(ctx, "DROP TABLE IF EXISTS "+table))
		}
		if candidate.name == "postgres" {
			// PostgreSQL compares exactly unless a column is given a collation that does not
			must(t, ops.Execute(ctx, "CREATE COLLATION IF NOT EXISTS EASYSSF_IGNORES_CASE (provider = icu, locale = 'und-u-ks-level1', deterministic = false)"))
			must(t, ops.Execute(ctx, "CREATE COLLATION IF NOT EXISTS EASYSSF_UNICODE (provider = icu, locale = 'und', deterministic = false)"))
		}
		all = append(all, database{candidate.name, ops, candidate.inexact})
	}
	return all
}

// createTables creates the tables as a fresh installation has them: schema.sql, and what MySQL
// and MariaDB need on top, schema-mysql.sql and schema-mariadb.sql.
func createTables(t *testing.T, ops *sqlstore.Operations) {
	t.Helper()
	for _, statement := range sqlstore.Statements(sqlstore.SchemaSQL) {
		if err := ops.Execute(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	for _, table := range []string{"EASYSSF_PROCESSED_SET", "EASYSSF_REVOCATION", "EASYSSF_POLL_ACK"} {
		migrateIdentifiers(t, ops, table)
	}
}

// migrateIdentifiers makes a table compare identifiers exactly, where the database needs
// statements for that.
func migrateIdentifiers(t *testing.T, ops *sqlstore.Operations, table string) {
	t.Helper()
	product, err := ops.DatabaseProductName(ctx)
	must(t, err)
	for _, statement := range sqlstore.ExactIdentifierStatements(table, product) {
		must(t, ops.Execute(ctx, statement))
	}
}

// script is a migration script by its file name.
func script(t *testing.T, name string) string {
	t.Helper()
	for _, candidate := range sqlstore.MigrationScripts {
		if candidate.Name == name {
			return candidate.SQL
		}
	}
	t.Fatalf("no migration script %s", name)
	return ""
}

func count(t *testing.T, ops *sqlstore.Operations, table string) int64 {
	t.Helper()
	rows, err := ops.Query(ctx, "SELECT COUNT(*) FROM "+table, 1)
	must(t, err)
	n, _ := rows[0].Int64(0)
	return n
}

func token(jti string) *ssf.EventToken {
	return ssf.EventTokenFromClaims(ssf.Claims{"jti": jti, "iss": "https://t.example", "iat": float64(1), "events": ssf.Claims{"e": ssf.Claims{}}})
}

func claimState(t *testing.T, store receiver.JTIDedupStore, set *ssf.EventToken) receiver.JTIClaim {
	t.Helper()
	claim, err := store.Claim(ctx, set)
	if err != nil {
		t.Fatal(err)
	}
	return claim
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestSchemaFileMatchesTheStatementsThatCreateTheTables(t *testing.T) {
	var expected []string
	for _, statements := range [][]string{sqlstore.CreateProcessedSetTable(prefix), sqlstore.CreateRevocationTable(prefix), sqlstore.CreatePollAckTable(prefix)} {
		for _, statement := range statements {
			expected = append(expected, strings.Join(strings.Fields(statement), " "))
		}
	}
	actual := sqlstore.Statements(sqlstore.SchemaSQL)
	if strings.Join(actual, "\n") != strings.Join(expected, "\n") {
		t.Fatalf("schema.sql differs from the statements:\n%v\n%v", actual, expected)
	}
	if sqlstore.MigrationScripts[0].Name != "V0_1_0__processed_sets_and_revocations.sql" || len(sqlstore.MigrationScripts) != 7 {
		t.Fatalf("oldest first: %v", sqlstore.MigrationScripts)
	}
	for _, migration := range sqlstore.MigrationScripts {
		// nothing to run where identifiers are compared exactly by default
		if len(sqlstore.Statements(migration.SQL)) == 0 && migration.Name != "V2__exact_identifiers.sql" {
			t.Fatal(migration.Name)
		}
	}
}

func TestPlaceholdersAreRewrittenForPostgresOnly(t *testing.T) {
	if sql, _ := sqlstore.Placeholders("SELECT ? , ?", 2, sqlstore.PostgreSQL); sql != "SELECT $1 , $2" {
		t.Fatal(sql)
	}
	if sql, _ := sqlstore.Placeholders("SELECT ? , ?", 2, sqlstore.SQLite); sql != "SELECT ? , ?" {
		t.Fatal(sql)
	}
	if _, err := sqlstore.Placeholders("SELECT ?", 2, sqlstore.PostgreSQL); err == nil {
		t.Fatal("count")
	}
	if _, err := sqlstore.Placeholders("SELECT 1", 1, sqlstore.MySQL); err == nil {
		t.Fatal("count")
	}
	if dialect, ok := sqlstore.DialectFor("pgx"); !ok || dialect.Name != "postgres" {
		t.Fatal("pgx")
	}
	if dialect, ok := sqlstore.DialectFor("mariadb"); !ok || dialect.Name != "mariadb" || dialect.ProductName != "MariaDB" {
		t.Fatal("mariadb")
	}
	if _, ok := sqlstore.DialectFor("oracle"); ok {
		t.Fatal("unknown")
	}
}

func TestMigrationScriptsLeadToTheCurrentSchema(t *testing.T) {
	for _, db := range databases(t) {
		for _, name := range []string{"V0_1_0__processed_sets_and_revocations.sql", "V0_3_0__dedup_state_and_poll_acks.sql", "V0_4_0__state_changed_at.sql"} {
			for _, statement := range sqlstore.Statements(script(t, name)) {
				if err := db.ops.Execute(ctx, statement); err != nil {
					t.Fatalf("%s: %v", db.name, err)
				}
			}
		}
		// what MySQL and MariaDB need on top, schema-mysql.sql and schema-mariadb.sql
		for _, table := range []string{"EASYSSF_PROCESSED_SET", "EASYSSF_REVOCATION", "EASYSSF_POLL_ACK"} {
			migrateIdentifiers(t, db.ops, table)
		}
		if missing := sqlstore.MissingUpgrades(ctx, db.ops, "EASYSSF_PROCESSED_SET", sqlstore.ProcessedSetUpgrades(prefix)); len(missing) != 0 {
			t.Fatalf("%s: %v", db.name, missing)
		}
		// every table has every column of this release: nothing to create or upgrade, and the
		// stores work on the migrated tables
		assertStoresWork(t, db, prefix, false)
	}
}

func TestMissingColumnsAreAddedWhereTablesMayBeCreatedAndReportedOtherwise(t *testing.T) {
	for _, db := range databases(t) {
		// the table of 0.1.0
		for _, statement := range sqlstore.Statements(script(t, "V0_1_0__processed_sets_and_revocations.sql")) {
			must(t, db.ops.Execute(ctx, statement))
		}
		migrateIdentifiers(t, db.ops, "EASYSSF_PROCESSED_SET")
		store := sqlstore.NewJTIDedupStore(db.ops, prefix)
		err := store.PrepareTable(ctx, false, "do something")
		if err == nil || !strings.Contains(err.Error(), "predates this release") || !strings.Contains(err.Error(), "[STATE, STATE_CHANGED_AT]") ||
			!strings.Contains(err.Error(), "ALTER TABLE EASYSSF_PROCESSED_SET ADD STATE") ||
			!strings.Contains(err.Error(), "RENAME COLUMN PROCESSED_AT TO STATE_CHANGED_AT") || !strings.Contains(err.Error(), "migration/") ||
			!strings.Contains(err.Error(), "do something") {
			t.Fatalf("%s: %v", db.name, err)
		}
		must(t, store.PrepareTable(ctx, true, ""))
		// repeatable
		must(t, store.PrepareTable(ctx, true, ""))
		if missing := sqlstore.MissingUpgrades(ctx, db.ops, "EASYSSF_PROCESSED_SET", sqlstore.ProcessedSetUpgrades(prefix)); len(missing) != 0 {
			t.Fatalf("%s: %v", db.name, missing)
		}
		if !claimState(t, store, token("1")).IsGranted() {
			t.Fatal(db.name)
		}
		// the index moved with the column: the retention purge still uses it
		if rows, err := db.ops.Query(ctx, "SELECT STATE_CHANGED_AT FROM EASYSSF_PROCESSED_SET", -1); err != nil || len(rows) != 1 {
			t.Fatalf("%s: %v %v", db.name, rows, err)
		}
	}
}

func TestTableOf030IsUpgradedByRenamingTheColumn(t *testing.T) {
	for _, db := range databases(t) {
		for _, name := range []string{"V0_1_0__processed_sets_and_revocations.sql", "V0_3_0__dedup_state_and_poll_acks.sql"} {
			for _, statement := range sqlstore.Statements(script(t, name)) {
				must(t, db.ops.Execute(ctx, statement))
			}
		}
		migrateIdentifiers(t, db.ops, "EASYSSF_PROCESSED_SET")
		// a row of the old release keeps its timestamp under the new name (and within the
		// retention)
		processedAt := time.Now().Add(-time.Minute).UnixMilli()
		_, err := db.ops.Update(ctx, "INSERT INTO EASYSSF_PROCESSED_SET (ISSUER, JTI, PROCESSED_AT, STATE) VALUES (?, ?, ?, ?)", "https://t.example", "old", processedAt, "PROCESSED")
		must(t, err)
		store := sqlstore.NewJTIDedupStore(db.ops, prefix)
		if err := store.PrepareTable(ctx, false, ""); err == nil || !strings.Contains(err.Error(), "[STATE_CHANGED_AT]") ||
			!strings.Contains(err.Error(), "RENAME COLUMN PROCESSED_AT TO STATE_CHANGED_AT") {
			t.Fatalf("%s: %v", db.name, err)
		}
		must(t, store.PrepareTable(ctx, true, ""))
		rows, err := db.ops.Query(ctx, "SELECT STATE_CHANGED_AT FROM EASYSSF_PROCESSED_SET WHERE JTI = ?", -1, "old")
		must(t, err)
		if kept, _ := rows[0].Int64(0); len(rows) != 1 || kept != processedAt {
			t.Fatalf("%s: %v", db.name, rows)
		}
		if claimState(t, store, token("old")).State != receiver.Processed {
			t.Fatalf("%s: the row survived the rename", db.name)
		}
	}
}

func TestPreparingTablesIsRepeatableAndReportsMissingTables(t *testing.T) {
	for _, db := range databases(t) {
		store := sqlstore.NewTokenRevocationStore(db.ops, prefix, time.Minute)
		err := store.PrepareTable(ctx, false, "or else")
		if err == nil || !strings.Contains(err.Error(), "does not exist") || !strings.Contains(err.Error(), "or else") {
			t.Fatalf("%s: %v", db.name, err)
		}
		must(t, store.PrepareTable(ctx, true, ""))
		must(t, store.PrepareTable(ctx, true, ""))
		must(t, store.PrepareTable(ctx, false, ""))
		acks := sqlstore.NewPollAckStore(db.ops, prefix)
		must(t, acks.PrepareTable(ctx, true, ""))
		must(t, acks.PrepareTable(ctx, false, ""))
	}
}

func TestTablePrefixIsConfigurableButRestricted(t *testing.T) {
	for _, db := range databases(t) {
		store := sqlstore.NewJTIDedupStore(db.ops, "X_")
		if store.Table() != "X_PROCESSED_SET" {
			t.Fatal(store.Table())
		}
		must(t, store.PrepareTable(ctx, true, ""))
		if exists, _ := db.ops.TableExists(ctx, "X_PROCESSED_SET"); !exists {
			t.Fatal(db.name)
		}
	}
	defer func() {
		if recover() == nil {
			t.Fatal("a bad prefix panics")
		}
	}()
	sqlstore.ProcessedSetTable("bad prefix")
}

func TestSetIsSeenBeforeOnceItWasRecorded(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		store := sqlstore.NewJTIDedupStore(db.ops, prefix)
		set := token("1")
		claim := claimState(t, store, set)
		if !claim.IsGranted() {
			t.Fatal(db.name)
		}
		must(t, store.Processed(ctx, set, claim))
		if claimState(t, store, set).State != receiver.Processed {
			t.Fatal("processed")
		}
		// another issuer with the same jti is another SET
		other := ssf.EventTokenFromClaims(ssf.Claims{"jti": "1", "iss": "https://other.example", "iat": float64(1), "events": ssf.Claims{"e": ssf.Claims{}}})
		if !claimState(t, store, other).IsGranted() {
			t.Fatal("other issuer")
		}
		// processed SETs are shared between instances
		if claimState(t, sqlstore.NewJTIDedupStore(db.ops, prefix), set).State != receiver.Processed {
			t.Fatal("shared")
		}
	}
}

func TestClaimTellsWhetherAnotherInstanceIsOnTheSet(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		first := sqlstore.NewJTIDedupStore(db.ops, prefix)
		second := sqlstore.NewJTIDedupStore(db.ops, prefix)
		set := token("1")
		claim := claimState(t, first, set)
		if claimState(t, second, set).State != receiver.InProgress {
			t.Fatal(db.name)
		}
		must(t, first.Forget(ctx, set, claim))
		if !claimState(t, second, set).IsGranted() {
			t.Fatal("forgotten")
		}
	}
}

func TestAbandonedClaimIsTakenOverAfterTheLease(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		clock := newTestClock()
		store := sqlstore.NewJTIDedupStore(db.ops, prefix)
		store.Lease, store.Clock = time.Minute, clock.Now
		set := token("1")
		first := claimState(t, store, set)
		clock.Advance(59 * time.Second)
		if claimState(t, store, set).State != receiver.InProgress {
			t.Fatal(db.name)
		}
		clock.Advance(2 * time.Second)
		second := claimState(t, store, set)
		if !second.IsGranted() || second.Token == first.Token {
			t.Fatal("taken over")
		}
		// renewed claims outlive the lease
		clock.Advance(40 * time.Second)
		renewed, ok, err := store.Renew(ctx, set, second)
		if err != nil || !ok {
			t.Fatal(err)
		}
		clock.Advance(40 * time.Second)
		if claimState(t, store, set).State != receiver.InProgress {
			t.Fatal("renewed")
		}
		must(t, store.Processed(ctx, set, renewed))
		if claimState(t, store, set).State != receiver.Processed {
			t.Fatal("processed")
		}
	}
}

func TestLateInstanceCanNeitherCompleteNorForgetAClaimTakenOverFromIt(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		clock := newTestClock()
		store := sqlstore.NewJTIDedupStore(db.ops, prefix)
		store.Lease, store.Clock = time.Minute, clock.Now
		set := token("1")
		first := claimState(t, store, set)
		clock.Advance(61 * time.Second)
		second := claimState(t, store, set)
		must(t, store.Processed(ctx, set, first))
		if claimState(t, store, set).State != receiver.InProgress {
			t.Fatal(db.name)
		}
		must(t, store.Forget(ctx, set, first))
		if claimState(t, store, set).State != receiver.InProgress {
			t.Fatal("not forgotten")
		}
		if _, ok, _ := store.Renew(ctx, set, first); ok {
			t.Fatal("not renewed")
		}
		must(t, store.Processed(ctx, set, second))
		if claimState(t, store, set).State != receiver.Processed {
			t.Fatal("processed by the second")
		}
	}
}

func TestProcessedAfterThePurgeRecordsTheSetAgain(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		clock := newTestClock()
		store := sqlstore.NewJTIDedupStore(db.ops, prefix)
		store.Retention, store.Clock = time.Hour, clock.Now
		set := token("1")
		claim := claimState(t, store, set)
		clock.Advance(3601 * time.Second)
		if purged, err := store.PurgeExpired(ctx); err != nil || purged != 1 {
			t.Fatalf("%s: %d %v", db.name, purged, err)
		}
		must(t, store.Processed(ctx, set, claim))
		if claimState(t, store, set).State != receiver.Processed {
			t.Fatal("recorded again")
		}
	}
}

func TestProcessedSetsAreForgottenAfterTheRetentionTime(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		clock := newTestClock()
		store := sqlstore.NewJTIDedupStore(db.ops, prefix)
		store.Retention, store.Clock = time.Hour, clock.Now
		set := token("1")
		claim := claimState(t, store, set)
		must(t, store.Processed(ctx, set, claim))
		clock.Advance(3599 * time.Second)
		if claimState(t, store, set).State != receiver.Processed {
			t.Fatal(db.name)
		}
		clock.Advance(120 * time.Second)
		// the next claim purges first, at most once a minute
		if !claimState(t, store, set).IsGranted() {
			t.Fatal("forgotten")
		}
	}
}

func revokedClaims(issuer, subject, session string, issuedAt time.Time) receiver.TokenClaims {
	return receiver.TokenClaims{Issuer: issuer, Subject: subject, SessionID: session, IssuedAt: issuedAt}
}

func isRevoked(t *testing.T, store receiver.TokenRevocationStore, claims receiver.TokenClaims) bool {
	t.Helper()
	revoked, err := receiver.IsRevoked(ctx, store, claims)
	must(t, err)
	return revoked
}

func TestRevokedSessionRevokesItsTokensWheneverTheyWereIssued(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		store := sqlstore.NewTokenRevocationStore(db.ops, prefix, time.Hour)
		must(t, store.RevokeSession(ctx, "https://idp.example", "s1"))
		if revoked, _ := store.IsSessionRevoked(ctx, "https://idp.example", "s1"); !revoked {
			t.Fatal(db.name)
		}
		if !isRevoked(t, store, revokedClaims("https://idp.example", "alice", "s1", time.Now().Add(10*time.Minute))) ||
			isRevoked(t, store, revokedClaims("https://idp.example", "alice", "s2", time.Time{})) ||
			isRevoked(t, store, revokedClaims("https://other.example", "", "s1", time.Time{})) ||
			isRevoked(t, store, receiver.TokenClaims{}) {
			t.Fatal("session")
		}
		// revocations are shared between instances, revoking again extends the expiry
		second := sqlstore.NewTokenRevocationStore(db.ops, prefix, time.Hour)
		if revoked, _ := second.IsSessionRevoked(ctx, "https://idp.example", "s1"); !revoked {
			t.Fatal("shared")
		}
		must(t, second.RevokeSession(ctx, "https://idp.example", "s1"))
	}
}

func TestRevokedSubjectRevokesTokensIssuedUpToTheRevocation(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		store := sqlstore.NewTokenRevocationStore(db.ops, prefix, time.Hour)
		revokedAt := time.Now()
		must(t, store.RevokeSubject(ctx, "https://idp.example", "alice", revokedAt))
		stored, err := store.SubjectRevokedAt(ctx, "https://idp.example", "alice")
		if err != nil || stored.IsZero() || stored.Sub(revokedAt).Abs() >= 2*time.Millisecond {
			t.Fatalf("%s: %v %v", db.name, stored, err)
		}
		if !isRevoked(t, store, revokedClaims("https://idp.example", "alice", "", revokedAt.Add(-time.Second))) ||
			!isRevoked(t, store, revokedClaims("https://idp.example", "alice", "", time.Time{})) ||
			isRevoked(t, store, revokedClaims("https://idp.example", "alice", "", revokedAt.Add(time.Minute))) ||
			isRevoked(t, store, revokedClaims("https://idp.example", "bob", "s9", time.Time{})) {
			t.Fatal("subject")
		}
		if at, _ := store.SubjectRevokedAt(ctx, "https://idp.example", "bob"); !at.IsZero() {
			t.Fatal("bob")
		}
	}
}

func TestEventDeliveredLateDoesNotShortenMoreRecentRevocation(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		clock := newTestClock()
		store := sqlstore.NewTokenRevocationStore(db.ops, prefix, time.Hour)
		store.Clock = clock.Now
		now := clock.Now()
		must(t, store.RevokeSubject(ctx, "https://idp.example", "alice", now))
		must(t, store.RevokeSubject(ctx, "https://idp.example", "alice", now.Add(-10*time.Minute)))
		stored, _ := store.SubjectRevokedAt(ctx, "https://idp.example", "alice")
		if stored.Sub(now).Abs() >= 2*time.Millisecond {
			t.Fatalf("%s: %v", db.name, stored)
		}
		if !isRevoked(t, store, revokedClaims("https://idp.example", "alice", "", now.Add(-5*time.Minute))) {
			t.Fatal("revoked")
		}
	}
}

// interleaving is a database with something that happens right after a statement ran: what
// another instance does between two statements of a store.
type interleaving struct {
	sqlstore.DB
	after func(statement string, changed int64)
}

func (i interleaving) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	result, err := i.DB.ExecContext(ctx, query, args...)
	if err == nil {
		changed, _ := result.RowsAffected()
		i.after(query, changed)
	}
	return result, err
}

// revokedBetween revokes a subject at a time, with another instance that revokes it at another
// time, later moments after the first statement of the store found no row, and returns the
// store.
func revokedBetween(t *testing.T, db database, clock *testClock, subject string, at, other time.Time, later time.Duration) *sqlstore.TokenRevocationStore {
	t.Helper()
	second := sqlstore.NewTokenRevocationStore(db.ops, prefix, 10*time.Minute)
	second.Clock = clock.Now
	interleaved := false
	ops := sqlstore.NewOperations(interleaving{db.ops.DB(), func(statement string, changed int64) {
		if strings.Contains(statement, "SET REVOKED_AT") && changed == 0 && !interleaved {
			interleaved = true
			clock.Advance(later)
			must(t, second.RevokeSubject(ctx, "https://idp.example", subject, other))
		}
	}}, db.ops.Dialect())
	store := sqlstore.NewTokenRevocationStore(ops, prefix, 10*time.Minute)
	store.Clock = clock.Now
	must(t, store.RevokeSubject(ctx, "https://idp.example", subject, at))
	if !interleaved {
		t.Fatalf("%s: the other instance did not get in between", db.name)
	}
	return store
}

// Two instances get a revocation of the same subject at the same moment, the events of two
// sessions for instance. The one with the more recent time finds no row yet, and the other one
// writes its older row before the first goes on.
func TestMostRecentOfRevocationsThatArriveAtTheSameMomentIsKept(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		clock := newTestClock()
		now := clock.Now().Truncate(time.Millisecond)
		store := revokedBetween(t, db, clock, "alice", now, now.Add(-time.Minute), 0)
		if stored := subjectRevokedAt(t, store, "https://idp.example", "alice"); !stored.Equal(now) {
			t.Fatalf("%s: revoked since %v, not %v", db.name, stored, now)
		}
		// a token issued between the two revocations is revoked: the older row alone would let
		// it through
		if !isRevoked(t, store, revokedClaims("https://idp.example", "alice", "", now.Add(-30*time.Second))) {
			t.Fatalf("%s: a token issued between the two revocations", db.name)
		}
	}
}

func TestRevocationThatLosesTheInsertToAMoreRecentOneLeavesThatOne(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		clock := newTestClock()
		now := clock.Now().Truncate(time.Millisecond)
		store := revokedBetween(t, db, clock, "alice", now, now.Add(time.Minute), time.Minute)
		if stored := subjectRevokedAt(t, store, "https://idp.example", "alice"); !stored.Equal(now.Add(time.Minute)) {
			t.Fatalf("%s: revoked since %v", db.name, stored)
		}
		// The second instance recorded its revocation a minute later and keeps it for ten
		// minutes: the first one, which began earlier, does not shorten that.
		clock.Advance(9*time.Minute + 30*time.Second)
		if !isRevoked(t, store, revokedClaims("https://idp.example", "alice", "", now.Add(15*time.Second))) {
			t.Fatalf("%s: the revocation is kept for less long than it was", db.name)
		}
		// and one that loses it to the same revocation, which changes no row
		store = revokedBetween(t, db, clock, "bob", now, now, 0)
		if stored := subjectRevokedAt(t, store, "https://idp.example", "bob"); !stored.Equal(now) {
			t.Fatalf("%s: revoked since %v", db.name, stored)
		}
	}
}

// changingNothing is a database whose updates of a table say that no row changed, as a driver
// that counts changed rows answers when nothing changed.
type changingNothing struct {
	sqlstore.DB
	table string
}

type noRows struct{ sql.Result }

func (noRows) RowsAffected() (int64, error) { return 0, nil }

func (c changingNothing) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	result, err := c.DB.ExecContext(ctx, query, args...)
	if err == nil && strings.HasPrefix(query, "UPDATE "+c.table) {
		return noRows{result}, nil
	}
	return result, err
}

// Some drivers count the rows an update changed and not the ones it matched, go-sql-driver/mysql
// does: a revocation that is there already, or a more recent one, then looks like no row. It is
// recorded all the same, and is not tried until the store gives up.
func TestRevocationThatChangesNothingIsRecordedWhateverTheDriverCounts(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		clock := newTestClock()
		now := clock.Now().Truncate(time.Millisecond)
		store := sqlstore.NewTokenRevocationStore(sqlstore.NewOperations(changingNothing{db.ops.DB(), "EASYSSF_REVOCATION"}, db.ops.Dialect()), prefix, 10*time.Minute)
		store.Clock = clock.Now
		must(t, store.RevokeSubject(ctx, "https://idp.example", "alice", now))
		// the same again, and one that was delivered late
		must(t, store.RevokeSubject(ctx, "https://idp.example", "alice", now))
		must(t, store.RevokeSubject(ctx, "https://idp.example", "alice", now.Add(-time.Minute)))
		if stored := subjectRevokedAt(t, store, "https://idp.example", "alice"); !stored.Equal(now) {
			t.Fatalf("%s: revoked since %v", db.name, stored)
		}
	}
}

func TestRevocationsExpireAndAreRemoved(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		clock := newTestClock()
		store := sqlstore.NewTokenRevocationStore(db.ops, prefix, time.Minute)
		store.Clock = clock.Now
		must(t, store.RevokeSession(ctx, "https://idp.example", "s1"))
		must(t, store.RevokeSubject(ctx, "https://idp.example", "alice", clock.Now()))
		clock.Advance(59 * time.Second)
		if revoked, _ := store.IsSessionRevoked(ctx, "https://idp.example", "s1"); !revoked {
			t.Fatal(db.name)
		}
		clock.Advance(2 * time.Second)
		if revoked, _ := store.IsSessionRevoked(ctx, "https://idp.example", "s1"); revoked {
			t.Fatal("expired")
		}
		if at, _ := store.SubjectRevokedAt(ctx, "https://idp.example", "alice"); !at.IsZero() {
			t.Fatal("expired subject")
		}
		if purged, _ := store.PurgeExpired(ctx); purged != 2 {
			t.Fatalf("%d", purged)
		}
		if purged, _ := store.PurgeExpired(ctx); purged != 0 {
			t.Fatalf("%d", purged)
		}
	}
}

func TestAcknowledgementsWaitUntilRemovedAndAreSharedBetweenInstances(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		first := sqlstore.NewPollAckStore(db.ops, prefix)
		second := sqlstore.NewPollAckStore(db.ops, prefix)
		must(t, first.Record(ctx, "https://t.example", receiver.Ack("1")))
		must(t, first.Record(ctx, "https://t.example", receiver.AckError("2", receiver.InvalidRequest, "bad")))
		must(t, first.Record(ctx, "https://t.example", receiver.Ack("2")))
		must(t, first.Record(ctx, "https://other.example", receiver.Ack("3")))
		pending, err := second.Pending(ctx, "https://t.example", 10)
		if err != nil || len(pending) != 2 || pending[0] != receiver.Ack("1") || pending[1] != receiver.AckError("2", receiver.InvalidRequest, "bad") {
			t.Fatalf("%s: %v %v", db.name, pending, err)
		}
		if size, _ := second.Size(ctx, "https://t.example"); size != 2 {
			t.Fatal("size")
		}
		if size, _ := second.Size(ctx, "https://nobody.example"); size != 0 {
			t.Fatal("nobody")
		}
		must(t, second.Remove(ctx, "https://t.example", []string{"1", "missing"}))
		pending, _ = first.Pending(ctx, "https://t.example", 10)
		if len(pending) != 1 || pending[0].JTI != "2" {
			t.Fatal("removed")
		}
		if size, _ := first.Size(ctx, "https://other.example"); size != 1 {
			t.Fatal("other")
		}
	}
}

func TestManyAcknowledgementsAreListedWithALimitAndRemovedInChunks(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		clock := newTestClock()
		store := sqlstore.NewPollAckStore(db.ops, prefix)
		store.DeleteBatchSize, store.Clock = 3, clock.Now
		var jtis []string
		for i := 0; i < 10; i++ {
			jti := "jti-" + string(rune('a'+i))
			jtis = append(jtis, jti)
			must(t, store.Record(ctx, "https://t.example", receiver.Ack(jti)))
			clock.Advance(time.Millisecond)
		}
		pending, _ := store.Pending(ctx, "https://t.example", 4)
		if len(pending) != 4 || pending[0].JTI != jtis[0] || pending[3].JTI != jtis[3] {
			t.Fatalf("%s: oldest first: %v", db.name, pending)
		}
		must(t, store.Remove(ctx, "https://t.example", jtis[:7]))
		if size, _ := store.Size(ctx, "https://t.example"); size != 3 {
			t.Fatal("chunks")
		}
		must(t, store.Remove(ctx, "https://t.example", nil))
	}
}

func TestLongErrorDescriptionsAreCut(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		store := sqlstore.NewPollAckStore(db.ops, prefix)
		must(t, store.Record(ctx, "https://t.example", receiver.AckError("1", receiver.InvalidRequest, strings.Repeat("x", 2000))))
		pending, _ := store.Pending(ctx, "https://t.example", 1)
		if len(pending[0].Description) != sqlstore.MaxDescriptionLength {
			t.Fatalf("%s: %d", db.name, len(pending[0].Description))
		}
	}
}

func TestAcknowledgementsAreForgottenAfterTheRetentionTime(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		clock := newTestClock()
		store := sqlstore.NewPollAckStore(db.ops, prefix)
		store.Retention, store.Clock = time.Hour, clock.Now
		must(t, store.Record(ctx, "https://t.example", receiver.Ack("old")))
		clock.Advance(3601 * time.Second)
		if purged, _ := store.PurgeExpired(ctx); purged != 1 {
			t.Fatal(db.name)
		}
		if size, _ := store.Size(ctx, "https://t.example"); size != 0 {
			t.Fatal("forgotten")
		}
	}
}

func TestPurgeExpiredDeletesOnlyTheExpiredRows(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		clock := newTestClock()
		store := sqlstore.NewJTIDedupStore(db.ops, prefix)
		store.Retention, store.Clock = time.Hour, clock.Now
		old := token("old")
		must(t, store.Processed(ctx, old, claimState(t, store, old)))
		clock.Advance(3000 * time.Second)
		recent := token("recent")
		must(t, store.Processed(ctx, recent, claimState(t, store, recent)))
		clock.Advance(700 * time.Second)
		if purged, _ := store.PurgeExpired(ctx); purged != 1 {
			t.Fatal(db.name)
		}
		if claimState(t, store, recent).State != receiver.Processed || !claimState(t, store, old).IsGranted() {
			t.Fatal("only the old one")
		}
	}
}

func TestCleanupPurgesAllStoresAndRunsOnlyWhenEnabled(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		clock := newTestClock()
		dedup := sqlstore.NewJTIDedupStore(db.ops, prefix)
		dedup.Retention, dedup.Clock = time.Minute, clock.Now
		revocations := sqlstore.NewTokenRevocationStore(db.ops, prefix, time.Minute)
		revocations.Clock = clock.Now
		acks := sqlstore.NewPollAckStore(db.ops, prefix)
		acks.Retention, acks.Clock = time.Minute, clock.Now
		set := token("1")
		must(t, dedup.Processed(ctx, set, claimState(t, dedup, set)))
		must(t, revocations.RevokeSession(ctx, "https://idp.example", "s1"))
		must(t, acks.Record(ctx, "https://t.example", receiver.Ack("1")))
		cleanup := sqlstore.NewCleanup([]sqlstore.ExpiringStore{dedup, revocations, acks}, 20*time.Millisecond)
		if !cleanup.IsEnabled() || cleanup.PurgeExpired(ctx) != 0 {
			t.Fatal(db.name)
		}
		clock.Advance(61 * time.Second)
		cleanup.Start(ctx)
		if !cleanup.IsRunning() {
			t.Fatal("running")
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			if size, _ := acks.Size(ctx, "https://t.example"); size == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the purge")
			}
			time.Sleep(10 * time.Millisecond)
		}
		cleanup.Stop()
		if cleanup.IsRunning() {
			t.Fatal("stopped")
		}
		if !claimState(t, dedup, set).IsGranted() {
			t.Fatal("dedup purged")
		}
		if revoked, _ := revocations.IsSessionRevoked(ctx, "https://idp.example", "s1"); revoked {
			t.Fatal("revocation purged")
		}
		off := sqlstore.NewCleanup([]sqlstore.ExpiringStore{dedup}, 0)
		off.Start(ctx)
		if off.IsEnabled() || off.IsRunning() {
			t.Fatal("off")
		}
	}
}

func TestReportsDuplicateKeysMissingTablesAndOtherFailures(t *testing.T) {
	for _, db := range databases(t) {
		if exists, err := db.ops.TableExists(ctx, "EASYSSF_PROCESSED_SET"); err != nil || exists {
			t.Fatalf("%s: %v", db.name, err)
		}
		createTables(t, db.ops)
		if exists, _ := db.ops.TableExists(ctx, "EASYSSF_PROCESSED_SET"); !exists {
			t.Fatal("exists")
		}
		insert := "INSERT INTO EASYSSF_PROCESSED_SET (ISSUER, JTI, STATE, STATE_CHANGED_AT) VALUES (?, ?, ?, ?)"
		if affected, err := db.ops.Update(ctx, insert, "i", "j", "PROCESSED", int64(1)); err != nil || affected != 1 {
			t.Fatal(err)
		}
		_, err := db.ops.Update(ctx, insert, "i", "j", "PROCESSED", int64(1))
		if !sqlstore.IsDuplicateKey(err) {
			t.Fatalf("%s: %v", db.name, err)
		}
		_, err = db.ops.Update(ctx, "INSERT INTO NOWHERE (X) VALUES (?)", "x")
		var sqlError *sqlstore.Error
		if !errors.As(err, &sqlError) || sqlError.DuplicateKey {
			t.Fatalf("%s: %v", db.name, err)
		}
		if _, err := db.ops.Query(ctx, "SELECT * FROM NOWHERE", -1); err == nil {
			t.Fatal("nowhere")
		}
		if _, err := db.ops.Update(ctx, "SELECT ?"); err == nil || !strings.Contains(err.Error(), "placeholder") {
			t.Fatalf("%v", err)
		}
		rows, err := db.ops.Query(ctx, "SELECT JTI, STATE_CHANGED_AT, NULL FROM EASYSSF_PROCESSED_SET WHERE ISSUER = ?", -1, "i")
		must(t, err)
		n, ok := rows[0].Int64(1)
		if rows[0].String(0) != "j" || !ok || n != 1 || !rows[0].IsNull(2) {
			t.Fatalf("%v", rows)
		}
	}
}

func TestStoresFromConfiguration(t *testing.T) {
	for _, db := range databases(t) {
		config := receiver.DefaultConfig()
		stores := sqlstore.NewStores(db.ops, config)
		if !stores.IsEnabled() || stores.CreatesTables() != db.ops.IsEmbeddedDatabase() || len(stores.Options()) != 3 {
			t.Fatal(db.name)
		}
		config.Data.InitializeSchema = receiver.SchemaAlways
		stores = sqlstore.NewStores(db.ops, config)
		must(t, stores.PrepareTables(ctx))
		must(t, stores.PrepareTables(ctx))
		cleanup := stores.Cleanup()
		if !cleanup.IsEnabled() || cleanup.Interval() != 15*time.Minute {
			t.Fatal("cleanup")
		}
		config.Data.Enabled = false
		disabled := sqlstore.NewStores(db.ops, config)
		if disabled.Options() != nil || disabled.Cleanup().IsEnabled() || disabled.PrepareTables(ctx) != nil {
			t.Fatal("disabled")
		}
	}
}

func refusedIssuer(t *testing.T, db database, err error, table string) {
	t.Helper()
	var refused *sqlstore.Error
	if !errors.As(err, &refused) || !strings.Contains(err.Error(), "255") || !strings.Contains(err.Error(), table) ||
		strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "idp.example") {
		t.Fatalf("%s: %v", db.name, err)
	}
}

func TestIssuerThatTheColumnCannotKeepIsRefusedWithAMessageThatSaysSo(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		// as a poll endpoint with a secret in its query, which the message is not to show
		longIssuer := "https://idp.example/poll?token=s3cret&pad=" + strings.Repeat("t", 240)
		dedup, acks := sqlstore.NewJTIDedupStore(db.ops, prefix), sqlstore.NewPollAckStore(db.ops, prefix)
		_, err := dedup.Claim(ctx, tokenOf(longIssuer, "jti-1"))
		refusedIssuer(t, db, err, "EASYSSF_PROCESSED_SET")
		refusedIssuer(t, db, acks.Record(ctx, longIssuer, receiver.Ack("jti-1")), "EASYSSF_POLL_ACK")
		_, err = acks.Pending(ctx, longIssuer, 10)
		refusedIssuer(t, db, err, "EASYSSF_POLL_ACK")
		_, err = acks.Size(ctx, longIssuer)
		refusedIssuer(t, db, err, "EASYSSF_POLL_ACK")
		refusedIssuer(t, db, acks.Remove(ctx, longIssuer, []string{"jti-1"}), "EASYSSF_POLL_ACK")
		// which the receiver asks when it is built
		var dedupChecker, ackChecker receiver.StorableIssuerChecker = dedup, acks
		refusedIssuer(t, db, dedupChecker.RequireStorableIssuer(longIssuer), "EASYSSF_PROCESSED_SET")
		refusedIssuer(t, db, ackChecker.RequireStorableIssuer(longIssuer), "EASYSSF_POLL_ACK")
		must(t, ackChecker.RequireStorableIssuer("https://idp.example"))
		// one of 255 characters is kept
		longest := "https://idp.example/" + strings.Repeat("t", 235)
		if claim, err := dedup.Claim(ctx, tokenOf(longest, "jti-1")); err != nil || claim.State != receiver.Granted {
			t.Fatalf("%s: %v %v", db.name, claim, err)
		}
		must(t, acks.Record(ctx, longest, receiver.Ack("jti-1")))
		if size, err := acks.Size(ctx, longest); err != nil || size != 1 {
			t.Fatalf("%s: %d %v", db.name, size, err)
		}
	}
}

func TestIssuerOfAsManyCharactersAsTheColumnKeepsIsNotRefusedForACharacterThatIsTwoInJava(t *testing.T) {
	for _, db := range databases(t) {
		createTables(t, db.ops)
		// 255 characters as PostgreSQL, MySQL and MariaDB count them, and 256 for Java: a key
		// outside of the Basic Multilingual Plane; as a poll endpoint with a secret in its query
		issuer := "https://idp.example/\U0001F511?token=s3cret&pad=" + strings.Repeat("t", 216)
		if utf8.RuneCountInString(issuer) != 255 {
			t.Fatal(utf8.RuneCountInString(issuer))
		}
		dedup, acks := sqlstore.NewJTIDedupStore(db.ops, prefix), sqlstore.NewPollAckStore(db.ops, prefix)
		if product := db.product(t); product == "PostgreSQL" || product == "MySQL" || product == "MariaDB" {
			if claim, err := dedup.Claim(ctx, tokenOf(issuer, "jti-1")); err != nil || claim.State != receiver.Granted {
				t.Fatalf("%s: %v %v", db.name, claim, err)
			}
			must(t, acks.Record(ctx, issuer, receiver.Ack("jti-1")))
			if pending, err := acks.Pending(ctx, issuer, 10); err != nil || len(pending) != 1 {
				t.Fatalf("%s: %v %v", db.name, pending, err)
			}
			continue
		}
		// a database that is held to the count of Java, as the other libraries hold it
		_, err := dedup.Claim(ctx, tokenOf(issuer, "jti-1"))
		refusedIssuer(t, db, err, "EASYSSF_PROCESSED_SET")
		if !strings.Contains(err.Error(), "256 as Java counts them") {
			t.Fatal(err)
		}
		refusedIssuer(t, db, acks.Record(ctx, issuer, receiver.Ack("jti-1")), "EASYSSF_POLL_ACK")
		_, err = acks.Pending(ctx, issuer, 10)
		refusedIssuer(t, db, err, "EASYSSF_POLL_ACK")
		// one unit less is kept
		shorter := issuer[:len(issuer)-1]
		if claim, err := dedup.Claim(ctx, tokenOf(shorter, "jti-1")); err != nil || claim.State != receiver.Granted {
			t.Fatalf("%s: %v %v", db.name, claim, err)
		}
	}
}
