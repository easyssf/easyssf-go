package sqlstore

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/easyssf/easyssf-go/receiver"
)

// The components whose migrations a version table keeps apart: each has version numbers of its
// own, and a Migrator sees and writes the rows of its component only, so that a receiver and a
// transmitter in one database do not take the migrations of the other for theirs.
const (
	// ComponentCommon is the component of what a receiver and a transmitter share.
	ComponentCommon = "common"
	// ComponentReceiver is the component of the stores of a receiver.
	ComponentReceiver = "receiver"
	// ComponentTransmitter is the component of the stores of a transmitter.
	ComponentTransmitter = "transmitter"
)

// DefaultMigrationPatience is how long a node waits for a migration another node has started,
// unless the Migrator or the migration says otherwise.
const DefaultMigrationPatience = 2 * time.Minute

// Migration is a step from one version of a schema to the next: a number, a few words and its
// statements.
type Migration struct {
	// Version is its number, 1 for the first; a schema is at the version of the highest
	// migration that finished.
	Version int
	// Description is a few words on what it does, kept in the version table.
	Description string
	// Statements are what it runs, in this order.
	Statements []string
	// Patience is how long a node waits for another one that applies this migration, for one
	// that takes long: an index on a large table, a table that is rebuilt. Zero for the
	// patience of the Migrator. The node that applies the migration is not held to it; its
	// statements take as long as the database lets them.
	Patience time.Duration
}

// Applier brings a schema to a migration in another way than by its statements, where the
// state of the database asks for it: tables that are there from a release before the schema
// had versions, for example. It is called by the node that applies the migration and by no
// other, after it noted the migration as started: what it finds in the database is not changed
// by another node meanwhile. It returns whether the schema is where the migration leaves it
// now; false to have the statements of the migration run.
type Applier func(ctx context.Context, migration Migration) (bool, error)

// Migrator brings the tables of a set of stores to the schema their release needs, one
// numbered migration after the other, and remembers in a version table which ones ran
// (SsfJdbcMigrator in Java, with the same table). The table is shared: each row names the
// component its migration belongs to, and a migrator is one component's. A slim stand-in for a
// migration tool, for an application that has none: one that has runs the same scripts with
// its tool and leaves this aside.
//
// Migrations are applied in the order of their numbers, each once. Of several nodes that start
// at the same time one applies a migration and the others wait for it: the node that writes
// the row of a version first is the one. A node therefore decides nothing by the tables it
// finds before it has that row, see Applier.
//
// Most databases do not undo the statements of a schema change when a later one fails. So a
// migration that fails stays noted as started and not finished, and every later start refuses
// with its number, until somebody has looked at the tables, finished or undone what it did,
// and removed its row from the version table.
type Migrator struct {
	// Clock is the clock of the times noted in the version table; the system clock if nil.
	Clock receiver.Clock
	// Patience is how long to wait for a migration another node has started,
	// DefaultMigrationPatience if zero. After that the migration counts as failed. A migration
	// that is known to take longer says so itself, see Migration.Patience.
	Patience time.Duration

	ops          *Operations
	versionTable string
	component    string
}

var (
	versionTablePattern = regexp.MustCompile(`^[A-Za-z0-9_.]+$`)
	componentPattern    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
)

// NewMigrator is a migrator of one component. versionTable is the name of the table that says
// which migrations ran, created when it is missing; several sets of stores in one database
// share it. component says whose migrations these are, in lower case: ComponentReceiver,
// ComponentTransmitter or ComponentCommon. It fails on a table name that is not letters,
// digits, '_' and '.', and on a component that is not up to 32 lower-case letters, digits and
// underscores.
func NewMigrator(ops *Operations, versionTable, component string) (*Migrator, error) {
	if ops == nil {
		return nil, &Error{Message: "ops must not be nil"}
	}
	if !versionTablePattern.MatchString(versionTable) {
		return nil, &Error{Message: "versionTable may only consist of letters, digits, '_' and '.'"}
	}
	if !componentPattern.MatchString(component) {
		return nil, &Error{Message: "component has to be up to 32 lower-case letters, digits and underscores, starting with a letter"}
	}
	return &Migrator{ops: ops, versionTable: versionTable, component: component}, nil
}

func (m *Migrator) now() int64 {
	if m.Clock == nil {
		return millis(time.Now())
	}
	return millis(m.Clock())
}

// Version is the version the schema is at: the highest migration that finished. ok is false if
// none did, or if there is no version table.
func (m *Migrator) Version(ctx context.Context) (version int, ok bool, err error) {
	exists, err := m.ops.TableExists(ctx, m.versionTable)
	if err != nil || !exists {
		return 0, false, err
	}
	rows, err := m.rows(ctx)
	if err != nil {
		return 0, false, err
	}
	for number, finishedAt := range rows {
		if finishedAt != nil && (!ok || number > version) {
			version, ok = number, true
		}
	}
	return version, ok, nil
}

// Started reports whether the version table has a row of this component, finished or not.
// Without one the tables of the component are new, or older than their versions, or kept by
// other means.
func (m *Migrator) Started(ctx context.Context) (bool, error) {
	exists, err := m.ops.TableExists(ctx, m.versionTable)
	if err != nil || !exists {
		return false, err
	}
	rows, err := m.rows(ctx)
	return len(rows) > 0, err
}

// Mismatch says whether the schema is where the given migrations bring it, without changing
// anything: for an application that changes its schema by other means and wants to know at
// startup that it did. It returns what is wrong, in a sentence; "" if nothing is.
func (m *Migrator) Mismatch(ctx context.Context, migrations []Migration) (string, error) {
	ordered, err := ordered(migrations)
	if err != nil {
		return "", err
	}
	exists, err := m.ops.TableExists(ctx, m.versionTable)
	if err != nil {
		return "", err
	}
	if !exists {
		return "there is no table " + m.versionTable, nil
	}
	rows, err := m.rows(ctx)
	if err != nil {
		return "", err
	}
	for _, migration := range ordered {
		finishedAt, started := rows[migration.Version]
		if !started {
			return "migration " + m.name(migration) + " was not applied", nil
		}
		if finishedAt == nil {
			return "migration " + m.name(migration) + " was started and did not finish", nil
		}
	}
	return "", nil
}

// Baseline notes migrations as applied without running them: for tables that were created
// before there was a version table, or by a script that brings a schema to that version at
// once. A version that is noted already is left as it is.
func (m *Migrator) Baseline(ctx context.Context, migrations []Migration) error {
	ordered, err := ordered(migrations)
	if err != nil {
		return err
	}
	if err := m.createVersionTable(ctx); err != nil {
		return err
	}
	rows, err := m.rows(ctx)
	if err != nil {
		return err
	}
	for _, migration := range ordered {
		if _, noted := rows[migration.Version]; noted {
			continue
		}
		now := m.now()
		_, err := m.ops.Update(ctx, "INSERT INTO "+m.versionTable+" (COMPONENT, VERSION, DESCRIPTION, STARTED_AT, FINISHED_AT) VALUES (?, ?, ?, ?, ?)",
			m.component, migration.Version, description(migration), now, now)
		// a duplicate: another node noted it
		if err != nil && !IsDuplicateKey(err) {
			return err
		}
	}
	return nil
}

// Migrate applies the migrations that have not run yet, in the order of their versions, each
// by the applier or, where that declines or is nil, by its statements. migrations are all
// migrations of the release; the ones that ran are passed over.
//
// What depends on the state of the database belongs into the applier and not before this
// call: several nodes that look at a database at the same time see the tables one of them is
// just creating.
//
// It returns the migrations whose statements this call ran; not the ones the applier found
// the schema at. It fails if a migration fails, or one that was started earlier or elsewhere
// has not finished: nothing after it is applied.
func (m *Migrator) Migrate(ctx context.Context, migrations []Migration, applier Applier) ([]Migration, error) {
	ordered, err := ordered(migrations)
	if err != nil {
		return nil, err
	}
	if err := m.createVersionTable(ctx); err != nil {
		return nil, err
	}
	var applied []Migration
	for _, migration := range ordered {
		rows, err := m.rows(ctx)
		if err != nil {
			return applied, err
		}
		if finishedAt, started := rows[migration.Version]; started {
			if finishedAt == nil {
				if err := m.awaitFinished(ctx, migration); err != nil {
					return applied, err
				}
			}
			continue
		}
		claimed, err := m.claim(ctx, migration)
		if err != nil {
			return applied, err
		}
		if !claimed {
			// another node was faster
			if err := m.awaitFinished(ctx, migration); err != nil {
				return applied, err
			}
			continue
		}
		there := false
		if applier != nil {
			if there, err = applier(ctx, migration); err != nil {
				return applied, &Error{Message: fmt.Sprintf("Migration %s failed: %v. %s", m.name(migration), err, m.repair(migration)), Cause: err}
			}
		}
		if !there {
			for _, statement := range migration.Statements {
				if err := m.ops.Execute(ctx, statement); err != nil {
					return applied, &Error{Message: fmt.Sprintf("Migration %s failed at: %s. %s", m.name(migration), firstLine(statement), m.repair(migration)), Cause: err}
				}
			}
		}
		if _, err := m.ops.Update(ctx, "UPDATE "+m.versionTable+" SET FINISHED_AT = ? WHERE COMPONENT = ? AND VERSION = ?", m.now(), m.component, migration.Version); err != nil {
			return applied, err
		}
		if !there {
			applied = append(applied, migration)
		}
	}
	return applied, nil
}

func (m *Migrator) claim(ctx context.Context, migration Migration) (bool, error) {
	inserted, err := m.ops.Update(ctx, "INSERT INTO "+m.versionTable+" (COMPONENT, VERSION, DESCRIPTION, STARTED_AT) VALUES (?, ?, ?, ?)",
		m.component, migration.Version, description(migration), m.now())
	if err != nil {
		if IsDuplicateKey(err) {
			return false, nil
		}
		return false, err
	}
	return inserted == 1, nil
}

func (m *Migrator) awaitFinished(ctx context.Context, migration Migration) error {
	patience := migration.Patience
	if patience <= 0 {
		patience = m.Patience
	}
	if patience <= 0 {
		patience = DefaultMigrationPatience
	}
	// the time that passes, not the clock of the version table, which a test moves by hand
	deadline := time.Now().Add(patience)
	ticker := time.NewTicker(min(200*time.Millisecond, max(patience/10, time.Millisecond)))
	defer ticker.Stop()
	for {
		rows, err := m.rows(ctx)
		if err != nil {
			return err
		}
		if finishedAt, started := rows[migration.Version]; started && finishedAt != nil {
			return nil
		}
		if !time.Now().Before(deadline) {
			return &Error{Message: fmt.Sprintf("Migration %s was started and did not finish. %s", m.name(migration), m.repair(migration))}
		}
		select {
		case <-ctx.Done():
			return &Error{Message: "Interrupted while waiting for migration " + m.name(migration), Cause: ctx.Err()}
		case <-ticker.C:
		}
	}
}

func (m *Migrator) repair(migration Migration) string {
	return fmt.Sprintf("Look at what it left behind, finish or undo it, and remove the row of version %d of the component '%s' from %s to have it applied again, or set its FINISHED_AT if the schema is as the migration leaves it",
		migration.Version, m.component, m.versionTable)
}

// rows are the versions that were started, each with when it finished or nil.
func (m *Migrator) rows(ctx context.Context) (map[int]*int64, error) {
	found, err := m.ops.Query(ctx, "SELECT VERSION, FINISHED_AT FROM "+m.versionTable+" WHERE COMPONENT = ?", -1, m.component)
	if err != nil {
		return nil, err
	}
	rows := make(map[int]*int64, len(found))
	for _, row := range found {
		version, ok := row.Int64(0)
		if !ok {
			continue
		}
		if finishedAt, finished := row.Int64(1); finished {
			rows[int(version)] = &finishedAt
		} else {
			rows[int(version)] = nil
		}
	}
	return rows, nil
}

func (m *Migrator) createVersionTable(ctx context.Context) error {
	exists, err := m.ops.TableExists(ctx, m.versionTable)
	if err != nil || exists {
		return err
	}
	// the table of the Java library, which names two types otherwise on Oracle and SQL Server
	err = m.ops.Execute(ctx, "CREATE TABLE "+m.versionTable+" (COMPONENT VARCHAR(32) NOT NULL, VERSION INTEGER NOT NULL, "+
		"DESCRIPTION VARCHAR(255) NOT NULL, STARTED_AT BIGINT NOT NULL, FINISHED_AT BIGINT, CONSTRAINT "+
		strings.ReplaceAll(m.versionTable, ".", "_")+"_PK PRIMARY KEY (COMPONENT, VERSION))")
	if err == nil {
		return nil
	}
	// another node created it at the same moment
	if exists, existsErr := m.ops.TableExists(ctx, m.versionTable); existsErr == nil && exists {
		return nil
	}
	return err
}

func ordered(migrations []Migration) ([]Migration, error) {
	ordered := append([]Migration(nil), migrations...)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Version < ordered[j].Version })
	for index, migration := range ordered {
		if migration.Version <= 0 {
			return nil, &Error{Message: "the version of a migration must be positive"}
		}
		if strings.TrimSpace(migration.Description) == "" {
			return nil, &Error{Message: "the description of migration " + strconv.Itoa(migration.Version) + " must not be empty"}
		}
		if index > 0 && ordered[index-1].Version == migration.Version {
			return nil, &Error{Message: "two migrations have the version " + strconv.Itoa(migration.Version)}
		}
	}
	return ordered, nil
}

func (m *Migrator) name(migration Migration) string {
	return fmt.Sprintf("%d of '%s' (%s)", migration.Version, m.component, migration.Description)
}

func description(migration Migration) string {
	runes := []rune(migration.Description)
	if len(runes) > 255 {
		return string(runes[:255])
	}
	return migration.Description
}

func firstLine(statement string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(statement), "\n")
	if runes := []rune(line); len(runes) > 120 {
		return string(runes[:120]) + "..."
	}
	return line
}

// The scripts of migrations, named as Flyway names them: V2__what_it_does.sql, with a variant
// for a database where its SQL differs, V2__what_it_does.mysql.sql (SsfJdbcScripts in Java).

var (
	scriptPatience = regexp.MustCompile(`(?m)^--\s*patience:\s*(\S+)\s*$`)
	scriptName     = regexp.MustCompile(`^V(\d+)__(\w+)$`)
	isoDuration    = regexp.MustCompile(`^PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?$`)
)

// MigrationsFromScripts reads the migrations of a schema from SQL scripts. names are the
// migrations in their order, by the name of their script without the suffix: V1__baseline.
// productName is the name of the database (Operations.DatabaseProductName), which chooses the
// variant of a script where there is one, see ScriptVariant. read returns the text of a script
// by its file name (V1__baseline.mysql.sql) and false if there is none. statement is what
// becomes of each statement, to put a table prefix in for instance; nil leaves it as it is.
//
// A migration is the number and the words of the name, and the statements of the variant for
// the database or else of the script for all, see Statements. A script that takes long says
// how long other nodes wait for it (Migration.Patience) in a comment line with an ISO 8601
// duration of hours, minutes and seconds:
//
//	-- patience: PT30M
//
// It fails if a name is not one of a migration, a migration has no script or a patience is
// not such a duration.
func MigrationsFromScripts(names []string, productName string, read func(name string) (script string, ok bool), statement func(string) string) ([]Migration, error) {
	variant := ScriptVariant(productName)
	migrations := make([]Migration, 0, len(names))
	for _, name := range names {
		parts := scriptName.FindStringSubmatch(name)
		if parts == nil {
			return nil, &Error{Message: "not the name of a migration: " + name}
		}
		version, err := strconv.Atoi(parts[1])
		if err != nil {
			return nil, &Error{Message: "not the name of a migration: " + name, Cause: err}
		}
		// the script for this database, or the one for all
		script, ok := read(name + "." + variant + ".sql")
		if !ok {
			if script, ok = read(name + ".sql"); !ok {
				return nil, &Error{Message: "the script is missing: " + name + ".sql"}
			}
		}
		migration := Migration{Version: version, Description: strings.ReplaceAll(parts[2], "_", " ")}
		for _, sql := range Statements(script) {
			if statement != nil {
				sql = statement(sql)
			}
			migration.Statements = append(migration.Statements, sql)
		}
		if patience := scriptPatience.FindStringSubmatch(script); patience != nil {
			if migration.Patience, err = parseISODuration(patience[1]); err != nil {
				return nil, &Error{Message: "the patience of " + name + " is not a duration: " + patience[1], Cause: err}
			}
		}
		migrations = append(migrations, migration)
	}
	return migrations, nil
}

func parseISODuration(text string) (time.Duration, error) {
	parts := isoDuration.FindStringSubmatch(text)
	if parts == nil || text == "PT" {
		return 0, errors.New("expected hours, minutes and seconds as in PT1H30M")
	}
	var duration time.Duration
	for index, unit := range []time.Duration{time.Hour, time.Minute, time.Second} {
		if parts[index+1] == "" {
			continue
		}
		n, err := strconv.ParseInt(parts[index+1], 10, 32)
		if err != nil {
			return 0, err
		}
		duration += time.Duration(n) * unit
	}
	return duration, nil
}

// ScriptVariant is the name the variant of a script carries for a database: h2, postgresql,
// mysql, mariadb, oracle or sqlserver, as in the Java library, and unknown for any other,
// SQLite among them, which runs the script for all.
func ScriptVariant(productName string) string {
	name := strings.ToLower(productName)
	if strings.Contains(name, "sql server") {
		return "sqlserver"
	}
	for _, known := range []string{"oracle", "postgresql", "mariadb", "mysql", "h2"} {
		if strings.Contains(name, known) {
			return known
		}
	}
	return "unknown"
}

// PrefixStatement gives the names in a statement of a script the prefix of an installation. A
// script names everything with the default prefix; a prefix may carry a schema (ssf.EASYSSF_),
// which a table takes and the name of a constraint or an index does not: PostgreSQL and others
// refuse a qualified name there, and an index is in the schema of its table anyway. Such a
// name gets the prefix with '_' in place of the dot, which keeps it apart from the same name
// in another schema where the database wants that.
func PrefixStatement(statement, defaultPrefix, tablePrefix string) string {
	if defaultPrefix == "" {
		return statement
	}
	namePrefix := strings.ReplaceAll(tablePrefix, ".", "_")
	names := regexp.MustCompile(`(?i)(\b(?:CONSTRAINT|INDEX)(?:\s+IF\s+(?:NOT\s+)?EXISTS)?\s+)?` + regexp.QuoteMeta(defaultPrefix))
	return names.ReplaceAllStringFunc(statement, func(match string) string {
		if keyword := names.FindStringSubmatch(match)[1]; keyword != "" {
			return keyword + namePrefix
		}
		return tablePrefix
	})
}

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
