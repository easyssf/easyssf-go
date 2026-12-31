// Package sqlcore is the database code a receiver and a transmitter share, on database/sql:
// Operations runs statements and reads rows, a Dialect says what differs between databases, the
// Migrator applies numbered schema migrations and notes them in a version table, and Key makes
// the key of a row. A port of org.easyssf.core.jdbc of easyssf-core for Java; the stores are in
// receiver/sqlstore and transmitter/sqlstore, which hand these types on under their own names.
//
// The statements of the stores are plain SQL: ? placeholders in the order of the arguments,
// VARCHAR and BIGINT, timestamps as numbers since the epoch, no vendor syntax unless a store
// says so; a result limit is applied by reading no further. The Dialect rewrites the
// placeholders for PostgreSQL, which database/sql does not do, and tells a duplicate key from
// other failures. SQLite (modernc.org/sqlite, no cgo), PostgreSQL (pgx stdlib), MySQL and
// MariaDB (go-sql-driver) are known; another database gets a Dialect of its own.
package sqlcore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DB is what the stores run their statements on: an *sql.DB, or an *sql.Conn or *sql.Tx when
// the application wants its own transaction around a store call. PrepareTables wants an *sql.DB:
// its column checks are statements that fail on purpose, which aborts a PostgreSQL transaction.
type DB interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// Dialect is what differs between databases: how positional placeholders are written, how a
// duplicate key and a missing table are recognised, and whether the database is an embedded
// one whose tables an application creates itself.
type Dialect struct {
	// Name is the name of the database, for messages.
	Name string
	// ProductName is the name of the database product, as a JDBC driver reports it: SQLite,
	// PostgreSQL, MySQL, MariaDB. It chooses the statements where they differ between
	// databases, see Operations.DatabaseProductName.
	ProductName string
	// ServerVersion, if set, is a query that returns the version of the server in one row and
	// one column. MySQL and MariaDB share a driver and differ in their collations: the version
	// of a MariaDB server names it ("11.8.2-MariaDB-ubu2404"), and the product name follows
	// what the server says rather than what the application chose.
	ServerVersion string
	// Placeholder is the placeholder of the n-th argument (1-based): "?" or "$n".
	Placeholder func(n int) string
	// IsDuplicateKey reports whether an error of the driver says that an insert violated a
	// unique constraint.
	IsDuplicateKey func(error) bool
	// IsMissingTable reports whether an error of the driver says that a table does not exist
	// (or the statement was not understood otherwise).
	IsMissingTable func(error) bool
	// Embedded says whether the database is an embedded one (SQLite), which an application
	// creates the tables in without a migration tool.
	Embedded bool
}

func questionMark(int) string { return "?" }

func dollar(n int) string { return "$" + strconv.Itoa(n) }

// sqlState is implemented by the errors of pgx (PgError) and others that carry a SQLSTATE.
type sqlState interface{ SQLState() string }

// SQLState is the SQLSTATE an error of a driver carries, "" if it tells none: for a store that
// has to tell a deadlock from another failure.
func SQLState(err error) string {
	if err == nil {
		return ""
	}
	return stateOf(err)
}

func stateOf(err error) string {
	var withState sqlState
	if errors.As(err, &withState) {
		return withState.SQLState()
	}
	// go-sql-driver/mysql renders "Error 1062 (23000): Duplicate entry"
	message := err.Error()
	if start := strings.Index(message, " ("); start > 0 && len(message) > start+8 && message[start+7] == ')' {
		return message[start+2 : start+7]
	}
	return ""
}

func duplicateByStateOrMessage(err error) bool {
	if strings.HasPrefix(stateOf(err), "23") {
		return true
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "unique constraint") || strings.Contains(message, "duplicate key") ||
		strings.Contains(message, "duplicate entry") || strings.Contains(message, "constraint failed")
}

// badGrammarClasses are the SQLSTATE classes of a statement the database did not understand,
// among them a missing table: standard class 42, and the classes some databases use instead.
var badGrammarClasses = []string{"07", "21", "2A", "37", "42", "65", "S0"}

func missingByStateOrMessage(err error) bool {
	if state := stateOf(err); len(state) >= 2 {
		for _, class := range badGrammarClasses {
			if strings.HasPrefix(state, class) {
				return true
			}
		}
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "no such table") || strings.Contains(message, "does not exist") ||
		strings.Contains(message, "doesn't exist") || strings.Contains(message, "no such column") || strings.Contains(message, "unknown column")
}

// The known dialects.
var (
	// SQLite is modernc.org/sqlite (and mattn/go-sqlite3): ? placeholders, embedded.
	SQLite = Dialect{Name: "sqlite", ProductName: "SQLite", Placeholder: questionMark, IsDuplicateKey: duplicateByStateOrMessage, IsMissingTable: missingByStateOrMessage, Embedded: true}
	// PostgreSQL is pgx (stdlib) and lib/pq: $1, $2, ... placeholders.
	PostgreSQL = Dialect{Name: "postgres", ProductName: "PostgreSQL", Placeholder: dollar, IsDuplicateKey: duplicateByStateOrMessage, IsMissingTable: missingByStateOrMessage}
	// MySQL is go-sql-driver/mysql on a MySQL server: ? placeholders. On a MariaDB server the
	// product name is MariaDB all the same, the server is asked.
	MySQL = Dialect{Name: "mysql", ProductName: "MySQL", ServerVersion: "SELECT VERSION()", Placeholder: questionMark, IsDuplicateKey: duplicateByStateOrMessage, IsMissingTable: missingByStateOrMessage}
	// MariaDB is go-sql-driver/mysql on a MariaDB server: ? placeholders. The two differ in
	// the collation that compares identifiers exactly, see ExactIdentifierStatements.
	MariaDB = Dialect{Name: "mariadb", ProductName: "MariaDB", ServerVersion: "SELECT VERSION()", Placeholder: questionMark, IsDuplicateKey: duplicateByStateOrMessage, IsMissingTable: missingByStateOrMessage}
)

// DialectFor is the dialect for a driver name as given to sql.Open (sqlite, sqlite3, pgx,
// postgres, mysql, mariadb); ok is false for an unknown driver.
func DialectFor(driverName string) (dialect Dialect, ok bool) {
	switch strings.ToLower(driverName) {
	case "sqlite", "sqlite3":
		return SQLite, true
	case "pgx", "postgres", "postgresql":
		return PostgreSQL, true
	case "mysql":
		return MySQL, true
	case "mariadb":
		return MariaDB, true
	}
	return Dialect{}, false
}

// Error says that a statement of a store failed.
type Error struct {
	// SQL is the statement.
	SQL string
	// Message says what went wrong.
	Message string
	// DuplicateKey says that an insert violated a unique constraint: the row exists already.
	DuplicateKey bool
	// Cause is the error of the driver, if any.
	Cause error
}

func (e *Error) Error() string {
	if e.DuplicateKey {
		return "duplicate key: " + e.SQL
	}
	if e.SQL == "" {
		return e.Message
	}
	return fmt.Sprintf("could not run %s: %s", e.SQL, e.Message)
}

// Unwrap is the cause.
func (e *Error) Unwrap() error { return e.Cause }

// IsDuplicateKey reports whether err says that an insert violated a unique constraint.
func IsDuplicateKey(err error) bool {
	var sqlError *Error
	return errors.As(err, &sqlError) && sqlError.DuplicateKey
}

// Row is a row of a query result, its columns in the order of the query.
type Row []any

// String is the string of a column, "" if NULL. A number is rendered as text.
func (r Row) String(index int) string {
	if index >= len(r) {
		return ""
	}
	switch v := r[index].(type) {
	case nil:
		return ""
	case string:
		return v
	case []byte:
		return string(v)
	case int64:
		return strconv.FormatInt(v, 10)
	default:
		return fmt.Sprint(v)
	}
}

// Int64 is the integer of a column; ok is false if NULL. A numeric string is parsed, as some
// drivers return BIGINT that way.
func (r Row) Int64(index int) (n int64, ok bool) {
	if index >= len(r) {
		return 0, false
	}
	switch v := r[index].(type) {
	case int64:
		return v, true
	case int32:
		return int64(v), true
	case int:
		return int64(v), true
	case float64:
		return int64(v), true
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		return n, err == nil
	case []byte:
		n, err := strconv.ParseInt(strings.TrimSpace(string(v)), 10, 64)
		return n, err == nil
	}
	return 0, false
}

// IsNull reports whether a column is NULL.
func (r Row) IsNull(index int) bool { return index >= len(r) || r[index] == nil }

// Operations runs the SQL of the stores on a DB with a Dialect: the SsfJdbcOperations of the
// Java library.
type Operations struct {
	db      DB
	dialect Dialect

	mu      sync.Mutex
	product string
	asked   bool
}

// NewOperations runs the statements on db with the dialect.
func NewOperations(db DB, dialect Dialect) *Operations {
	if dialect.Placeholder == nil {
		dialect.Placeholder = questionMark
	}
	if dialect.IsDuplicateKey == nil {
		dialect.IsDuplicateKey = duplicateByStateOrMessage
	}
	if dialect.IsMissingTable == nil {
		dialect.IsMissingTable = missingByStateOrMessage
	}
	return &Operations{db: db, dialect: dialect}
}

type transactionKey struct{}

// InTransaction is a context whose statements run in the transaction of the application:
// every statement an Operations runs with it, of whatever store, goes to tx and not to the
// database the Operations was made with. Where the Java library has the transaction of the
// thread (a Spring DataSource), Go has the one of the context. So what a store reads with it
// is what the transaction sees, and what it writes is there if and only if tx is committed;
// and a pool of one connection, which the transaction holds, is not waited for.
//
// Not for what goes on after the transaction ended: a goroutine that is handed this context
// runs its statements on a transaction that may be over.
func InTransaction(ctx context.Context, tx *sql.Tx) context.Context {
	if tx == nil {
		return ctx
	}
	return context.WithValue(ctx, transactionKey{}, tx)
}

// on is what a statement with this context runs on: the transaction of the context, or the
// database of these operations.
func (o *Operations) on(ctx context.Context) DB {
	if tx, ok := ctx.Value(transactionKey{}).(*sql.Tx); ok {
		return tx
	}
	return o.db
}

// InTransaction reports whether a statement with this context runs in a transaction of the
// application: the one of the context, or the one these operations were made with.
func (o *Operations) InTransaction(ctx context.Context) bool {
	_, ok := o.on(ctx).(*sql.Tx)
	return ok
}

// Dialect is the dialect of the database.
func (o *Operations) Dialect() Dialect { return o.dialect }

// DB is the database the statements run on, unless their context has a transaction, see
// InTransaction.
func (o *Operations) DB() DB { return o.db }

// DatabaseProductName is the name of the database product: SQLite, PostgreSQL, MySQL or
// MariaDB for the known dialects, the ProductName of another, "" if it has none. It chooses
// the statements where the databases differ: the collation that compares identifiers exactly
// (ExactIdentifierStatements) and the variant of a migration script. Where the dialect has a
// ServerVersion query the server is asked, once: go-sql-driver/mysql connects to MySQL and
// MariaDB alike, and MariaDB does not know the collation of MySQL.
func (o *Operations) DatabaseProductName(ctx context.Context) (string, error) {
	if o.dialect.ServerVersion == "" {
		return o.dialect.ProductName, nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.asked {
		return o.product, nil
	}
	rows, err := o.Query(ctx, o.dialect.ServerVersion, 1)
	if err != nil {
		return "", err
	}
	o.product = o.dialect.ProductName
	if len(rows) > 0 {
		switch version := strings.ToLower(rows[0].String(0)); {
		case strings.Contains(version, "mariadb"):
			o.product = "MariaDB"
		case o.product == "MariaDB":
			// a MySQL server behind the dialect of MariaDB
			o.product = "MySQL"
		}
	}
	o.asked = true
	return o.product, nil
}

// IsEmbeddedDatabase reports whether the database is an embedded one (SQLite).
func (o *Operations) IsEmbeddedDatabase() bool { return o.dialect.Embedded }

// Placeholders rewrites the ? placeholders of a statement for the dialect, checking that their
// number matches the arguments.
func Placeholders(sql string, arguments int, dialect Dialect) (string, error) {
	count := strings.Count(sql, "?")
	if count != arguments {
		return "", &Error{SQL: sql, Message: fmt.Sprintf("the statement has %d placeholder(s) but %d argument(s)", count, arguments)}
	}
	if dialect.Placeholder == nil || dialect.Placeholder(1) == "?" {
		return sql, nil
	}
	var rewritten strings.Builder
	index := 0
	for _, c := range sql {
		if c == '?' {
			index++
			rewritten.WriteString(dialect.Placeholder(index))
		} else {
			rewritten.WriteRune(c)
		}
	}
	return rewritten.String(), nil
}

func (o *Operations) translate(sql string, err error) error {
	if err == nil {
		return nil
	}
	if o.dialect.IsDuplicateKey(err) {
		return &Error{SQL: sql, Message: err.Error(), DuplicateKey: true, Cause: err}
	}
	return &Error{SQL: sql, Message: err.Error(), Cause: err}
}

// Update runs an insert, update or delete and returns the number of rows affected. An Error
// with DuplicateKey says the statement violated a unique constraint.
func (o *Operations) Update(ctx context.Context, sql string, args ...any) (int64, error) {
	rewritten, err := Placeholders(sql, len(args), o.dialect)
	if err != nil {
		return 0, err
	}
	result, err := o.on(ctx).ExecContext(ctx, rewritten, args...)
	if err != nil {
		return 0, o.translate(sql, err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return 0, o.translate(sql, err)
	}
	return affected, nil
}

// Query runs a query and returns at most maxRows rows (all if maxRows is negative). The limit is
// applied by reading no further, which every driver supports, rather than with the SQL for it,
// which differs between databases (FETCH FIRST, LIMIT, TOP).
func (o *Operations) Query(ctx context.Context, sql string, maxRows int, args ...any) ([]Row, error) {
	rewritten, err := Placeholders(sql, len(args), o.dialect)
	if err != nil {
		return nil, err
	}
	rows, err := o.on(ctx).QueryContext(ctx, rewritten, args...)
	if err != nil {
		return nil, o.translate(sql, err)
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return nil, o.translate(sql, err)
	}
	var result []Row
	for (maxRows < 0 || len(result) < maxRows) && rows.Next() {
		row := make(Row, len(columns))
		pointers := make([]any, len(columns))
		for i := range row {
			pointers[i] = &row[i]
		}
		if err := rows.Scan(pointers...); err != nil {
			return nil, o.translate(sql, err)
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		return nil, o.translate(sql, err)
	}
	return result, nil
}

// Execute runs a statement that returns nothing, for example DDL.
func (o *Operations) Execute(ctx context.Context, sql string) error {
	_, err := o.on(ctx).ExecContext(ctx, sql)
	return o.translate(sql, err)
}

// TableExists reports whether the table exists.
func (o *Operations) TableExists(ctx context.Context, table string) (bool, error) {
	_, err := o.Query(ctx, "SELECT COUNT(*) FROM "+table+" WHERE 1 = 0", 1)
	if err == nil {
		return true, nil
	}
	var sqlError *Error
	if errors.As(err, &sqlError) && sqlError.Cause != nil && o.dialect.IsMissingTable(sqlError.Cause) {
		return false, nil
	}
	return false, err
}

func millis(t time.Time) int64 { return t.UnixMilli() }
