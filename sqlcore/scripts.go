package sqlcore

import "strings"

// DefaultTablePrefix is the default prefix of the table names.
const DefaultTablePrefix = "EASYSSF_"

// SchemaVersionTableName is the name of the table that says which migrations a database has
// seen, without its prefix: one table for the components of a receiver and of a transmitter,
// which keep their rows apart.
const SchemaVersionTableName = "SCHEMA_VERSION"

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

// Prefixed is the name of a table with the prefix of an installation. It panics if the prefix
// is not valid, see ValidTablePrefix: a prefix is part of every statement.
func Prefixed(prefix, table string) string {
	if !ValidTablePrefix(prefix) {
		panic("easyssf: the table prefix may only consist of letters, digits, '_' and '.'")
	}
	return prefix + table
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
