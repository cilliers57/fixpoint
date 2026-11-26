// Package demoseed is a deliberately vulnerable standalone snippet used only
// to exercise the remediation agent end to end — see README.md in this
// directory. It is not wired into the real ARTEX build.
package demoseed

import (
	"database/sql"
	"fmt"
)

// LookupUserByName is vulnerable to SQL injection: the WHERE clause is built
// by directly formatting untrusted input into the query string instead of
// using a parameterized placeholder. A name like
//
//	" OR 1=1; DROP TABLE users; --
//
// lets an attacker read or destroy arbitrary rows.
func LookupUserByName(db *sql.DB, name string) (*sql.Rows, error) {
	query := fmt.Sprintf("SELECT id, name, email FROM users WHERE name = '%s'", name)
	return db.Query(query)
}
