package pgdialect

import (
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// Only a server that says it is PostgreSQL 17 or later gets transaction_timeout, which an older
// one refuses as an unknown setting; ending a transaction that way counts as busy.
func TestTransactionTimeoutNeedsPostgres17(t *testing.T) {
	for version, want := range map[string]bool{
		"17.0": true, "18.1 (Debian 18.1-1.pgdg12+2)": true, "17beta1": true, "18": true,
		"16.9": false, "9.6.24": false, "": false, "unknown": false,
	} {
		if got := hasTxTimeout(version); got != want {
			t.Errorf("%q: %v, want %v", version, got, want)
		}
	}
	if !Busy(&pgconn.PgError{Code: "25P04"}) || Busy(&pgconn.PgError{Code: "23505"}) {
		t.Error("transaction_timeout is busy, a constraint is not")
	}
}
