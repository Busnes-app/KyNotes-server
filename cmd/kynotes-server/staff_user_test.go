package main

import (
	"strings"
	"testing"
)

// N5, N6: nobody signs in with a password in multi mode, so no command makes such an account.
func TestUserCommandMakesNoAccountInMultiMode(t *testing.T) {
	t.Setenv("KYNOTES_TENANCY", "multi")
	for _, args := range [][]string{nil, {"add", "--admin", "--username", "staff"}, {"add", "--username", "customer", "--password", "x"}} {
		if err := userCommand(args); err == nil || !strings.Contains(err.Error(), "first sign-in with KyIdentity") {
			t.Errorf("%v: %v", args, err)
		}
	}
}
