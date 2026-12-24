package app

import (
	"errors"
	"os"
)

// refusePasswordBootstrap: a multi-tenant server makes no account from its environment. Customers and
// staff administrators come from KyIdentity, and password sign-in is off (N5, N6).
func refusePasswordBootstrap() error {
	if os.Getenv("BOOTSTRAP_ADMIN_PASS") != "" {
		return errors.New("multi mode refuses BOOTSTRAP_ADMIN_PASS: remove it; a staff administrator's account is created at their first sign-in with KyIdentity")
	}
	if os.Getenv("BOOTSTRAP_EVERYDAY_USER") != "" || os.Getenv("BOOTSTRAP_EVERYDAY_PASS") != "" {
		return errors.New("multi mode refuses BOOTSTRAP_EVERYDAY_USER and BOOTSTRAP_EVERYDAY_PASS; customer accounts come from KyIdentity")
	}
	return nil
}
