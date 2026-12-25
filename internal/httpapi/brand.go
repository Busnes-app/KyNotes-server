package httpapi

import (
	"context"
	"database/sql"

	"github.com/Busnes-app/kynotes-server/internal/storage"
)

func isHostedRequest(ctx context.Context, db *sql.DB) bool {
	tenancy, err := storage.TenancyOfContext(ctx, db)
	return err == nil && tenancy.Multi()
}

// appBrandName returns the customer-facing product name for this Notes server.
func appBrandName(multi bool) string {
	if multi {
		return "Krotri Notes"
	}
	return "KyNotes"
}

// identityBrandName returns the customer-facing name of the identity service.
func identityBrandName(multi bool) string {
	if multi {
		return "Krotri Account"
	}
	return "KyIdentity"
}
