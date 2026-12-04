//go:build !kyhosted

package web

import "testing"

// A public build serves only the Ky brand, with its icons.
func TestPublicBuildServesKy(t *testing.T) {
	servedBrand(t, "KyNotes", "Krotri")
	servedIcons(t)
}
