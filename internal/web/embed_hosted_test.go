//go:build kyhosted

package web

import "testing"

// The private hosted build serves only the Krotri brand, with its icons.
func TestHostedBuildServesKrotri(t *testing.T) {
	servedBrand(t, "Krotri Notes", "KyNotes")
	servedIcons(t)
}
