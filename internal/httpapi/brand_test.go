package httpapi

import "testing"

func TestFlavourBrandNames(t *testing.T) {
	t.Parallel()
	if got := appBrandName(false); got != "KyNotes" {
		t.Fatalf("appBrandName(false) = %q, want KyNotes", got)
	}
	if got := appBrandName(true); got != "Krotri Notes" {
		t.Fatalf("appBrandName(true) = %q, want Krotri Notes", got)
	}
	if got := identityBrandName(false); got != "KyIdentity" {
		t.Fatalf("identityBrandName(false) = %q, want KyIdentity", got)
	}
	if got := identityBrandName(true); got != "Krotri Account" {
		t.Fatalf("identityBrandName(true) = %q, want Krotri Account", got)
	}
}
