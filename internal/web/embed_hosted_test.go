//go:build kyhosted

package web

import (
	"regexp"
	"strings"
	"testing"
)

// The private hosted build serves only the Krotri brand, with its icons.
func TestHostedBuildServesKrotri(t *testing.T) {
	servedBrand(t, "Krotri Notes", "KyNotes")
	servedIcons(t)
}

// The Settings trust text names the hosted brand, in the one script the page loads.
func TestHostedBundleCarriesTheKrotriTrustText(t *testing.T) {
	src := regexp.MustCompile(`<script[^>]*src="(/[^"]+)"`).FindStringSubmatch(serve("/").Body.String())
	if src == nil {
		t.Fatal("no script in the page")
	}
	js := serve(src[1]).Body.String()
	if !strings.Contains(js, "you trust Krotri's server") {
		t.Fatal("the Krotri bundle lacks the browser trust text")
	}
}
