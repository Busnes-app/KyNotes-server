package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadAndroidAssetLinks(t *testing.T) {
	good := `[{"relation":["delegate_permission/common.handle_all_urls"]}]`
	file := filepath.Join(t.TempDir(), "assetlinks.json")
	if err := os.WriteFile(file, []byte(good+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, strict := range []bool{false, true} {
		for name, raw := range map[string]string{"inline": good, "file": file} {
			if got, err := loadAndroidAssetLinks(raw, strict); err != nil || got != good {
				t.Fatalf("%s strict=%v: %q %v", name, strict, got, err)
			}
		}
		if got, err := loadAndroidAssetLinks("", strict); err != nil || got != "" {
			t.Fatalf("unset strict=%v: %q %v", strict, got, err)
		}
	}
	for name, raw := range map[string]string{"missing file": filepath.Join(t.TempDir(), "none.json"), "not an array": `{"a":1}`, "truncated": `[{"a"`, "empty array": `[]`} {
		if got, err := loadAndroidAssetLinks(raw, true); err == nil || got != "" || !strings.Contains(err.Error(), "KY_ANDROID_ASSETLINKS_JSON") {
			t.Errorf("%s: a hosted or multi-tenant install must refuse, got %q %v", name, got, err)
		}
		if got, err := loadAndroidAssetLinks(raw, false); err != nil || got != "" {
			t.Errorf("%s: a single-tenant install must ignore it, got %q %v", name, got, err)
		}
	}
}

// The environment decides: a multi-tenant start refuses a bad value, a single-tenant one ignores it.
func TestAssetLinksEnvIsStrictOnlyInMultiMode(t *testing.T) {
	t.Setenv("KY_ANDROID_ASSETLINKS_JSON", `{"not":"an array"}`)
	var c Config
	if !HostedBuild { // a hosted build has no single-tenant mode
		if err := applyEnvValues(&c); err != nil || c.Server.AndroidAssetLinksJSON != "" {
			t.Fatalf("single mode: %v %q", err, c.Server.AndroidAssetLinksJSON)
		}
	}
	t.Setenv("KYNOTES_TENANCY", "multi")
	if err := applyEnvValues(&c); err == nil || !strings.Contains(err.Error(), "KY_ANDROID_ASSETLINKS_JSON") {
		t.Fatalf("multi mode accepted a bad value: %v", err)
	}
	good := `[{"relation":["x"]}]`
	t.Setenv("KY_ANDROID_ASSETLINKS_JSON", good)
	if err := applyEnvValues(&c); err != nil || c.Server.AndroidAssetLinksJSON != good {
		t.Fatalf("multi mode, good value: %v %q", err, c.Server.AndroidAssetLinksJSON)
	}
}
