package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
)

// loadAndroidAssetLinks reads KY_ANDROID_ASSETLINKS_JSON (inline JSON or a file path) and checks it is
// a non-empty JSON array once. A hosted or multi-tenant install refuses to start on a bad value; a
// single-tenant one logs it and serves no assetlinks.
func loadAndroidAssetLinks(raw string, strict bool) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if !strings.HasPrefix(raw, "[") {
		data, err := os.ReadFile(raw)
		if err != nil {
			return assetLinksFailure(strict, fmt.Errorf("unreadable file %q: %w", raw, err))
		}
		raw = strings.TrimSpace(string(data))
	}
	var arr []json.RawMessage
	if err := json.Unmarshal([]byte(raw), &arr); err != nil {
		return assetLinksFailure(strict, fmt.Errorf("not a JSON array: %w", err))
	}
	if len(arr) == 0 {
		return assetLinksFailure(strict, errors.New("empty array"))
	}
	return raw, nil
}

func assetLinksFailure(strict bool, err error) (string, error) {
	if strict {
		return "", fmt.Errorf("KY_ANDROID_ASSETLINKS_JSON: %w", err)
	}
	log.Printf("WARNING: ignoring KY_ANDROID_ASSETLINKS_JSON: %v", err)
	return "", nil
}
