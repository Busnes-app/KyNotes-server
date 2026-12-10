package web

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestEmbeddedAssetsContainNoMergeConflictMarkers(t *testing.T) {
	markers := [][]byte{
		[]byte("<<<<<<<"),
		[]byte("======="),
		[]byte(">>>>>>>"),
	}

	err := fs.WalkDir(dist, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		body, readErr := fs.ReadFile(dist, path)
		if readErr != nil {
			return readErr
		}
		// The compiled Go WASM contains these strings in runtime diagnostics.
		// Merge-conflict markers are meaningful only in textual assets.
		if strings.HasSuffix(path, ".wasm") && bytes.HasPrefix(body, []byte{0, 'a', 's', 'm'}) {
			return nil
		}
		for _, marker := range markers {
			if bytes.Contains(body, marker) {
				t.Errorf("embedded asset %q contains merge-conflict marker %q", path, marker)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestHandlerServesAppAndSPAPaths(t *testing.T) {
	asset := ""
	_ = fs.WalkDir(dist, ".", func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && strings.HasSuffix(path, ".js") {
			asset = "/" + strings.TrimPrefix(path, distDir+"/")
		}
		return nil
	})
	if asset == "" {
		t.Fatal("embedded JavaScript asset is missing")
	}
	for _, path := range []string{"/", asset} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		res := httptest.NewRecorder()
		Handler().ServeHTTP(res, req)
		if res.Code != http.StatusOK {
			t.Fatalf("%s: status=%d body=%q", path, res.Code, res.Body.String())
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/missing", nil)
	res := httptest.NewRecorder()
	Handler().ServeHTTP(res, req)
	if res.Code != http.StatusNotFound || strings.Contains(res.Body.String(), "KyNotes") {
		t.Fatalf("missing path: status=%d body=%q", res.Code, res.Body.String())
	}
	if got := Handler(); got == nil {
		t.Fatal("handler is nil")
	}
}

func TestHandlerSetsExactCSP(t *testing.T) {
	const want = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
	res := httptest.NewRecorder()
	Handler().ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/", nil))
	if got := res.Header().Get("Content-Security-Policy"); got != want {
		t.Fatalf("CSP = %q, want %q", got, want)
	}
}

// servedBrand checks that the served page title, install name and push title are the build's
// brand and never the other one (embed_public.go: Ky; embed_hosted.go: Krotri).
func servedBrand(t *testing.T, want, foreign string) {
	t.Helper()
	marks := map[string]string{"/": "<title>%s</title>", "/manifest.webmanifest": `"name": "%s"`, "/sw.js": `showNotification("%s"`}
	for path, mark := range marks {
		res := httptest.NewRecorder()
		Handler().ServeHTTP(res, httptest.NewRequest(http.MethodGet, path, nil))
		body := res.Body.String()
		if !strings.Contains(body, fmt.Sprintf(mark, want)) || strings.Contains(body, fmt.Sprintf(mark, foreign)) {
			t.Errorf("%s: want %q, got:\n%s", path, fmt.Sprintf(mark, want), body)
		}
	}
}

// servedIcons checks that every icon the served manifest names is served as a PNG, so an
// install of either build gets its icons.
func servedIcons(t *testing.T) {
	t.Helper()
	get := func(path string) *httptest.ResponseRecorder {
		res := httptest.NewRecorder()
		Handler().ServeHTTP(res, httptest.NewRequest(http.MethodGet, path, nil))
		return res
	}
	var manifest struct{ Icons []struct{ Src string } }
	if err := json.Unmarshal(get("/manifest.webmanifest").Body.Bytes(), &manifest); err != nil || len(manifest.Icons) == 0 {
		t.Fatalf("manifest icons: %v %v", manifest.Icons, err)
	}
	for _, icon := range manifest.Icons {
		res := get(icon.Src)
		if res.Code != http.StatusOK || res.Header().Get("Content-Type") != "image/png" || !bytes.HasPrefix(res.Body.Bytes(), []byte("\x89PNG")) {
			t.Errorf("%s: status %d, type %q", icon.Src, res.Code, res.Header().Get("Content-Type"))
		}
	}
}

func serve(path string) *httptest.ResponseRecorder {
	res := httptest.NewRecorder()
	Handler().ServeHTTP(res, httptest.NewRequest(http.MethodGet, path, nil))
	return res
}

// Integrity-Policy blocks any script without integrity metadata, so the page must carry exactly one,
// and the hash must be that of the bytes the server then sends (keyring spec, key-page protections).
func TestPageBlocksUnhashedScriptsAndPinsItsOwn(t *testing.T) {
	for _, path := range []string{"/", "/index.html", "/share/abc"} {
		if got := serve(path).Header().Get("Integrity-Policy"); got != "blocked-destinations=(script)" {
			t.Errorf("%s: Integrity-Policy = %q", path, got)
		}
	}
	if got := serve("/assets/").Header().Get("Integrity-Policy"); got != "" {
		t.Errorf("a non-document sets Integrity-Policy %q", got)
	}
	page := serve("/").Body.String()
	tags := regexp.MustCompile(`<(?:script\b|link\b[^>]*\brel="(?:stylesheet|modulepreload)")[^>]*>`).FindAllString(page, -1)
	if len(tags) != 2 {
		t.Fatalf("want one script and one stylesheet tag, got %d", len(tags))
	}
	scripts := 0
	for _, tag := range tags {
		src := regexp.MustCompile(`(?:src|href)="(/[^"]+)"`).FindStringSubmatch(tag)
		sri := regexp.MustCompile(`integrity="sha384-([^"]+)"`).FindStringSubmatch(tag)
		if src == nil || sri == nil {
			t.Fatalf("tag without a hashed file: %s", tag)
		}
		if strings.HasPrefix(tag, "<script") {
			scripts++
		}
		sum := sha512.Sum384(serve(src[1]).Body.Bytes())
		if base64.StdEncoding.EncodeToString(sum[:]) != sri[1] {
			t.Errorf("%s: integrity does not match the served bytes", src[1])
		}
	}
	if scripts != 1 || strings.Contains(page, "<script>") {
		t.Fatalf("want one external, hashed script and no inline script, got %d:\n%s", scripts, page)
	}
}
