package thoon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientFlow(t *testing.T) {
	payload := []byte("go-binary")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/u/acme/cli/ch/stable/generic.json":
			w.Header().Set("X-Thoon-Min-Version", "1.2.0")
			w.Header().Set("X-Thoon-Skew-Status", "behind")
			_ = json.NewEncoder(w).Encode(Release{
				Version: "1.4.0",
				Notes:   "Faster",
				Assets: []Asset{{
					ID: "ast_1", Platform: "darwin", Arch: "aarch64", Kind: "full", Component: "cli",
					FileName: "cli.tar.gz", SHA256: hexSum, URL: srv.URL + "/r/ast_1",
				}},
			})
		case "/r/ast_1":
			if r.Header.Get("X-License-Key") != "" || r.Header.Get("X-Device-Id") != "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write(payload)
		case "/c/cli/boot-ok", "/c/cli":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"accepted":true}`))
		case "/u/acme/cli/ch/stable/changelog.json":
			_ = json.NewEncoder(w).Encode(ChangelogPage{
				Channel:  "stable",
				Releases: []ChangelogEntry{{ID: "rel_1", Version: "1.4.0", Notes: "Faster"}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c, err := NewClient(Options{
		Org: "acme", Project: "cli", Channel: "", CurrentVersion: "1.3.0",
		Platform: "darwin", Arch: "aarch64", DeviceID: "dev-1", LicenseKey: "lic-secret", BaseURL: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.CheckUpdate(context.Background())
	if err != nil || res.Status != "available" || res.Asset == nil {
		t.Fatalf("unexpected result: %+v err=%v", res, err)
	}
	var buf bytes.Buffer
	if err := c.DownloadVerified(context.Background(), res.Asset, &buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), payload) {
		t.Fatalf("payload mismatch")
	}
	if err := c.ReportStart(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.ReportCrash(context.Background(), CrashReport{ErrorType: "panic", Message: "boom", Signature: "sig"}); err != nil {
		t.Fatal(err)
	}
	page, err := c.Changelog(context.Background(), "1.3.0", 10)
	if err != nil || len(page.Releases) != 1 {
		t.Fatalf("unexpected changelog: %+v err=%v", page, err)
	}
}
