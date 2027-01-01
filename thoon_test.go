package thoon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func strPtr(s string) *string { return &s }

func TestClientFlowAndContract(t *testing.T) {
	payload := []byte("go-binary")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	var srv *httptest.Server
	var sawBootBody string
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/u/acme/cli/ch/stable/generic.json":
			if r.Header.Get("If-None-Match") == `"etag-1"` {
				w.Header().Set("ETag", `"etag-1"`)
				w.Header().Set("X-Thoon-Offered", "0")
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"etag-1"`)
			w.Header().Set("X-Thoon-Min-Version", "1.2.0")
			w.Header().Set("X-Thoon-Skew-Status", "behind")
			w.Header().Set("X-Thoon-Offered", "1")
			_ = json.NewEncoder(w).Encode(Release{
				ReleaseID: "rel_1",
				Version:   "1.4.0",
				Channel:   "stable",
				Notes:     strPtr("Faster"),
				Assets: []Asset{{
					ID: "ast_1", Platform: "darwin", Arch: "aarch64", Kind: "full", Component: "cli",
					FileName: "cli.tar.gz", SHA256: "sha256:" + hexSum, URL: srv.URL + "/r/ast_1",
				}},
			})
		case "/r/ast_1":
			if r.Header.Get("X-License-Key") != "" || r.Header.Get("X-Device-Id") != "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write(payload)
		case "/c/cli/boot-ok":
			b, _ := io.ReadAll(r.Body)
			sawBootBody = string(b)
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"accepted":true}`))
		case "/c/cli":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"accepted":true}`))
		case "/u/acme/cli/ch/stable/changelog.json":
			if r.URL.Query().Get("cursor") != "cur_1" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("ETag", `"cl:1"`)
			next := "cur_2"
			_ = json.NewEncoder(w).Encode(ChangelogPage{
				Project:    "cli",
				Channel:    "stable",
				Releases:   []ChangelogEntry{{ID: "rel_1", Version: "1.4.0", Notes: strPtr("Faster"), URL: strPtr("http://evil.example.com/bad")}},
				NextCursor: &next,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c, err := NewClient(Options{
		Org: " acme ", Project: " cli ", Channel: "", CurrentVersion: "1.3.0",
		Platform: "macos", Arch: "arm64", DeviceID: "dev-1", LicenseKey: "lic-secret", BaseURL: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.CheckUpdate(context.Background())
	if err != nil || res.Status != StatusAvailable || res.Asset == nil {
		t.Fatalf("unexpected result: %+v err=%v", res, err)
	}
	if res.Skew == nil || res.Skew.Offered == nil || !*res.Skew.Offered {
		t.Fatalf("expected X-Thoon-Offered=1, got %+v", res.Skew)
	}

	var buf bytes.Buffer
	if err := c.DownloadVerified(context.Background(), res.Asset, &buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), payload) {
		t.Fatalf("payload mismatch")
	}

	dest := filepath.Join(t.TempDir(), "cli.bin")
	if err := c.DownloadVerifiedToFile(context.Background(), res.Asset, dest); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("atomic file download mismatch: err=%v", err)
	}

	// Second check should hit 304 via cached ETag.
	res304, err := c.CheckUpdate(context.Background())
	if err != nil || res304.Status != StatusNotModified || res304.ETag != `"etag-1"` {
		t.Fatalf("expected 304 NotModified, got %+v err=%v", res304, err)
	}

	if err := c.ReportStartWith(context.Background(), ReportStartOptions{
		Campaign:            "launch",
		RollbackFromVersion: "1.4.0",
		RebootReason:        "ota_rollback",
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sawBootBody, `"rollbackFromVersion":"1.4.0"`) {
		t.Fatalf("expected rollbackFromVersion in boot-ok payload, got %s", sawBootBody)
	}
	if err := c.ReportCrash(context.Background(), CrashReport{ErrorType: "panic", Message: "boom"}); err != nil {
		t.Fatal(err)
	}
	page, err := c.Changelog(context.Background(), ChangelogOptions{Since: "1.3.0", Limit: 10, Cursor: "cur_1"})
	if err != nil || len(page.Releases) != 1 || page.NextCursor == nil || *page.NextCursor != "cur_2" {
		t.Fatalf("unexpected changelog: %+v err=%v", page, err)
	}
	if page.Releases[0].URL != nil {
		t.Fatalf("expected untrusted changelog URL to be stripped")
	}
}

func TestManualUpdate426AndValidation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Thoon-Skew-Status", "manual_update_required")
		w.WriteHeader(http.StatusUpgradeRequired)
		_, _ = w.Write([]byte(`{"error":{"code":"MANUAL_UPDATE_REQUIRED","details":{"minimumVersion":"2.0.0","latestVersion":"2.1.0","notes":"Reinstall"}}}`))
	}))
	defer srv.Close()

	if _, err := NewClient(Options{Org: "acme", Project: "app", CurrentVersion: "  "}); err == nil {
		t.Fatal("expected error for blank CurrentVersion")
	}
	if _, err := NewClient(Options{Org: "acme", Project: "app", CurrentVersion: "1.0.0", BaseURL: "http://evil.example.com"}); !errors.Is(err, ErrUntrustedURL) {
		t.Fatalf("expected ErrUntrustedURL, got %v", err)
	}

	c, err := NewClient(Options{Org: "acme", Project: "app", CurrentVersion: "1.0.0", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.CheckUpdate(context.Background())
	if err != nil || res.Status != StatusManualUpdateRequired {
		t.Fatalf("expected StatusManualUpdateRequired, got %+v err=%v", res, err)
	}
	if res.ManualUpdate == nil || res.ManualUpdate.MinimumVersion == nil || *res.ManualUpdate.MinimumVersion != "2.0.0" {
		t.Fatalf("unexpected ManualUpdate details: %+v", res.ManualUpdate)
	}
}

func TestDownloadPreflightAndChecksumMismatchCleanup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("wrong-bytes"))
	}))
	defer srv.Close()

	c, err := NewClient(Options{Org: "acme", Project: "app", CurrentVersion: "1.0.0", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}

	if err := c.DownloadVerified(context.Background(), &Asset{SHA256: "short", URL: srv.URL + "/a"}, &bytes.Buffer{}); !errors.Is(err, ErrMissingChecksum) {
		t.Fatalf("expected ErrMissingChecksum, got %v", err)
	}

	dir := t.TempDir()
	dest := filepath.Join(dir, "update.bin")
	expected := strings.Repeat("a", 64)
	err = c.DownloadVerifiedToFile(context.Background(), &Asset{SHA256: expected, URL: srv.URL + "/a"}, dest)
	var mismatch *ChecksumMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("expected *ChecksumMismatchError, got %v", err)
	}
	if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
		t.Fatalf("dest file must not exist after checksum mismatch")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("temp file leaked after checksum mismatch: %v", entries)
	}
}

func TestSafeRedirectPolicy(t *testing.T) {
	prevReq, _ := http.NewRequest(http.MethodGet, "https://api.thoon.dev/feed", nil)
	prevReq.Header.Set("Authorization", "Bearer tok")
	prevReq.Header.Set("X-License-Key", "lic")
	prevReq.Header.Set("X-Device-Id", "dev")
	prevReq.Header.Set("Cookie", "sid=1")

	crossOrigin, _ := http.NewRequest(http.MethodGet, "https://cdn.example.com/feed", nil)
	crossOrigin.Header = prevReq.Header.Clone()
	if err := safeRedirect(crossOrigin, []*http.Request{prevReq}); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"Authorization", "X-License-Key", "X-Device-Id", "Cookie"} {
		if crossOrigin.Header.Get(h) != "" {
			t.Fatalf("expected %s to be stripped on cross-origin redirect", h)
		}
	}

	downgrade, _ := http.NewRequest(http.MethodGet, "http://insecure.example.com/feed", nil)
	if err := safeRedirect(downgrade, []*http.Request{prevReq}); !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("expected ErrRedirectBlocked on HTTPS->HTTP downgrade, got %v", err)
	}

	nonHTTP, _ := http.NewRequest(http.MethodGet, "file:///etc/passwd", nil)
	if err := safeRedirect(nonHTTP, []*http.Request{prevReq}); !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("expected ErrRedirectBlocked on file:// redirect, got %v", err)
	}

	via := make([]*http.Request, MaxRedirects)
	for i := range via {
		via[i] = prevReq
	}
	tooMany, _ := http.NewRequest(http.MethodGet, "https://api.thoon.dev/loop", nil)
	if err := safeRedirect(tooMany, via); !errors.Is(err, ErrTooManyRedirects) {
		t.Fatalf("expected ErrTooManyRedirects, got %v", err)
	}
}

func TestSelectAssetNormalization(t *testing.T) {
	assets := []Asset{
		{Platform: "darwin", Arch: "aarch64", Kind: "full", Component: "main", FileName: "mac.zip", URL: "https://cdn.example.com/mac.zip"},
		{Platform: "windows", Arch: "x86_64", Kind: "full", Component: "main", FileName: "win.zip", URL: "https://cdn.example.com/win.zip"},
	}
	if got := SelectAsset(assets, "macos", "arm64"); got == nil || got.FileName != "mac.zip" {
		t.Fatalf("expected mac.zip, got %+v", got)
	}
	if got := SelectAsset(assets, "win32", "x64"); got == nil || got.FileName != "win.zip" {
		t.Fatalf("expected win.zip, got %+v", got)
	}
}
