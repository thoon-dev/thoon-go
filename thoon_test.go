package thoon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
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

	via5 := make([]*http.Request, MaxRedirects)
	for i := range via5 {
		via5[i] = prevReq
	}
	fifthHop, _ := http.NewRequest(http.MethodGet, "https://api.thoon.dev/hop5", nil)
	if err := safeRedirect(fifthHop, via5); err != nil {
		t.Fatalf("expected 5th redirect hop to be allowed, got %v", err)
	}

	via6 := make([]*http.Request, MaxRedirects+1)
	for i := range via6 {
		via6[i] = prevReq
	}
	tooMany, _ := http.NewRequest(http.MethodGet, "https://api.thoon.dev/loop", nil)
	if err := safeRedirect(tooMany, via6); !errors.Is(err, ErrTooManyRedirects) {
		t.Fatalf("expected ErrTooManyRedirects on 6th hop, got %v", err)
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

func TestRedirectTwoHopCrossOriginNoCredentialLeak(t *testing.T) {
	var mu sync.Mutex
	var leaked []string
	var sawHop1, sawHop2 bool

	var srvB *httptest.Server
	srvB = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		for _, h := range []string{"Authorization", "Cookie", "X-License-Key", "X-Device-Id"} {
			if v := r.Header.Get(h); v != "" {
				leaked = append(leaked, r.URL.Path+":"+h+"="+v)
			}
		}
		mu.Unlock()

		switch r.URL.Path {
		case "/hop1":
			mu.Lock()
			sawHop1 = true
			mu.Unlock()
			http.Redirect(w, r, srvB.URL+"/hop2", http.StatusFound)
		case "/hop2":
			mu.Lock()
			sawHop2 = true
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srvB.Close()

	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-License-Key") != "lic-secret" || r.Header.Get("X-Device-Id") != "dev-1" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, srvB.URL+"/hop1", http.StatusFound)
	}))
	defer srvA.Close()

	c, err := NewClient(Options{
		Org: "acme", Project: "app", CurrentVersion: "1.0.0",
		DeviceID: "dev-1", LicenseKey: "lic-secret", BaseURL: srvA.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srvA.URL+"/start", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer top-secret")
	req.Header.Set("Cookie", "sid=secret")
	req.Header.Set("X-License-Key", "lic-secret")
	req.Header.Set("X-Device-Id", "dev-1")

	res, err := c.http.Do(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer drainAndClose(res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", res.StatusCode)
	}

	mu.Lock()
	defer mu.Unlock()
	if !sawHop1 || !sawHop2 {
		t.Fatalf("expected both hops on srvB to execute, got hop1=%v hop2=%v", sawHop1, sawHop2)
	}
	if len(leaked) > 0 {
		t.Fatalf("credentials leaked on cross-origin redirect chain: %v", leaked)
	}
}

func TestRedirectHopLimits(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/ok/") {
			step, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/ok/"))
			if step < MaxRedirects {
				http.Redirect(w, r, fmt.Sprintf("/ok/%d", step+1), http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("done"))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/fail/") {
			step, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/fail/"))
			if step <= MaxRedirects {
				http.Redirect(w, r, fmt.Sprintf("/fail/%d", step+1), http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	c, err := NewClient(Options{Org: "acme", Project: "app", CurrentVersion: "1.0.0", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}

	// Exact 5 hops must succeed.
	res, err := c.http.Get(srv.URL + "/ok/0")
	if err != nil {
		t.Fatalf("expected 5-hop redirect to succeed, got %v", err)
	}
	drainAndClose(res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK after 5 hops, got %d", res.StatusCode)
	}

	// 6 hops must fail with ErrTooManyRedirects.
	res6, err := c.http.Get(srv.URL + "/fail/0")
	if res6 != nil {
		drainAndClose(res6.Body)
	}
	if !errors.Is(err, ErrTooManyRedirects) {
		t.Fatalf("expected ErrTooManyRedirects on 6th hop, got %v", err)
	}
}

func TestRedirectUntrustedTargetsAndRelativeLocation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/non-loopback-http":
			http.Redirect(w, r, "http://evil.example.com/payload", http.StatusFound)
		case "/userinfo":
			http.Redirect(w, r, "https://user:pass@api.thoon.dev/payload", http.StatusFound)
		case "/relative":
			w.Header().Set("Location", "/relative-final")
			w.WriteHeader(http.StatusFound)
		case "/relative-final":
			if r.Header.Get("X-License-Key") != "lic-1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("relative-ok"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c, err := NewClient(Options{Org: "acme", Project: "app", CurrentVersion: "1.0.0", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}

	if res, err := c.http.Get(srv.URL + "/non-loopback-http"); !errors.Is(err, ErrRedirectBlocked) {
		if res != nil {
			drainAndClose(res.Body)
		}
		t.Fatalf("expected ErrRedirectBlocked for non-loopback http, got %v", err)
	}

	if res, err := c.http.Get(srv.URL + "/userinfo"); !errors.Is(err, ErrRedirectBlocked) {
		if res != nil {
			drainAndClose(res.Body)
		}
		t.Fatalf("expected ErrRedirectBlocked for user:pass@ redirect, got %v", err)
	}

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/relative", nil)
	req.Header.Set("X-License-Key", "lic-1")
	res, err := c.http.Do(req)
	if err != nil {
		t.Fatalf("expected relative redirect to succeed, got %v", err)
	}
	defer drainAndClose(res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on relative same-origin redirect, got %d", res.StatusCode)
	}
}

func TestRedirectPOSTMethodSemantics(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/r301":
			http.Redirect(w, r, "/target", http.StatusMovedPermanently)
		case "/r302":
			http.Redirect(w, r, "/target", http.StatusFound)
		case "/r303":
			http.Redirect(w, r, "/target", http.StatusSeeOther)
		case "/r307":
			http.Redirect(w, r, "/target", http.StatusTemporaryRedirect)
		case "/r308":
			http.Redirect(w, r, "/target", http.StatusPermanentRedirect)
		case "/target":
			b, _ := io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(r.Method + ":" + string(b)))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c, err := NewClient(Options{Org: "acme", Project: "app", CurrentVersion: "1.0.0", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		path string
		want string
	}{
		{"/r301", "GET:"},
		{"/r302", "GET:"},
		{"/r303", "GET:"},
		{"/r307", "POST:hello"},
		{"/r308", "POST:hello"},
	}
	for _, tc := range cases {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+tc.path, strings.NewReader("hello"))
		if err != nil {
			t.Fatal(err)
		}
		res, err := c.http.Do(req)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.path, err)
		}
		got, _ := io.ReadAll(res.Body)
		drainAndClose(res.Body)
		if string(got) != tc.want {
			t.Fatalf("%s: got %q, want %q", tc.path, string(got), tc.want)
		}
	}
}

func TestCheckUpdate204AndCommaFoldedSkewHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Thoon-Offered", "1, 1")
		w.Header().Set("X-Thoon-Min-Version", "1.2.0, 1.2.0")
		w.Header().Set("X-Thoon-Skew-Status", "current, current")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c, err := NewClient(Options{Org: "acme", Project: "app", CurrentVersion: "1.2.0", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.CheckUpdate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != StatusCurrent || res.Release != nil || res.Asset != nil {
		t.Fatalf("expected StatusCurrent with nil release/asset, got %+v", res)
	}
	if res.Skew == nil || res.Skew.MinVersion != "1.2.0" || res.Skew.Status != "current" || res.Skew.Offered == nil || !*res.Skew.Offered {
		t.Fatalf("unexpected parsed comma-folded skew headers: %+v", res.Skew)
	}
}

func TestHTTP429RetryAfter(t *testing.T) {
	var mu sync.Mutex
	var mode int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		m := mode
		mu.Unlock()
		if m == 0 {
			w.Header().Set("Retry-After", "42")
		} else {
			w.Header().Set("Retry-After", time.Now().UTC().Add(60*time.Second).Format(http.TimeFormat))
		}
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("slow down"))
	}))
	defer srv.Close()

	c, err := NewClient(Options{Org: "acme", Project: "app", CurrentVersion: "1.0.0", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}

	_, err = c.CheckUpdate(context.Background())
	var statusErr *HTTPStatusError
	if !errors.As(err, &statusErr) || statusErr.Status != http.StatusTooManyRequests {
		t.Fatalf("expected 429 HTTPStatusError, got %v", err)
	}
	if statusErr.RetryAfter != 42*time.Second {
		t.Fatalf("expected RetryAfter=42s, got %v", statusErr.RetryAfter)
	}

	mu.Lock()
	mode = 1
	mu.Unlock()
	_, err = c.CheckUpdate(context.Background())
	statusErr = nil
	if !errors.As(err, &statusErr) || statusErr.Status != http.StatusTooManyRequests {
		t.Fatalf("expected 429 HTTPStatusError for HTTP-date, got %v", err)
	}
	if statusErr.RetryAfter < 30*time.Second || statusErr.RetryAfter > 65*time.Second {
		t.Fatalf("expected RetryAfter ~60s from HTTP-date, got %v", statusErr.RetryAfter)
	}
}

func TestRejectJSONOver1MiB(t *testing.T) {
	oversized := `{"releaseId":"r1","version":"2.0.0","notes":"` + strings.Repeat("x", MaxJSONBytes+128) + `"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(oversized))
	}))
	defer srv.Close()

	c, err := NewClient(Options{Org: "acme", Project: "app", CurrentVersion: "1.0.0", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.CheckUpdate(context.Background()); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("expected ErrResponseTooLarge for CheckUpdate, got %v", err)
	}
	if _, err := c.Changelog(context.Background(), ChangelogOptions{}); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("expected ErrResponseTooLarge for Changelog, got %v", err)
	}
}

func TestMultiPageChangelogETagIsolationAndCheckUpdateExplicitETag(t *testing.T) {
	var mu sync.Mutex
	var sawChangelogINM []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/u/acme/app/ch/stable/changelog.json":
			inm := r.Header.Get("If-None-Match")
			mu.Lock()
			sawChangelogINM = append(sawChangelogINM, r.URL.Query().Get("cursor")+":"+inm)
			mu.Unlock()
			if r.URL.Query().Get("cursor") == "p2" {
				if inm == `"etag-p2"` {
					w.Header().Set("ETag", `"etag-p2"`)
					w.WriteHeader(http.StatusNotModified)
					return
				}
				w.Header().Set("ETag", `"etag-p2"`)
				_ = json.NewEncoder(w).Encode(ChangelogPage{Project: "app", Channel: "stable", Releases: []ChangelogEntry{{ID: "2", Version: "1.1.0"}}})
				return
			}
			if inm == `"etag-p1"` {
				w.Header().Set("ETag", `"etag-p1"`)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"etag-p1"`)
			next := "p2"
			_ = json.NewEncoder(w).Encode(ChangelogPage{Project: "app", Channel: "stable", Releases: []ChangelogEntry{{ID: "1", Version: "1.2.0"}}, NextCursor: &next})
		case "/u/acme/app/ch/stable/generic.json":
			inm := r.Header.Get("If-None-Match")
			if inm == `"etag-other"` {
				w.Header().Set("ETag", `"etag-other"`)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			if inm == `"etag-feed"` {
				w.Header().Set("ETag", `"etag-feed"`)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"etag-feed"`)
			_ = json.NewEncoder(w).Encode(Release{ReleaseID: "rel_1", Version: "1.5.0"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c, err := NewClient(Options{Org: "acme", Project: "app", CurrentVersion: "1.0.0", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}

	p1, err := c.Changelog(context.Background(), ChangelogOptions{})
	if err != nil || p1.NotModified || p1.ETag != `"etag-p1"` {
		t.Fatalf("unexpected page 1: %+v err=%v", p1, err)
	}
	p2, err := c.Changelog(context.Background(), ChangelogOptions{Cursor: "p2"})
	if err != nil || p2.NotModified || p2.ETag != `"etag-p2"` {
		t.Fatalf("unexpected page 2: %+v err=%v", p2, err)
	}
	p1Again, err := c.Changelog(context.Background(), ChangelogOptions{})
	if err != nil || !p1Again.NotModified || p1Again.ETag != `"etag-p1"` {
		t.Fatalf("expected page 1 304, got %+v err=%v", p1Again, err)
	}
	p2Again, err := c.Changelog(context.Background(), ChangelogOptions{Cursor: "p2"})
	if err != nil || !p2Again.NotModified || p2Again.ETag != `"etag-p2"` {
		t.Fatalf("expected page 2 304, got %+v err=%v", p2Again, err)
	}
	mu.Lock()
	gotINM := strings.Join(sawChangelogINM, ",")
	mu.Unlock()
	if gotINM != `:,p2:,:"etag-p1",p2:"etag-p2"` {
		t.Fatalf("unexpected changelog If-None-Match sequence: %q", gotINM)
	}

	// Prime feed cache, then pass an explicit different IfNoneMatch that gets 304:
	// must NOT return stale cached release from `"etag-feed"`.
	u1, err := c.CheckUpdate(context.Background())
	if err != nil || u1.Status != StatusAvailable || u1.Release == nil {
		t.Fatalf("expected initial update, got %+v err=%v", u1, err)
	}
	uMismatch, err := c.CheckUpdateWith(context.Background(), CheckUpdateOptions{IfNoneMatch: `"etag-other"`})
	if err != nil || uMismatch.Status != StatusNotModified || uMismatch.Release != nil {
		t.Fatalf("expected 304 with nil Release on mismatched explicit ETag, got %+v err=%v", uMismatch, err)
	}
	uMatch, err := c.CheckUpdate(context.Background())
	if err != nil || uMatch.Status != StatusNotModified || uMatch.Release == nil || uMatch.Release.Version != "1.5.0" {
		t.Fatalf("expected 304 with cached Release on matching ETag, got %+v err=%v", uMatch, err)
	}
}

func TestZeroTelemetrySymmetricAutoDisable(t *testing.T) {
	var mu sync.Mutex
	var calls204, calls202 int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/c/app204/boot-ok", "/c/app204":
			mu.Lock()
			calls204++
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case "/c/app202/boot-ok", "/c/app202":
			mu.Lock()
			calls202++
			mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"accepted":false,"reason":"zero_telemetry"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// 204 on ReportStart must disable both ReportStart and ReportCrash.
	c1, err := NewClient(Options{Org: "acme", Project: "app204", CurrentVersion: "1.0.0", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := c1.ReportStart(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c1.ReportStart(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c1.ReportCrash(context.Background(), CrashReport{ErrorType: "err", Message: "m"}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	got204 := calls204
	mu.Unlock()
	if got204 != 1 {
		t.Fatalf("expected exactly 1 call before 204 auto-disable, got %d", got204)
	}

	// 202 zero_telemetry on ReportCrash must disable both ReportCrash and ReportStart.
	c2, err := NewClient(Options{Org: "acme", Project: "app202", CurrentVersion: "1.0.0", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := c2.ReportCrash(context.Background(), CrashReport{ErrorType: "err", Message: "m"}); err != nil {
		t.Fatal(err)
	}
	if err := c2.ReportCrash(context.Background(), CrashReport{ErrorType: "err", Message: "m2"}); err != nil {
		t.Fatal(err)
	}
	if err := c2.ReportStart(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	got202 := calls202
	mu.Unlock()
	if got202 != 1 {
		t.Fatalf("expected exactly 1 call before 202 zero_telemetry auto-disable, got %d", got202)
	}
}

func TestReportCrashPIIScrubbingAndBounds(t *testing.T) {
	var mu sync.Mutex
	var received map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		received = body
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"accepted":true}`))
	}))
	defer srv.Close()

	c, err := NewClient(Options{Org: "acme", Project: "app", CurrentVersion: "1.0.0", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}

	longMsg := "failed at /Users/alice/src/main.go and /home/bob/app.go and C:\\Users\\charlie\\proj\\x.go with Bearer secret_tok_123 for alice.smith@example.com " + strings.Repeat("A", maxCrashMessageBytes+500)
	longStack := "goroutine 1:\n/Users/alice/src/main.go:42\n" + strings.Repeat("S", maxCrashStackBytes+1000)
	longSig := "sig:/Users/alice/main.go:" + strings.Repeat("Z", maxCrashSignatureBytes+100)
	longType := strings.Repeat("T", maxCrashErrorTypeBytes+50)

	if err := c.ReportCrash(context.Background(), CrashReport{
		ErrorType: longType,
		Message:   longMsg,
		Signature: longSig,
		Stack:     longStack,
	}); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, secret := range []string{"alice", "bob", "charlie", "secret_tok_123", "alice.smith@example.com"} {
		for k, v := range received {
			if strings.Contains(v, secret) {
				t.Fatalf("PII %q leaked in field %s: %q", secret, k, v)
			}
		}
	}
	if !strings.Contains(received["message"], "/Users/<redacted>/src/main.go") ||
		!strings.Contains(received["message"], "/home/<redacted>/app.go") ||
		!strings.Contains(received["message"], `C:\Users\<redacted>\proj\x.go`) ||
		!strings.Contains(received["message"], "Bearer <redacted>") ||
		!strings.Contains(received["message"], "<redacted-email>") {
		t.Fatalf("expected redacted markers in message, got %q", received["message"])
	}
	if len(received["message"]) > maxCrashMessageBytes {
		t.Fatalf("message exceeded bound: %d > %d", len(received["message"]), maxCrashMessageBytes)
	}
	if len(received["stack"]) > maxCrashStackBytes {
		t.Fatalf("stack exceeded bound: %d > %d", len(received["stack"]), maxCrashStackBytes)
	}
	if len(received["signature"]) > maxCrashSignatureBytes {
		t.Fatalf("signature exceeded bound: %d > %d", len(received["signature"]), maxCrashSignatureBytes)
	}
	if len(received["errorType"]) > maxCrashErrorTypeBytes {
		t.Fatalf("errorType exceeded bound: %d > %d", len(received["errorType"]), maxCrashErrorTypeBytes)
	}
}

func TestSelectAssetComponentAndVariant(t *testing.T) {
	assets := []Asset{
		{Platform: "linux", Arch: "x86_64", Kind: "full", Component: "main", Variant: "glibc", FileName: "app-glibc.tar.gz", URL: "https://cdn.example.com/app-glibc.tar.gz"},
		{Platform: "linux", Arch: "x86_64", Kind: "full", Component: "main", Variant: "musl", FileName: "app-musl.tar.gz", URL: "https://cdn.example.com/app-musl.tar.gz"},
		{Platform: "linux", Arch: "x86_64", Kind: "full", Component: "helper", Variant: "musl", FileName: "helper-musl.tar.gz", URL: "https://cdn.example.com/helper-musl.tar.gz"},
	}

	if got := selectAsset(assets, "linux", "amd64", "", "musl"); got == nil || got.FileName != "app-musl.tar.gz" {
		t.Fatalf("expected app-musl.tar.gz, got %+v", got)
	}
	if got := selectAsset(assets, "linux", "amd64", "helper", "musl"); got == nil || got.FileName != "helper-musl.tar.gz" {
		t.Fatalf("expected helper-musl.tar.gz, got %+v", got)
	}
	if got := selectAsset(assets, "linux", "amd64", "helper", "glibc"); got != nil {
		t.Fatalf("expected nil for unmatched component+variant, got %+v", got)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(Release{ReleaseID: "r1", Version: "2.0.0", Assets: assets})
	}))
	defer srv.Close()

	c, err := NewClient(Options{Org: "acme", Project: "app", CurrentVersion: "1.0.0", Platform: "linux", Arch: "amd64", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.CheckUpdateWith(context.Background(), CheckUpdateOptions{Component: "helper", Variant: "musl"})
	if err != nil || res.Asset == nil || res.Asset.FileName != "helper-musl.tar.gz" {
		t.Fatalf("expected helper-musl.tar.gz via CheckUpdateWith, got res=%+v err=%v", res, err)
	}
}

func TestClientURLs(t *testing.T) {
	c, err := NewClient(Options{Org: "acme", Project: "cli", Channel: "stable", CurrentVersion: "1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	u := c.URLs("")
	if u.Base != "https://api.thoon.dev/u/acme/cli/ch/stable" ||
		u.Generic != u.Base+"/generic.json" ||
		u.Tauri != u.Base+"/latest.json" ||
		u.Electron != u.Base+"/electron" ||
		u.Sparkle != u.Base+"/appcast.xml" ||
		u.Changelog != u.Base+"/changelog.json" ||
		u.GitHubReleases != u.Base+"/github-releases.json" {
		t.Fatalf("unexpected default URLs: %+v", u)
	}

	beta := c.URLs("beta")
	if beta.Generic != "https://api.thoon.dev/u/acme/cli/ch/beta/generic.json" {
		t.Fatalf("unexpected beta Generic URL: %q", beta.Generic)
	}

	custom, err := NewClient(Options{
		Org: "acme", Project: "cli", CurrentVersion: "1.0.0",
		FeedBaseURL: "https://cdn.example.com/",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := custom.URLs("nightly").Changelog; got != "https://cdn.example.com/ch/nightly/changelog.json" {
		t.Fatalf("unexpected custom FeedBaseURL changelog: %q", got)
	}
}
