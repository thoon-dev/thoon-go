package selfupdate

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	thoon "github.com/thoon-dev/thoon-go"
)

func strPtr(s string) *string { return &s }

func TestGitHubReleasesURL(t *testing.T) {
	got, err := GitHubReleasesURL(thoon.Options{
		Org:     "acme",
		Project: "cli",
		Channel: "beta",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "https://api.thoon.dev/u/acme/cli/ch/beta/github-releases.json"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	custom, err := GitHubReleasesURL(thoon.Options{
		Org:         "acme",
		Project:     "cli",
		Channel:     "",
		FeedBaseURL: "https://cdn.example.com/",
	})
	if err != nil {
		t.Fatal(err)
	}
	wantCustom := "https://cdn.example.com/ch/stable/github-releases.json"
	if custom != wantCustom {
		t.Fatalf("got %q, want %q", custom, wantCustom)
	}
}

func TestCheckAndReport(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	var failCheck bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		shouldFail := failCheck
		mu.Unlock()
		switch r.URL.Path {
		case "/u/acme/cli/ch/stable/generic.json":
			if shouldFail {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(thoon.Release{
				Version: "1.5.0",
				Notes:   strPtr("Update"),
				Assets: []thoon.Asset{{
					ID: "a1", Platform: "linux", Arch: "x86_64", Kind: "full", Component: "cli",
					FileName: "cli.tar.gz", SHA256: "abc", URL: "https://api.thoon.dev/r/a1",
				}},
			})
		case "/c/cli/boot-ok", "/c/cli":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"accepted":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := thoon.NewClient(thoon.Options{
		Org: "acme", Project: "cli", Channel: "stable", CurrentVersion: "1.4.0",
		Platform: "linux", Arch: "x86_64", BaseURL: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	res, err := CheckAndReport(ctx, client, nil)
	if err != nil || res.Status != thoon.StatusAvailable || res.Release.Version != "1.5.0" {
		t.Fatalf("unexpected result: res=%+v err=%v", res, err)
	}

	mu.Lock()
	failCheck = true
	mu.Unlock()

	if _, err := CheckAndReport(ctx, client, nil); err == nil {
		t.Fatal("expected error when server returns 500")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 3 {
		t.Fatalf("expected 3 HTTP calls (no crash report on transient failure), got %d: %v", len(paths), paths)
	}
	if paths[1] != "/c/cli/boot-ok" || paths[2] != "/u/acme/cli/ch/stable/generic.json" {
		t.Fatalf("unexpected paths: %v", paths)
	}
}
