package wails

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

func TestBridgeLifecycleAndUpdateCheck(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/u/acme/desk/ch/stable/generic.json":
			_ = json.NewEncoder(w).Encode(thoon.Release{
				Version: "2.0.0",
				Notes:   strPtr("Major update"),
				Assets: []thoon.Asset{{
					ID: "a1", Platform: "darwin", Arch: "aarch64", Kind: "full", Component: "main",
					FileName: "app.dmg", SHA256: "abc", URL: "https://api.thoon.dev/r/a1",
				}},
			})
		case "/c/desk/boot-ok", "/c/desk":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"accepted":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := thoon.NewClient(thoon.Options{
		Org: "acme", Project: "desk", Channel: "stable", CurrentVersion: "1.9.0",
		Platform: "darwin", Arch: "aarch64", BaseURL: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	var notified string
	var reportedErr error
	bridge, err := NewBridge(Config{
		Client: client,
		OnUpdate: func(res *thoon.UpdateResult) {
			notified = res.Release.Version
		},
		OnError: func(err error) {
			reportedErr = err
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	bridge.OnStartup(ctx)
	bridge.OnStartup(ctx) // idempotent
	if !bridge.IsStarted() {
		t.Fatal("expected bridge to be started")
	}

	res, err := bridge.CheckForUpdates(ctx)
	if err != nil || res.Status != thoon.StatusAvailable || notified != "2.0.0" {
		t.Fatalf("unexpected update result: res=%+v err=%v notified=%q", res, err, notified)
	}
	if reportedErr != nil {
		t.Fatalf("unexpected reported error: %v", reportedErr)
	}
	if bridge.LastCheck() == nil || bridge.LastCheck().Release.Version != "2.0.0" {
		t.Fatalf("expected cached check")
	}

	func() {
		defer bridge.RecoverCrash(ctx, "bound_method")
		panic("wails panic")
	}()

	bridge.OnShutdown(ctx)
	if !bridge.IsShutDown() {
		t.Fatal("expected bridge to be shut down")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 3 {
		t.Fatalf("expected 3 HTTP calls, got %d: %v", len(paths), paths)
	}
}
