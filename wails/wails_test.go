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
	var crashPayload map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/u/acme/desk/ch/stable/generic.json":
			if r.Header.Get("If-None-Match") == `"wails-etag-1"` {
				w.Header().Set("ETag", `"wails-etag-1"`)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"wails-etag-1"`)
			_ = json.NewEncoder(w).Encode(thoon.Release{
				Version: "2.0.0",
				Notes:   strPtr("Major update"),
				Assets: []thoon.Asset{{
					ID: "a1", Platform: "darwin", Arch: "aarch64", Kind: "full", Component: "main",
					FileName: "app.dmg", SHA256: "abc", URL: "https://api.thoon.dev/r/a1",
				}},
			})
		case "/c/desk/boot-ok":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"accepted":true}`))
		case "/c/desk":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			crashPayload = body
			mu.Unlock()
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

	// 304 NotModified must preserve prior StatusAvailable LastCheck.
	res304, err := bridge.CheckForUpdates(ctx)
	if err != nil || res304.Status != thoon.StatusNotModified {
		t.Fatalf("expected StatusNotModified, got res=%+v err=%v", res304, err)
	}
	if bridge.LastCheck() == nil || bridge.LastCheck().Status != thoon.StatusAvailable || bridge.LastCheck().Release.Version != "2.0.0" {
		t.Fatalf("expected LastCheck to preserve prior StatusAvailable on 304, got %+v", bridge.LastCheck())
	}

	// RecoverCrash must succeed even when caller ctx is already cancelled, and include stack trace.
	cancelledCtx, cancel := context.WithCancel(ctx)
	cancel()
	func() {
		defer bridge.RecoverCrash(cancelledCtx, "bound_method")
		panic("wails panic")
	}()

	bridge.OnShutdown(ctx)
	if !bridge.IsShutDown() {
		t.Fatal("expected bridge to be shut down")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 4 {
		t.Fatalf("expected 4 HTTP calls, got %d: %v", len(paths), paths)
	}
	if crashPayload == nil || crashPayload["stack"] == "" {
		t.Fatalf("expected RecoverCrash to send non-empty stack trace, got %+v", crashPayload)
	}
}
