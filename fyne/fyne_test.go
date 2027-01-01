package fyne

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	thoon "github.com/thoon-dev/thoon-go"
)

func strPtr(s string) *string { return &s }

func TestHelperLifecycleAndPrompt(t *testing.T) {
	var mu sync.Mutex
	var calls int
	var returnCurrent bool
	bootGate := make(chan struct{})
	bootDone := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		cur := returnCurrent
		mu.Unlock()
		switch r.URL.Path {
		case "/u/acme/pad/ch/stable/generic.json":
			if cur {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			_ = json.NewEncoder(w).Encode(thoon.Release{
				Version: "1.5.0",
				Notes:   strPtr("Bug fixes"),
				Assets: []thoon.Asset{{
					ID: "a1", Platform: "linux", Arch: "x86_64", Kind: "full", Component: "main",
					FileName: "pad.tar.gz", SHA256: "abc", URL: "https://api.thoon.dev/r/a1",
				}},
			})
		case "/c/pad/boot-ok":
			<-bootGate
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"accepted":true}`))
			select {
			case bootDone <- struct{}{}:
			default:
			}
		case "/c/pad":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"accepted":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := thoon.NewClient(thoon.Options{
		Org: "acme", Project: "pad", Channel: "stable", CurrentVersion: "1.4.0",
		Platform: "linux", Arch: "x86_64", BaseURL: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	var shown *UpdatePrompt
	h, err := NewHelper(Config{
		Client:  client,
		AppName: "Pad",
		ShowPrompt: func(p UpdatePrompt) {
			cp := p
			shown = &cp
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	onStarted, onStopped := h.AttachLifecycle()
	// onStarted must not block even while /c/pad/boot-ok is gated.
	onStarted()
	onStarted() // idempotent
	close(bootGate)

	select {
	case <-bootDone:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for async boot-ok")
	}

	prompt, err := h.CheckAndPrompt(context.Background())
	if err != nil || prompt == nil || shown == nil {
		t.Fatalf("expected prompt, got prompt=%+v shown=%+v err=%v", prompt, shown, err)
	}
	if prompt.Version != "1.5.0" || prompt.DownloadURL != "https://api.thoon.dev/r/a1" || prompt.Mandatory {
		t.Fatalf("unexpected prompt: %+v", prompt)
	}
	if h.LastPrompt() == nil {
		t.Fatal("expected LastPrompt to be populated")
	}

	// StatusCurrent (204) must clear stale LastPrompt.
	mu.Lock()
	returnCurrent = true
	mu.Unlock()
	prompt2, err := h.CheckAndPrompt(context.Background())
	if err != nil || prompt2 != nil {
		t.Fatalf("expected nil prompt on StatusCurrent, got prompt=%+v err=%v", prompt2, err)
	}
	if h.LastPrompt() != nil {
		t.Fatalf("expected stale LastPrompt to be cleared on StatusCurrent, got %+v", h.LastPrompt())
	}

	if err := h.ReportCrash(context.Background(), "fatal", "crash", "main.go:12"); err != nil {
		t.Fatal(err)
	}
	onStopped()

	mu.Lock()
	defer mu.Unlock()
	if calls != 4 {
		t.Fatalf("expected 4 calls, got %d", calls)
	}
}

func TestBuildPromptVariants(t *testing.T) {
	if p := BuildPrompt("Pad", &thoon.UpdateResult{Status: thoon.StatusCurrent}); p != nil {
		t.Fatalf("expected nil prompt for current status, got %+v", p)
	}
	req := BuildPrompt("Pad", &thoon.UpdateResult{
		Status:       thoon.StatusManualUpdateRequired,
		ManualUpdate: &thoon.ManualUpdateDetails{Notes: strPtr("Please reinstall")},
	})
	if req == nil || !req.Mandatory || req.Notes != "Please reinstall" {
		t.Fatalf("expected mandatory prompt, got %+v", req)
	}
}
