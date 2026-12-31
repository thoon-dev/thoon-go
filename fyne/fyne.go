// Package fyne provides Fyne desktop lifecycle hooks and update prompt helpers
// backed by the zero-dependency Thoon Go SDK.
// It uses only the Go standard library and imports nothing from fyne.io/fyne.
package fyne

import (
	"context"
	"fmt"
	"sync"
	"time"

	thoon "github.com/thoon-dev/thoon-sdk-go"
)

// UpdatePrompt describes a user-facing update prompt ready to render in a Fyne
// dialog (`dialog.ShowConfirm`, banner, or menu item).
type UpdatePrompt struct {
	Title       string
	Message     string
	Version     string
	Notes       string
	DownloadURL string
	Mandatory   bool
}

// Config configures the Fyne lifecycle and prompt helper.
type Config struct {
	Client        *thoon.Client
	AppName       string
	ReportTimeout time.Duration
	// Optional UI callback (for example, wrapping a Fyne dialog.ShowConfirm).
	ShowPrompt func(UpdatePrompt)
}

// Helper coordinates Fyne app lifecycle telemetry, crash reporting, and update prompts.
type Helper struct {
	client        *thoon.Client
	appName       string
	reportTimeout time.Duration
	showPrompt    func(UpdatePrompt)

	mu      sync.Mutex
	started bool
	stopped bool
	prompt  *UpdatePrompt
}

// NewHelper creates a Fyne helper around an initialized thoon.Client.
func NewHelper(cfg Config) (*Helper, error) {
	if cfg.Client == nil {
		return nil, fmt.Errorf("thoon/fyne: client is required")
	}
	name := cfg.AppName
	if name == "" {
		name = "Application"
	}
	timeout := cfg.ReportTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &Helper{
		client:        cfg.Client,
		appName:       name,
		reportTimeout: timeout,
		showPrompt:    cfg.ShowPrompt,
	}, nil
}

// AttachLifecycle wires callbacks compatible with Fyne's `app.Lifecycle()` hooks
// (`SetOnStarted`, `SetOnStopped`).
func (h *Helper) AttachLifecycle() (onStarted func(), onStopped func()) {
	onStarted = func() {
		h.mu.Lock()
		if h.started {
			h.mu.Unlock()
			return
		}
		h.started = true
		h.mu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), h.reportTimeout)
		defer cancel()
		_ = h.client.ReportStart(ctx)
	}
	onStopped = func() {
		h.mu.Lock()
		h.stopped = true
		h.mu.Unlock()
	}
	return onStarted, onStopped
}

// ReportCrash sends a Crash Guard report tagged for Fyne.
func (h *Helper) ReportCrash(ctx context.Context, errType, message, location string) error {
	return h.client.ReportCrash(ctx, thoon.CrashReport{
		ErrorType: errType,
		Message:   message,
		Signature: "fyne:" + location,
	})
}

// CheckAndPrompt checks for updates and builds an UpdatePrompt when a newer
// release is available or a manual update is required.
func (h *Helper) CheckAndPrompt(ctx context.Context) (*UpdatePrompt, error) {
	res, err := h.client.CheckUpdate(ctx)
	if err != nil {
		return nil, err
	}
	prompt := BuildPrompt(h.appName, res)
	if prompt == nil {
		return nil, nil
	}
	h.mu.Lock()
	h.prompt = prompt
	cb := h.showPrompt
	h.mu.Unlock()

	if cb != nil {
		cb(*prompt)
	}
	return prompt, nil
}

// LastPrompt returns the most recently built update prompt, if any.
func (h *Helper) LastPrompt() *UpdatePrompt {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.prompt
}

// BuildPrompt converts a thoon.UpdateResult into a display-ready UpdatePrompt,
// returning nil when the app is already up to date.
func BuildPrompt(appName string, res *thoon.UpdateResult) *UpdatePrompt {
	if res == nil {
		return nil
	}
	if appName == "" {
		appName = "Application"
	}
	switch res.Status {
	case "available":
		version := ""
		notes := ""
		if res.Release != nil {
			version = res.Release.Version
			notes = res.Release.Notes
		}
		url := ""
		if res.Asset != nil {
			url = res.Asset.URL
		}
		return &UpdatePrompt{
			Title:       fmt.Sprintf("%s %s is available", appName, version),
			Message:     fmt.Sprintf("A new version (%s) of %s is ready to install.", version, appName),
			Version:     version,
			Notes:       notes,
			DownloadURL: url,
			Mandatory:   false,
		}
	case "manual_update_required":
		return &UpdatePrompt{
			Title:     fmt.Sprintf("Update required for %s", appName),
			Message:   fmt.Sprintf("Please download the latest version of %s manually to continue.", appName),
			Mandatory: true,
		}
	default:
		return nil
	}
}
