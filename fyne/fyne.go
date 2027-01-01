// Package fyne provides Fyne desktop lifecycle hooks and update prompt helpers
// backed by the zero-dependency Thoon Go SDK.
// It uses only the Go standard library and imports nothing from fyne.io/fyne.
package fyne

import (
	"context"
	"fmt"
	"sync"
	"time"

	thoon "github.com/thoon-dev/thoon-go"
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
	// Optional callback invoked when telemetry or update check errors occur.
	OnError func(error)
}

// Helper coordinates Fyne app lifecycle telemetry, crash reporting, and update prompts.
type Helper struct {
	lc         *thoon.Lifecycle
	appName    string
	showPrompt func(UpdatePrompt)

	mu     sync.Mutex
	prompt *UpdatePrompt
}

// NewHelper creates a Fyne helper around an initialized thoon.Client.
func NewHelper(cfg Config) (*Helper, error) {
	lc, err := thoon.NewLifecycle(cfg.Client, cfg.ReportTimeout, cfg.OnError)
	if err != nil {
		return nil, fmt.Errorf("thoon/fyne: %w", err)
	}
	name := cfg.AppName
	if name == "" {
		name = "Application"
	}
	return &Helper{
		lc:         lc,
		appName:    name,
		showPrompt: cfg.ShowPrompt,
	}, nil
}

// AttachLifecycle wires callbacks compatible with Fyne's `app.Lifecycle()` hooks
// (`SetOnStarted`, `SetOnStopped`).
func (h *Helper) AttachLifecycle() (onStarted func(), onStopped func()) {
	onStarted = func() {
		go h.lc.ReportStartOnce(context.Background())
	}
	onStopped = func() {
		h.lc.MarkStopped()
	}
	return onStarted, onStopped
}

// ReportCrash sends a Crash Guard report tagged for Fyne.
func (h *Helper) ReportCrash(ctx context.Context, errType, message, location string) error {
	err := h.lc.Client.ReportCrash(ctx, thoon.CrashReport{
		ErrorType: errType,
		Message:   message,
		Signature: "fyne:" + location,
	})
	if err != nil {
		h.lc.RecordError(err)
	}
	return err
}

// CheckAndPrompt checks for updates and builds an UpdatePrompt when a newer
// release is available or a manual update is required.
func (h *Helper) CheckAndPrompt(ctx context.Context) (*UpdatePrompt, error) {
	res, err := h.lc.Client.CheckUpdate(ctx)
	if err != nil {
		h.lc.RecordError(err)
		return nil, err
	}
	h.lc.ClearError()
	if res.Status == thoon.StatusCurrent {
		h.mu.Lock()
		h.prompt = nil
		h.mu.Unlock()
		return nil, nil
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

// LastError returns the most recent telemetry or update check error, if any.
func (h *Helper) LastError() error {
	return h.lc.LastError()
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
	case thoon.StatusAvailable:
		version := ""
		notes := ""
		if res.Release != nil {
			version = res.Release.Version
			if res.Release.Notes != nil {
				notes = *res.Release.Notes
			}
		}
		dlURL := ""
		if res.Asset != nil {
			dlURL = res.Asset.URL
		}
		return &UpdatePrompt{
			Title:       fmt.Sprintf("%s %s is available", appName, version),
			Message:     fmt.Sprintf("A new version (%s) of %s is ready to install.", version, appName),
			Version:     version,
			Notes:       notes,
			DownloadURL: dlURL,
			Mandatory:   false,
		}
	case thoon.StatusManualUpdateRequired:
		notes := ""
		if res.ManualUpdate != nil && res.ManualUpdate.Notes != nil {
			notes = *res.ManualUpdate.Notes
		}
		return &UpdatePrompt{
			Title:     fmt.Sprintf("Update required for %s", appName),
			Message:   fmt.Sprintf("Please download the latest version of %s manually to continue.", appName),
			Notes:     notes,
			Mandatory: true,
		}
	default:
		return nil
	}
}
