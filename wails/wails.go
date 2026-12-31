// Package wails provides Wails v2/v3 lifecycle hooks (OnStartup / OnShutdown),
// Crash Guard reporting, and update check wrappers for Thoon.
// It uses only the Go standard library and imports nothing from Wails.
package wails

import (
	"context"
	"fmt"
	"sync"
	"time"

	thoon "github.com/thoon-dev/thoon-sdk-go"
)

// Config configures a Wails Crash Guard and update check bridge.
type Config struct {
	Client        *thoon.Client
	ReportTimeout time.Duration
	// Optional callback invoked when an update check finds an available update
	// or manual update requirement.
	OnUpdate func(*thoon.UpdateResult)
}

// Bridge connects a Wails v2 or v3 app lifecycle to Thoon.
type Bridge struct {
	client        *thoon.Client
	reportTimeout time.Duration
	onUpdate      func(*thoon.UpdateResult)

	mu        sync.Mutex
	started   bool
	shutDown  bool
	lastCheck *thoon.UpdateResult
	lastErr   error
}

// NewBridge creates a Wails lifecycle bridge around an initialized thoon.Client.
func NewBridge(cfg Config) (*Bridge, error) {
	if cfg.Client == nil {
		return nil, fmt.Errorf("thoon/wails: client is required")
	}
	timeout := cfg.ReportTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &Bridge{
		client:        cfg.Client,
		reportTimeout: timeout,
		onUpdate:      cfg.OnUpdate,
	}, nil
}

// OnStartup matches Wails v2's `OnStartup(ctx context.Context)` hook and can also
// be called from a Wails v3 service startup callback.
// It reports a `boot-ok` telemetry event once per app launch.
func (b *Bridge) OnStartup(ctx context.Context) {
	b.mu.Lock()
	if b.started {
		b.mu.Unlock()
		return
	}
	b.started = true
	b.mu.Unlock()

	rctx, cancel := context.WithTimeout(ctx, b.reportTimeout)
	defer cancel()
	if err := b.client.ReportStart(rctx); err != nil {
		b.mu.Lock()
		b.lastErr = err
		b.mu.Unlock()
	}
}

// OnShutdown matches Wails v2's `OnShutdown(ctx context.Context)` hook and records
// that the application exited cleanly.
func (b *Bridge) OnShutdown(ctx context.Context) {
	_ = ctx
	b.mu.Lock()
	b.shutDown = true
	b.mu.Unlock()
}

// RecoverCrash recovers any panic in a Wails bound method or startup goroutine
// and forwards it to Crash Guard. Usage: `defer bridge.RecoverCrash(ctx, "startup")`.
func (b *Bridge) RecoverCrash(ctx context.Context, location string) {
	r := recover()
	if r == nil {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, b.reportTimeout)
	defer cancel()
	_ = b.client.ReportCrash(rctx, thoon.CrashReport{
		ErrorType: "wails_panic",
		Message:   fmt.Sprint(r),
		Signature: "wails:" + location,
	})
}

// CheckForUpdates runs an update check, caches the latest result, and invokes
// Config.OnUpdate when an update is available or manual update is required.
func (b *Bridge) CheckForUpdates(ctx context.Context) (*thoon.UpdateResult, error) {
	res, err := b.client.CheckUpdate(ctx)
	b.mu.Lock()
	if err != nil {
		b.lastErr = err
		b.mu.Unlock()
		return nil, err
	}
	b.lastCheck = res
	b.lastErr = nil
	cb := b.onUpdate
	b.mu.Unlock()

	if cb != nil && (res.Status == "available" || res.Status == "manual_update_required") {
		cb(res)
	}
	return res, nil
}

// LastCheck returns the most recent successful update check result, if any.
func (b *Bridge) LastCheck() *thoon.UpdateResult {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.lastCheck
}

// LastError returns the most recent telemetry or update check error, if any.
func (b *Bridge) LastError() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.lastErr
}

// IsStarted reports whether OnStartup has run.
func (b *Bridge) IsStarted() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.started
}

// IsShutDown reports whether OnShutdown has run.
func (b *Bridge) IsShutDown() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.shutDown
}
