// Package wails provides Wails v2/v3 lifecycle hooks (OnStartup / OnShutdown),
// Crash Guard reporting, and update check wrappers for Thoon.
// It uses only the Go standard library and imports nothing from Wails.
package wails

import (
	"context"
	"fmt"
	"runtime/debug"
	"sync"
	"time"

	thoon "github.com/thoon-dev/thoon-go"
)

// Config configures a Wails Crash Guard and update check bridge.
type Config struct {
	Client        *thoon.Client
	ReportTimeout time.Duration
	// Optional callback invoked when an update check finds an available update
	// or manual update requirement.
	OnUpdate func(*thoon.UpdateResult)
	// Optional callback invoked when telemetry or update check errors occur.
	OnError func(error)
}

// Bridge connects a Wails v2 or v3 app lifecycle to Thoon.
type Bridge struct {
	lc       *thoon.Lifecycle
	onUpdate func(*thoon.UpdateResult)

	mu        sync.Mutex
	lastCheck *thoon.UpdateResult
}

// NewBridge creates a Wails lifecycle bridge around an initialized thoon.Client.
func NewBridge(cfg Config) (*Bridge, error) {
	lc, err := thoon.NewLifecycle(cfg.Client, cfg.ReportTimeout, cfg.OnError)
	if err != nil {
		return nil, fmt.Errorf("thoon/wails: %w", err)
	}
	return &Bridge{
		lc:       lc,
		onUpdate: cfg.OnUpdate,
	}, nil
}

// OnStartup matches Wails v2's `OnStartup(ctx context.Context)` hook and can also
// be called from a Wails v3 service startup callback.
func (b *Bridge) OnStartup(ctx context.Context) {
	b.lc.ReportStartOnce(ctx)
}

// OnShutdown matches Wails v2's `OnShutdown(ctx context.Context)` hook.
func (b *Bridge) OnShutdown(ctx context.Context) {
	_ = ctx
	b.lc.MarkStopped()
}

// RecoverCrash recovers any panic in a Wails bound method or startup goroutine
// and forwards it to Crash Guard. Usage: `defer bridge.RecoverCrash(ctx, "startup")`.
func (b *Bridge) RecoverCrash(ctx context.Context, location string) {
	_ = ctx
	r := recover()
	if r == nil {
		return
	}
	rctx, cancel := context.WithTimeout(context.Background(), b.lc.ReportTimeout)
	defer cancel()
	if err := b.lc.Client.ReportCrash(rctx, thoon.CrashReport{
		ErrorType: "wails_panic",
		Message:   fmt.Sprint(r),
		Signature: "wails:" + location,
		Stack:     string(debug.Stack()),
	}); err != nil {
		b.lc.RecordError(err)
	}
}

// CheckForUpdates runs an update check, caches the latest result, and invokes
// Config.OnUpdate when an update is available or manual update is required.
func (b *Bridge) CheckForUpdates(ctx context.Context) (*thoon.UpdateResult, error) {
	res, err := b.lc.Client.CheckUpdate(ctx)
	if err != nil {
		b.lc.RecordError(err)
		return nil, err
	}
	b.mu.Lock()
	if res.Status != thoon.StatusNotModified || b.lastCheck == nil {
		b.lastCheck = res
	}
	cb := b.onUpdate
	b.mu.Unlock()
	b.lc.ClearError()

	if cb != nil && (res.Status == thoon.StatusAvailable || res.Status == thoon.StatusManualUpdateRequired) {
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
	return b.lc.LastError()
}

// IsStarted reports whether OnStartup has run.
func (b *Bridge) IsStarted() bool {
	return b.lc.IsStarted()
}

// IsShutDown reports whether OnShutdown has run.
func (b *Bridge) IsShutDown() bool {
	return b.lc.IsStopped()
}
