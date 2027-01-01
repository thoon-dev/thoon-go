// Package selfupdate provides thin helpers for creativeprojects/go-selfupdate
// backed by the zero-dependency Thoon Go SDK.
// It uses only the Go standard library and imports nothing from go-selfupdate.
package selfupdate

import (
	"context"
	"fmt"

	thoon "github.com/thoon-dev/thoon-go"
)

// GitHubReleasesURL returns the Thoon GitHub Releases-compatible JSON feed URL
// (`/github-releases.json`) by delegating to thoon.Client.
func GitHubReleasesURL(opts thoon.Options) (string, error) {
	if opts.CurrentVersion == "" {
		opts.CurrentVersion = "0.0.0"
	}
	client, err := thoon.NewClient(opts)
	if err != nil {
		return "", err
	}
	return client.GitHubReleasesURL(), nil
}

// CheckAndReport checks for updates via client and reports boot-ok on success.
// Transient update check failures are returned without reporting a crash.
// If onError is non-nil, a boot-ok reporting error is forwarded to it instead of being dropped.
func CheckAndReport(ctx context.Context, client *thoon.Client, onError func(error)) (*thoon.UpdateResult, error) {
	if client == nil {
		return nil, fmt.Errorf("thoon/selfupdate: client is required")
	}
	res, err := client.CheckUpdate(ctx)
	if err != nil {
		return nil, err
	}
	if err := client.ReportStart(ctx); err != nil && onError != nil {
		onError(err)
	}
	return res, nil
}
