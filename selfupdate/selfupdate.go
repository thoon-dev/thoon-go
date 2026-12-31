// Package selfupdate provides thin helpers for creativeprojects/go-selfupdate
// backed by the zero-dependency Thoon Go SDK.
// It uses only the Go standard library and imports nothing from go-selfupdate.
package selfupdate

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	thoon "github.com/thoon-dev/thoon-sdk-go"
)

// GitHubReleasesURL returns the Thoon GitHub Releases-compatible JSON feed URL
// (`/github-releases.json`). For `creativeprojects/go-selfupdate`, point
// `EnterpriseBaseURL` at your project or channel base URL so it resolves
// `/repos/{owner}/{repo}/releases`.
func GitHubReleasesURL(opts thoon.Options) string {
	ch := strings.TrimSpace(opts.Channel)
	if ch == "" {
		ch = "stable"
	}
	if strings.TrimSpace(opts.FeedBaseURL) != "" {
		return fmt.Sprintf("%s/ch/%s/github-releases.json", strings.TrimRight(opts.FeedBaseURL, "/"), url.PathEscape(ch))
	}
	base := strings.TrimSpace(opts.BaseURL)
	if base == "" {
		base = thoon.DefaultBaseURL
	}
	return fmt.Sprintf(
		"%s/u/%s/%s/ch/%s/github-releases.json",
		strings.TrimRight(base, "/"),
		url.PathEscape(opts.Org),
		url.PathEscape(opts.Project),
		url.PathEscape(ch),
	)
}

// CheckAndReport checks for updates via client and reports boot-ok on success.
// Transient update check failures are returned to the caller without reporting a crash.
func CheckAndReport(ctx context.Context, client *thoon.Client) (*thoon.UpdateResult, error) {
	if client == nil {
		return nil, fmt.Errorf("thoon/selfupdate: client is required")
	}
	res, err := client.CheckUpdate(ctx)
	if err != nil {
		return nil, err
	}
	_ = client.ReportStart(ctx)
	return res, nil
}
