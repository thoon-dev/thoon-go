// Package thoon is a minimal zero-dependency Go SDK for Thoon updates, changelogs, and Crash Guard.
// Works for Go CLIs, Wails, Fyne, Gio, and Bubble Tea apps.
package thoon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultBaseURL          = "https://api.thoon.dev"
	DefaultMetadataTimeout  = 10 * time.Second
	DefaultTelemetryTimeout = 5 * time.Second
	MaxRedirects            = 5
	MaxJSONBytes            = 1 << 20
)

type UpdateStatus string

const (
	StatusAvailable            UpdateStatus = "available"
	StatusCurrent              UpdateStatus = "current"
	StatusNotModified          UpdateStatus = "not_modified"
	StatusManualUpdateRequired UpdateStatus = "manual_update_required"
)

var (
	ErrMissingChecksum  = errors.New("thoon: asset is missing a valid 64-character sha256 checksum")
	ErrUntrustedURL     = errors.New("thoon: untrusted URL")
	ErrTooManyRedirects = errors.New("thoon: exceeded maximum redirect limit")
	ErrRedirectBlocked  = errors.New("thoon: redirect blocked")
)

type HTTPStatusError struct {
	Status int
	Body   string
}

func (e *HTTPStatusError) Error() string {
	if e.Body != "" {
		return fmt.Sprintf("thoon: http %d: %s", e.Status, e.Body)
	}
	return fmt.Sprintf("thoon: http %d", e.Status)
}

type ChecksumMismatchError struct {
	Expected string
	Actual   string
}

func (e *ChecksumMismatchError) Error() string {
	return fmt.Sprintf("thoon: sha256 mismatch: expected %s, got %s", e.Expected, e.Actual)
}

type Options struct {
	Org            string
	Project        string
	Channel        string
	CurrentVersion string
	Platform       string
	Arch           string
	DeviceID       string
	LicenseKey     string
	BaseURL        string
	FeedBaseURL    string
	HTTPClient     *http.Client
	DownloadClient *http.Client
}

type FeedURLs struct {
	Base           string
	Generic        string
	Tauri          string
	Electron       string
	Sparkle        string
	Changelog      string
	GitHubReleases string
}

type Client struct {
	opts           Options
	http           *http.Client
	downloadHTTP   *http.Client
	mu             sync.Mutex
	feedETag       string
	changelogETag  string
	telemetryOff   bool
}

type Asset struct {
	ID        string `json:"id"`
	Platform  string `json:"platform"`
	Arch      string `json:"arch"`
	Kind      string `json:"kind"`
	Variant   string `json:"variant"`
	Component string `json:"component"`
	FileName  string `json:"fileName"`
	SizeBytes int64  `json:"sizeBytes"`
	SHA256    string `json:"sha256"`
	URL       string `json:"url"`
}

type Release struct {
	ReleaseID   string  `json:"releaseId"`
	Version     string  `json:"version"`
	Channel     string  `json:"channel"`
	Notes       *string `json:"notes"`
	PublishedAt string  `json:"publishedAt"`
	Critical    bool    `json:"critical"`
	Assets      []Asset `json:"assets"`
}

type Skew struct {
	MinVersion string
	Status     string
	Offered    *bool
}

type ManualUpdateDetails struct {
	MinimumVersion *string
	LatestVersion  *string
	Notes          *string
}

type UpdateResult struct {
	Status       UpdateStatus
	Release      *Release
	Asset        *Asset
	ETag         string
	Skew         *Skew
	ManualUpdate *ManualUpdateDetails
}

type CheckUpdateOptions struct {
	IfNoneMatch string
	Variant     string
	Component   string
	OSVersion   string
}

type ReportStartOptions struct {
	Campaign            string
	RollbackFromVersion string
	RebootReason        string
}

type CrashReport struct {
	ErrorType string `json:"errorType"`
	Message   string `json:"message"`
	Signature string `json:"signature,omitempty"`
	Stack     string `json:"stack,omitempty"`
	Format    string `json:"format,omitempty"`
}

type ChangelogOptions struct {
	Since       string
	Limit       int
	Cursor      string
	IfNoneMatch string
}

type ChangelogEntry struct {
	ID          string  `json:"id"`
	Version     string  `json:"version"`
	Channel     string  `json:"channel"`
	Notes       *string `json:"notes"`
	PublishedAt string  `json:"publishedAt"`
	Critical    bool    `json:"critical"`
	URL         *string `json:"url,omitempty"`
}

type ChangelogPage struct {
	Project     string           `json:"project"`
	Channel     string           `json:"channel"`
	Releases    []ChangelogEntry `json:"releases"`
	NextCursor  *string          `json:"nextCursor"`
	ETag        string           `json:"-"`
	NotModified bool             `json:"-"`
}

func defaultDownloadTransport() *http.Transport {
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          16,
	}
}

func urlOrigin(u *url.URL) (scheme, host string, port string) {
	scheme = strings.ToLower(u.Scheme)
	host = strings.ToLower(u.Hostname())
	port = u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else if scheme == "http" {
			port = "80"
		}
	}
	return scheme, host, port
}

func safeRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= MaxRedirects {
		return ErrTooManyRedirects
	}
	nextScheme := strings.ToLower(req.URL.Scheme)
	if nextScheme != "http" && nextScheme != "https" {
		return fmt.Errorf("%w: disallowed scheme %q", ErrRedirectBlocked, nextScheme)
	}
	if len(via) > 0 {
		prev := via[len(via)-1]
		ps, ph, pp := urlOrigin(prev.URL)
		ns, nh, np := urlOrigin(req.URL)
		if ps == "https" && ns == "http" {
			return fmt.Errorf("%w: HTTPS to HTTP downgrade refused", ErrRedirectBlocked)
		}
		if ps != ns || ph != nh || pp != np {
			req.Header.Del("Authorization")
			req.Header.Del("X-License-Key")
			req.Header.Del("X-Device-Id")
			req.Header.Del("Cookie")
		}
	}
	return nil
}

func drainAndClose(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 4096))
	_ = body.Close()
}

func IsTrustedURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return true
	case "http":
		h := strings.ToLower(u.Hostname())
		return h == "localhost" || h == "127.0.0.1" || h == "::1"
	default:
		return false
	}
}

func normalizeSHA256(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if len(s) >= 7 && strings.EqualFold(s[:7], "sha256:") {
		s = s[7:]
	}
	if len(s) != 64 {
		return "", ErrMissingChecksum
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return "", ErrMissingChecksum
		}
	}
	return strings.ToLower(s), nil
}

func NormalizePlatform(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "macos", "osx", "mac", "darwin":
		return "darwin"
	case "win32", "win64", "win", "windows":
		return "windows"
	case "linux":
		return "linux"
	case "ios":
		return "ios"
	case "android":
		return "android"
	default:
		return strings.ToLower(strings.TrimSpace(p))
	}
}

func NormalizeArch(a string) string {
	switch strings.ToLower(strings.TrimSpace(a)) {
	case "arm64", "arm64e", "aarch64":
		return "aarch64"
	case "amd64", "x64", "x86-64", "x86_64":
		return "x86_64"
	case "ia32", "i386", "i686", "386", "x86":
		return "x86"
	case "arm", "armv7l", "armv7":
		return "armv7"
	case "universal":
		return "universal"
	default:
		return strings.ToLower(strings.TrimSpace(a))
	}
}

func NewClient(opts Options) (*Client, error) {
	opts.Org = strings.TrimSpace(opts.Org)
	opts.Project = strings.TrimSpace(opts.Project)
	opts.CurrentVersion = strings.TrimSpace(opts.CurrentVersion)
	if opts.Org == "" || opts.Project == "" {
		return nil, errors.New("thoon: org and project are required")
	}
	if opts.CurrentVersion == "" {
		return nil, errors.New("thoon: current version is required")
	}
	opts.Channel = strings.TrimSpace(opts.Channel)
	if opts.Channel == "" {
		opts.Channel = "stable"
	}
	opts.BaseURL = strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if opts.BaseURL == "" {
		opts.BaseURL = DefaultBaseURL
	}
	if !IsTrustedURL(opts.BaseURL) {
		return nil, fmt.Errorf("%w: %s", ErrUntrustedURL, opts.BaseURL)
	}
	opts.FeedBaseURL = strings.TrimRight(strings.TrimSpace(opts.FeedBaseURL), "/")
	if opts.FeedBaseURL != "" && !IsTrustedURL(opts.FeedBaseURL) {
		return nil, fmt.Errorf("%w: %s", ErrUntrustedURL, opts.FeedBaseURL)
	}

	if strings.TrimSpace(opts.Platform) == "" {
		opts.Platform = NormalizePlatform(runtime.GOOS)
	} else {
		opts.Platform = NormalizePlatform(opts.Platform)
	}
	if strings.TrimSpace(opts.Arch) == "" {
		opts.Arch = NormalizeArch(runtime.GOARCH)
	} else {
		opts.Arch = NormalizeArch(opts.Arch)
	}

	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{
			Timeout:       DefaultMetadataTimeout,
			CheckRedirect: safeRedirect,
		}
	}
	dc := opts.DownloadClient
	if dc == nil {
		if opts.HTTPClient != nil {
			dc = opts.HTTPClient
		} else {
			dc = &http.Client{
				Transport:     defaultDownloadTransport(),
				CheckRedirect: safeRedirect,
			}
		}
	}
	return &Client{opts: opts, http: hc, downloadHTTP: dc}, nil
}

func (c *Client) feedBase(channel string) string {
	ch := strings.TrimSpace(channel)
	if ch == "" {
		ch = c.opts.Channel
	}
	if c.opts.FeedBaseURL != "" {
		return fmt.Sprintf("%s/ch/%s", c.opts.FeedBaseURL, url.PathEscape(ch))
	}
	return fmt.Sprintf("%s/u/%s/%s/ch/%s", c.opts.BaseURL, url.PathEscape(c.opts.Org), url.PathEscape(c.opts.Project), url.PathEscape(ch))
}

// URLs returns all standard Thoon feed URLs for the given channel (or the client's default channel).
func (c *Client) URLs(channel string) FeedURLs {
	base := c.feedBase(channel)
	return FeedURLs{
		Base:           base,
		Generic:        base + "/generic.json",
		Tauri:          base + "/latest.json",
		Electron:       base + "/electron",
		Sparkle:        base + "/appcast.xml",
		Changelog:      base + "/changelog.json",
		GitHubReleases: base + "/github-releases.json",
	}
}

// GitHubReleasesURL returns the Thoon GitHub Releases-compatible JSON feed URL.
func (c *Client) GitHubReleasesURL() string {
	return c.URLs("").GitHubReleases
}

func (c *Client) setHeaders(req *http.Request, includeLicense bool) {
	if c.opts.DeviceID != "" {
		req.Header.Set("X-Device-Id", c.opts.DeviceID)
	}
	if includeLicense && c.opts.LicenseKey != "" {
		req.Header.Set("X-License-Key", c.opts.LicenseKey)
	}
}

func readSkew(h http.Header) *Skew {
	minV := h.Get("X-Thoon-Min-Version")
	status := h.Get("X-Thoon-Skew-Status")
	offeredRaw := strings.TrimSpace(h.Get("X-Thoon-Offered"))
	var offered *bool
	if offeredRaw == "1" || offeredRaw == "0" {
		b := offeredRaw == "1"
		offered = &b
	}
	if minV == "" && status == "" && offered == nil {
		return nil
	}
	return &Skew{MinVersion: minV, Status: status, Offered: offered}
}

func (c *Client) CheckUpdate(ctx context.Context) (*UpdateResult, error) {
	return c.CheckUpdateWith(ctx, CheckUpdateOptions{})
}

func (c *Client) CheckUpdateWith(ctx context.Context, opts CheckUpdateOptions) (*UpdateResult, error) {
	q := url.Values{}
	q.Set("platform", c.opts.Platform)
	q.Set("arch", c.opts.Arch)
	q.Set("currentVersion", c.opts.CurrentVersion)
	if v := strings.TrimSpace(opts.Variant); v != "" {
		q.Set("variant", v)
	}
	if comp := strings.TrimSpace(opts.Component); comp != "" {
		q.Set("component", comp)
	}
	if osV := strings.TrimSpace(opts.OSVersion); osV != "" {
		q.Set("osVersion", osV)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.feedBase("")+"/generic.json?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	c.setHeaders(req, true)
	req.Header.Set("X-Thoon-Client-Version", c.opts.CurrentVersion)

	etag := strings.TrimSpace(opts.IfNoneMatch)
	if etag == "" {
		c.mu.Lock()
		etag = c.feedETag
		c.mu.Unlock()
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer drainAndClose(res.Body)

	skew := readSkew(res.Header)
	respETag := res.Header.Get("ETag")

	switch res.StatusCode {
	case http.StatusNoContent:
		return &UpdateResult{Status: StatusCurrent, Skew: skew}, nil
	case http.StatusNotModified:
		if respETag == "" {
			respETag = etag
		}
		return &UpdateResult{Status: StatusNotModified, ETag: respETag, Skew: skew}, nil
	case http.StatusUpgradeRequired:
		body, _ := io.ReadAll(io.LimitReader(res.Body, MaxJSONBytes))
		details := parseManualUpdate(body)
		return &UpdateResult{
			Status:       StatusManualUpdateRequired,
			Skew:         skew,
			ManualUpdate: details,
		}, nil
	case http.StatusOK:
		var rel Release
		if err := json.NewDecoder(io.LimitReader(res.Body, MaxJSONBytes)).Decode(&rel); err != nil {
			return nil, err
		}
		filtered := rel.Assets[:0]
		for _, a := range rel.Assets {
			if IsTrustedURL(a.URL) {
				filtered = append(filtered, a)
			}
		}
		rel.Assets = filtered
		if respETag != "" {
			c.mu.Lock()
			c.feedETag = respETag
			c.mu.Unlock()
		}
		asset := SelectAsset(rel.Assets, c.opts.Platform, c.opts.Arch)
		return &UpdateResult{
			Status:  StatusAvailable,
			Release: &rel,
			Asset:   asset,
			ETag:    respETag,
			Skew:    skew,
		}, nil
	default:
		b, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		return nil, &HTTPStatusError{Status: res.StatusCode, Body: string(b)}
	}
}

func parseManualUpdate(body []byte) *ManualUpdateDetails {
	var envelope struct {
		Error struct {
			Details struct {
				MinimumVersion *string `json:"minimumVersion"`
				LatestVersion  *string `json:"latestVersion"`
				Notes          *string `json:"notes"`
			} `json:"details"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil
	}
	d := envelope.Error.Details
	if d.MinimumVersion == nil && d.LatestVersion == nil && d.Notes == nil {
		return nil
	}
	return &ManualUpdateDetails{
		MinimumVersion: d.MinimumVersion,
		LatestVersion:  d.LatestVersion,
		Notes:          d.Notes,
	}
}

// DownloadVerified streams asset.URL into dst while verifying its SHA-256 checksum.
// Callers MUST pass a temporary writer and only promote/rename it after DownloadVerified returns nil.
// For atomic file downloads, prefer DownloadVerifiedToFile.
func (c *Client) DownloadVerified(ctx context.Context, asset *Asset, dst io.Writer) error {
	if asset == nil {
		return errors.New("thoon: asset is required")
	}
	if dst == nil {
		return errors.New("thoon: destination writer is required")
	}
	expected, err := normalizeSHA256(asset.SHA256)
	if err != nil {
		return err
	}
	if !IsTrustedURL(asset.URL) {
		return fmt.Errorf("%w: %s", ErrUntrustedURL, asset.URL)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, asset.URL, nil)
	if err != nil {
		return err
	}
	res, err := c.downloadHTTP.Do(req)
	if err != nil {
		return err
	}
	defer drainAndClose(res.Body)
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		return &HTTPStatusError{Status: res.StatusCode, Body: string(b)}
	}
	hasher := sha256.New()
	if _, err := io.Copy(io.MultiWriter(dst, hasher), res.Body); err != nil {
		return err
	}
	actual := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return &ChecksumMismatchError{Expected: expected, Actual: actual}
	}
	return nil
}

// DownloadVerifiedToFile downloads asset.URL to a temporary file in targetPath's directory,
// verifies its SHA-256 checksum, closes the temp file, and atomically renames it into targetPath.
// The temp file is removed on any error or checksum mismatch.
func (c *Client) DownloadVerifiedToFile(ctx context.Context, asset *Asset, targetPath string) error {
	if asset == nil {
		return errors.New("thoon: asset is required")
	}
	if strings.TrimSpace(targetPath) == "" {
		return errors.New("thoon: targetPath is required")
	}
	if _, err := normalizeSHA256(asset.SHA256); err != nil {
		return err
	}
	if !IsTrustedURL(asset.URL) {
		return fmt.Errorf("%w: %s", ErrUntrustedURL, asset.URL)
	}

	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".thoon-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := c.DownloadVerified(ctx, asset, tmp); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (c *Client) ReportStart(ctx context.Context) error {
	return c.ReportStartWith(ctx, ReportStartOptions{})
}

func (c *Client) ReportStartWith(ctx context.Context, opts ReportStartOptions) error {
	c.mu.Lock()
	off := c.telemetryOff
	c.mu.Unlock()
	if off {
		return nil
	}
	payload := map[string]string{
		"version":  c.opts.CurrentVersion,
		"channel":  c.opts.Channel,
		"platform": c.opts.Platform,
		"arch":     c.opts.Arch,
	}
	if s := strings.TrimSpace(opts.Campaign); s != "" {
		payload["campaign"] = s
	}
	if s := strings.TrimSpace(opts.RollbackFromVersion); s != "" {
		payload["rollbackFromVersion"] = s
	}
	if s := strings.TrimSpace(opts.RebootReason); s != "" {
		payload["rebootReason"] = s
	}
	status, body, err := c.postReport(ctx, "boot-ok", payload)
	if err != nil {
		return err
	}
	if status == http.StatusAccepted && len(body) > 0 {
		var resp struct {
			Accepted *bool  `json:"accepted"`
			Reason   string `json:"reason"`
		}
		if json.Unmarshal(body, &resp) == nil && resp.Accepted != nil && !*resp.Accepted && resp.Reason == "zero_telemetry" {
			c.mu.Lock()
			c.telemetryOff = true
			c.mu.Unlock()
		}
	}
	return nil
}

func (c *Client) ReportCrash(ctx context.Context, report CrashReport) error {
	c.mu.Lock()
	off := c.telemetryOff
	c.mu.Unlock()
	if off {
		return nil
	}
	payload := map[string]string{
		"version":   c.opts.CurrentVersion,
		"channel":   c.opts.Channel,
		"platform":  c.opts.Platform,
		"arch":      c.opts.Arch,
		"errorType": report.ErrorType,
		"message":   report.Message,
	}
	if report.Signature != "" {
		payload["signature"] = report.Signature
	}
	if report.Stack != "" {
		payload["stack"] = report.Stack
	}
	if report.Format != "" {
		payload["format"] = report.Format
	}
	status, _, err := c.postReport(ctx, "", payload)
	if err != nil {
		return err
	}
	if status == http.StatusNoContent {
		c.mu.Lock()
		c.telemetryOff = true
		c.mu.Unlock()
	}
	return nil
}

func (c *Client) postReport(ctx context.Context, suffix string, payload map[string]string) (int, []byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, err
	}
	target := fmt.Sprintf("%s/c/%s?org=%s", c.opts.BaseURL, url.PathEscape(c.opts.Project), url.QueryEscape(c.opts.Org))
	if suffix != "" {
		target = fmt.Sprintf("%s/c/%s/%s?org=%s", c.opts.BaseURL, url.PathEscape(c.opts.Project), suffix, url.QueryEscape(c.opts.Org))
	}
	tctx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		tctx, cancel = context.WithTimeout(ctx, DefaultTelemetryTimeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(tctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	c.setHeaders(req, false)
	res, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer drainAndClose(res.Body)
	respBody, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return res.StatusCode, respBody, &HTTPStatusError{Status: res.StatusCode, Body: string(respBody)}
	}
	return res.StatusCode, respBody, nil
}

func (c *Client) Changelog(ctx context.Context, opts ChangelogOptions) (*ChangelogPage, error) {
	q := url.Values{}
	if s := strings.TrimSpace(opts.Since); s != "" {
		q.Set("since", s)
	}
	if opts.Limit > 0 {
		limit := opts.Limit
		if limit > 100 {
			limit = 100
		}
		q.Set("limit", strconv.Itoa(limit))
	}
	if cur := strings.TrimSpace(opts.Cursor); cur != "" {
		q.Set("cursor", cur)
	}
	target := c.feedBase("") + "/changelog.json"
	if len(q) > 0 {
		target += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	c.setHeaders(req, true)

	etag := strings.TrimSpace(opts.IfNoneMatch)
	if etag == "" {
		c.mu.Lock()
		etag = c.changelogETag
		c.mu.Unlock()
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer drainAndClose(res.Body)

	respETag := res.Header.Get("ETag")
	if res.StatusCode == http.StatusNotModified {
		if respETag == "" {
			respETag = etag
		}
		return &ChangelogPage{
			Project:     c.opts.Project,
			Channel:     c.opts.Channel,
			ETag:        respETag,
			NotModified: true,
		}, nil
	}
	if res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		return nil, &HTTPStatusError{Status: res.StatusCode, Body: string(b)}
	}
	var page ChangelogPage
	if err := json.NewDecoder(io.LimitReader(res.Body, MaxJSONBytes)).Decode(&page); err != nil {
		return nil, err
	}
	for i := range page.Releases {
		if page.Releases[i].URL != nil && !IsTrustedURL(*page.Releases[i].URL) {
			page.Releases[i].URL = nil
		}
	}
	if respETag != "" {
		c.mu.Lock()
		c.changelogETag = respETag
		c.mu.Unlock()
	}
	page.ETag = respETag
	return &page, nil
}

func SelectAsset(assets []Asset, platform, arch string) *Asset {
	targetPlatform := NormalizePlatform(platform)
	targetArch := NormalizeArch(arch)
	pick := func(component string) *Asset {
		for i := range assets {
			a := &assets[i]
			ap := NormalizePlatform(a.Platform)
			if a.Kind == "full" && a.Component == component && (ap == targetPlatform || ap == "any") && NormalizeArch(a.Arch) == targetArch {
				return a
			}
		}
		for i := range assets {
			a := &assets[i]
			ap := NormalizePlatform(a.Platform)
			if a.Kind == "full" && a.Component == component && (ap == targetPlatform || ap == "any") && NormalizeArch(a.Arch) == "universal" {
				return a
			}
		}
		return nil
	}
	if a := pick("main"); a != nil {
		return a
	}
	return pick("cli")
}

// Lifecycle is a shared thread-safe startup/shutdown/error coordinator used by
// desktop framework adapters (wails, fyne) so telemetry errors are never silently dropped.
type Lifecycle struct {
	Client        *Client
	ReportTimeout time.Duration
	OnError       func(error)

	mu       sync.Mutex
	started  bool
	shutDown bool
	lastErr  error
}

// NewLifecycle creates a Lifecycle with a default 5s report timeout.
func NewLifecycle(client *Client, timeout time.Duration, onError func(error)) (*Lifecycle, error) {
	if client == nil {
		return nil, errors.New("thoon: client is required")
	}
	if timeout <= 0 {
		timeout = DefaultTelemetryTimeout
	}
	return &Lifecycle{
		Client:        client,
		ReportTimeout: timeout,
		OnError:       onError,
	}, nil
}

func (l *Lifecycle) RecordError(err error) {
	if err == nil {
		return
	}
	l.mu.Lock()
	l.lastErr = err
	cb := l.OnError
	l.mu.Unlock()
	if cb != nil {
		cb(err)
	}
}

func (l *Lifecycle) ClearError() {
	l.mu.Lock()
	l.lastErr = nil
	l.mu.Unlock()
}

func (l *Lifecycle) LastError() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lastErr
}

// ReportStartOnce sends boot-ok once per lifecycle instance.
func (l *Lifecycle) ReportStartOnce(ctx context.Context) {
	l.mu.Lock()
	if l.started {
		l.mu.Unlock()
		return
	}
	l.started = true
	l.mu.Unlock()

	rctx, cancel := context.WithTimeout(ctx, l.ReportTimeout)
	defer cancel()
	if err := l.Client.ReportStart(rctx); err != nil {
		l.RecordError(err)
	}
}

func (l *Lifecycle) MarkStopped() {
	l.mu.Lock()
	l.shutDown = true
	l.mu.Unlock()
}

func (l *Lifecycle) IsStarted() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.started
}

func (l *Lifecycle) IsStopped() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.shutDown
}
