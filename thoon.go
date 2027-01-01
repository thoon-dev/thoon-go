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
	"unicode/utf8"
)

const (
	DefaultBaseURL          = "https://api.thoon.dev"
	DefaultMetadataTimeout  = 10 * time.Second
	DefaultTelemetryTimeout = 5 * time.Second
	MaxRedirects            = 5
	MaxJSONBytes            = 1 << 20

	maxETagEntries         = 64
	maxCrashMessageBytes   = 2 << 10
	maxCrashStackBytes     = 16 << 10
	maxCrashSignatureBytes = 256
	maxCrashErrorTypeBytes = 128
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
	ErrResponseTooLarge = errors.New("thoon: response exceeds maximum JSON size")
)

type HTTPStatusError struct {
	Status     int
	Body       string
	RetryAfter time.Duration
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

type etagEntry struct {
	etag    string
	release *Release
}

type Client struct {
	opts         Options
	http         *http.Client
	downloadHTTP *http.Client
	mu           sync.Mutex
	etagCache    map[string]etagEntry
	etagOrder    []string
	telemetryOff bool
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
	if len(via) > MaxRedirects {
		return ErrTooManyRedirects
	}
	if !isTrustedURL(req.URL) {
		return fmt.Errorf("%w: untrusted redirect target", ErrRedirectBlocked)
	}
	if len(via) > 0 {
		origScheme, origHost, origPort := urlOrigin(via[0].URL)
		prevScheme, _, _ := urlOrigin(via[len(via)-1].URL)
		nextScheme, nextHost, nextPort := urlOrigin(req.URL)
		if (prevScheme == "https" || origScheme == "https") && nextScheme == "http" {
			return fmt.Errorf("%w: HTTPS to HTTP downgrade refused", ErrRedirectBlocked)
		}
		sameOrigin := origScheme == nextScheme && origHost == nextHost && origPort == nextPort
		if sameOrigin {
			for _, hop := range via[1:] {
				hs, hh, hp := urlOrigin(hop.URL)
				if hs != origScheme || hh != origHost || hp != origPort {
					sameOrigin = false
					break
				}
			}
		}
		if !sameOrigin {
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

func isTrustedURL(u *url.URL) bool {
	if u == nil || u.Host == "" || u.User != nil {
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

func IsTrustedURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	return isTrustedURL(u)
}

func parseRetryAfter(raw string, now time.Time) time.Duration {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0
	}
	if secs, err := strconv.ParseInt(s, 10, 64); err == nil {
		if secs <= 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(s); err == nil {
		d := t.Sub(now)
		if d <= 0 {
			return 0
		}
		return d
	}
	return 0
}

func httpStatusError(res *http.Response, body []byte) *HTTPStatusError {
	var retryAfter time.Duration
	if res.StatusCode == http.StatusTooManyRequests || res.StatusCode == http.StatusServiceUnavailable {
		retryAfter = parseRetryAfter(res.Header.Get("Retry-After"), time.Now())
	}
	return &HTTPStatusError{
		Status:     res.StatusCode,
		Body:       string(body),
		RetryAfter: retryAfter,
	}
}

func readLimitedJSON(r io.Reader, dst any) error {
	data, err := io.ReadAll(io.LimitReader(r, MaxJSONBytes+1))
	if err != nil {
		return err
	}
	if len(data) > MaxJSONBytes {
		return ErrResponseTooLarge
	}
	return json.Unmarshal(data, dst)
}

func cloneRelease(r *Release) *Release {
	if r == nil {
		return nil
	}
	cp := *r
	if r.Notes != nil {
		n := *r.Notes
		cp.Notes = &n
	}
	if r.Assets != nil {
		cp.Assets = append([]Asset(nil), r.Assets...)
	}
	return &cp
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

func firstTokenHeader(h http.Header, name string) string {
	for _, raw := range h.Values(name) {
		for _, part := range strings.Split(raw, ",") {
			if tok := strings.TrimSpace(part); tok != "" {
				return tok
			}
		}
	}
	return ""
}

func readSkew(h http.Header) *Skew {
	minV := firstTokenHeader(h, "X-Thoon-Min-Version")
	status := firstTokenHeader(h, "X-Thoon-Skew-Status")
	offeredRaw := firstTokenHeader(h, "X-Thoon-Offered")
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

func (c *Client) getETag(key string) (etagEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.etagCache == nil {
		return etagEntry{}, false
	}
	entry, ok := c.etagCache[key]
	if !ok {
		return etagEntry{}, false
	}
	if entry.release != nil {
		entry.release = cloneRelease(entry.release)
	}
	return entry, true
}

func (c *Client) setETag(key, etag string, rel *Release) {
	etag = strings.TrimSpace(etag)
	if etag == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.etagCache == nil {
		c.etagCache = make(map[string]etagEntry, 8)
	}
	if _, exists := c.etagCache[key]; !exists {
		if len(c.etagOrder) >= maxETagEntries {
			oldest := c.etagOrder[0]
			c.etagOrder = c.etagOrder[1:]
			delete(c.etagCache, oldest)
		}
		c.etagOrder = append(c.etagOrder, key)
	}
	c.etagCache[key] = etagEntry{
		etag:    etag,
		release: cloneRelease(rel),
	}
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

	reqURL := c.feedBase("") + "/generic.json?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	c.setHeaders(req, true)
	req.Header.Set("X-Thoon-Client-Version", c.opts.CurrentVersion)

	etag := strings.TrimSpace(opts.IfNoneMatch)
	if etag == "" {
		if cached, ok := c.getETag(reqURL); ok {
			etag = cached.etag
		}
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
	respETag := strings.TrimSpace(res.Header.Get("ETag"))

	switch res.StatusCode {
	case http.StatusNoContent:
		return &UpdateResult{Status: StatusCurrent, Skew: skew}, nil
	case http.StatusNotModified:
		if respETag == "" {
			respETag = etag
		}
		var cachedRel *Release
		var cachedAsset *Asset
		if cached, ok := c.getETag(reqURL); ok && cached.etag == respETag && cached.release != nil {
			cachedRel = cached.release
			cachedAsset = selectAsset(cachedRel.Assets, c.opts.Platform, c.opts.Arch, opts.Component, opts.Variant)
		}
		return &UpdateResult{
			Status:  StatusNotModified,
			Release: cachedRel,
			Asset:   cachedAsset,
			ETag:    respETag,
			Skew:    skew,
		}, nil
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
		if err := readLimitedJSON(res.Body, &rel); err != nil {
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
			c.setETag(reqURL, respETag, &rel)
		}
		asset := selectAsset(rel.Assets, c.opts.Platform, c.opts.Arch, opts.Component, opts.Variant)
		return &UpdateResult{
			Status:  StatusAvailable,
			Release: &rel,
			Asset:   asset,
			ETag:    respETag,
			Skew:    skew,
		}, nil
	default:
		b, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		return nil, httpStatusError(res, b)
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
		return httpStatusError(res, b)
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
	_, _, err := c.postReport(ctx, "boot-ok", payload)
	return err
}

func (c *Client) ReportCrash(ctx context.Context, report CrashReport) error {
	c.mu.Lock()
	off := c.telemetryOff
	c.mu.Unlock()
	if off {
		return nil
	}
	errType := sanitizeCrashField(strings.TrimSpace(report.ErrorType), maxCrashErrorTypeBytes)
	message := sanitizeCrashField(report.Message, maxCrashMessageBytes)
	signature := sanitizeCrashField(report.Signature, maxCrashSignatureBytes)
	stack := sanitizeCrashField(report.Stack, maxCrashStackBytes)

	payload := map[string]string{
		"version":   c.opts.CurrentVersion,
		"channel":   c.opts.Channel,
		"platform":  c.opts.Platform,
		"arch":      c.opts.Arch,
		"errorType": errType,
		"message":   message,
	}
	if signature != "" {
		payload["signature"] = signature
	}
	if stack != "" {
		payload["stack"] = stack
	}
	if report.Format != "" {
		payload["format"] = report.Format
	}
	_, _, err := c.postReport(ctx, "", payload)
	return err
}

func isZeroTelemetryResponse(status int, body []byte) bool {
	if status == http.StatusNoContent {
		return true
	}
	if status == http.StatusAccepted && len(body) > 0 {
		var resp struct {
			Accepted *bool  `json:"accepted"`
			Reason   string `json:"reason"`
		}
		if json.Unmarshal(body, &resp) == nil && resp.Accepted != nil && !*resp.Accepted && resp.Reason == "zero_telemetry" {
			return true
		}
	}
	return false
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
		return res.StatusCode, respBody, httpStatusError(res, respBody)
	}
	if isZeroTelemetryResponse(res.StatusCode, respBody) {
		c.mu.Lock()
		c.telemetryOff = true
		c.mu.Unlock()
	}
	return res.StatusCode, respBody, nil
}

func sanitizeCrashField(s string, maxBytes int) string {
	if s == "" || maxBytes <= 0 {
		return ""
	}
	preCap := maxBytes*2 + 4096
	if len(s) > preCap {
		s = truncateUTF8(s, preCap)
	}
	return truncateUTF8(scrubPII(s), maxBytes)
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isIdentChar(b byte) bool {
	return isASCIIAlpha(b) || isASCIIDigit(b) || b == '_'
}

func isPathUserStop(b byte) bool {
	switch b {
	case '/', '\\', ' ', '\t', '\n', '\r', '"', '\'', ')', ']', '}', ',', ';', ':':
		return true
	default:
		return false
	}
}

func isTokenStop(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', '"', '\'', ',', ';', ')', ']', '}':
		return true
	default:
		return false
	}
}

func isEmailLocalChar(b byte) bool {
	return isASCIIAlpha(b) || isASCIIDigit(b) || b == '.' || b == '_' || b == '%' || b == '+' || b == '-'
}

func isEmailDomainChar(b byte) bool {
	return isASCIIAlpha(b) || isASCIIDigit(b) || b == '.' || b == '-'
}

func hasValidEmailTLD(domain string) bool {
	dot := strings.LastIndexByte(domain, '.')
	if dot <= 0 || dot >= len(domain)-2 {
		return false
	}
	tld := domain[dot+1:]
	for i := 0; i < len(tld); i++ {
		if !isASCIIAlpha(tld[i]) {
			return false
		}
	}
	return true
}

func scrubPII(s string) string {
	if s == "" {
		return ""
	}
	s = scrubHomePaths(s)
	s = scrubBearerTokens(s)
	s = scrubEmails(s)
	return s
}

func scrubHomePaths(s string) string {
	var b strings.Builder
	n := len(s)
	i := 0
	for i < n {
		// Match /Users/<name> or /home/<name>
		if s[i] == '/' {
			prefixLen := 0
			if strings.HasPrefix(s[i:], "/Users/") {
				prefixLen = len("/Users/")
			} else if strings.HasPrefix(s[i:], "/home/") {
				prefixLen = len("/home/")
			}
			if prefixLen > 0 {
				uStart := i + prefixLen
				uEnd := uStart
				for uEnd < n && !isPathUserStop(s[uEnd]) {
					uEnd++
				}
				if uEnd > uStart {
					if b.Len() == 0 {
						b.Grow(n)
						b.WriteString(s[:i])
					}
					b.WriteString(s[i:uStart])
					b.WriteString("<redacted>")
					i = uEnd
					continue
				}
			}
		}
		// Match <drive>:\Users\<name> or <drive>:/Users/<name> (case-insensitive)
		if i+9 <= n && isASCIIAlpha(s[i]) && s[i+1] == ':' && (s[i+2] == '\\' || s[i+2] == '/') &&
			strings.EqualFold(s[i+3:i+8], "users") && (s[i+8] == '\\' || s[i+8] == '/') {
			uStart := i + 9
			uEnd := uStart
			for uEnd < n && !isPathUserStop(s[uEnd]) {
				uEnd++
			}
			if uEnd > uStart {
				if b.Len() == 0 {
					b.Grow(n)
					b.WriteString(s[:i])
				}
				b.WriteString(s[i:uStart])
				b.WriteString("<redacted>")
				i = uEnd
				continue
			}
		}
		if b.Len() > 0 {
			b.WriteByte(s[i])
		}
		i++
	}
	if b.Len() == 0 {
		return s
	}
	return b.String()
}

func scrubBearerTokens(s string) string {
	var b strings.Builder
	n := len(s)
	i := 0
	for i < n {
		if i+7 <= n && (i == 0 || !isIdentChar(s[i-1])) &&
			strings.EqualFold(s[i:i+6], "bearer") && (s[i+6] == ' ' || s[i+6] == '\t') {
			tStart := i + 6
			for tStart < n && (s[tStart] == ' ' || s[tStart] == '\t') {
				tStart++
			}
			tEnd := tStart
			for tEnd < n && !isTokenStop(s[tEnd]) {
				tEnd++
			}
			if tEnd > tStart {
				if b.Len() == 0 {
					b.Grow(n)
					b.WriteString(s[:i])
				}
				b.WriteString("Bearer <redacted>")
				i = tEnd
				continue
			}
		}
		if b.Len() > 0 {
			b.WriteByte(s[i])
		}
		i++
	}
	if b.Len() == 0 {
		return s
	}
	return b.String()
}

func scrubEmails(s string) string {
	if strings.IndexByte(s, '@') < 0 {
		return s
	}
	var b strings.Builder
	n := len(s)
	lastWritten := 0
	i := 0
	for i < n {
		if s[i] == '@' {
			localStart := i
			for localStart > lastWritten && isEmailLocalChar(s[localStart-1]) {
				localStart--
			}
			for localStart < i && s[localStart] == '.' {
				localStart++
			}
			domEnd := i + 1
			for domEnd < n && isEmailDomainChar(s[domEnd]) {
				domEnd++
			}
			for domEnd > i+1 && (s[domEnd-1] == '.' || s[domEnd-1] == '-') {
				domEnd--
			}
			if localStart < i && domEnd > i+1 && hasValidEmailTLD(s[i+1:domEnd]) {
				if b.Len() == 0 {
					b.Grow(n)
				}
				b.WriteString(s[lastWritten:localStart])
				b.WriteString("<redacted-email>")
				lastWritten = domEnd
				i = domEnd
				continue
			}
		}
		i++
	}
	if lastWritten == 0 {
		return s
	}
	b.WriteString(s[lastWritten:])
	return b.String()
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
		if cached, ok := c.getETag(target); ok {
			etag = cached.etag
		}
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer drainAndClose(res.Body)

	respETag := strings.TrimSpace(res.Header.Get("ETag"))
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
		return nil, httpStatusError(res, b)
	}
	var page ChangelogPage
	if err := readLimitedJSON(res.Body, &page); err != nil {
		return nil, err
	}
	for i := range page.Releases {
		if page.Releases[i].URL != nil && !IsTrustedURL(*page.Releases[i].URL) {
			page.Releases[i].URL = nil
		}
	}
	if respETag != "" {
		c.setETag(target, respETag, nil)
	}
	page.ETag = respETag
	return &page, nil
}

func SelectAsset(assets []Asset, platform, arch string) *Asset {
	return selectAsset(assets, platform, arch, "", "")
}

func selectAsset(assets []Asset, platform, arch, component, variant string) *Asset {
	targetPlatform := NormalizePlatform(platform)
	targetArch := NormalizeArch(arch)
	targetComponent := strings.TrimSpace(component)
	targetVariant := strings.TrimSpace(variant)

	match := func(a *Asset, comp, varFilter, archFilter string) bool {
		if a.Kind != "full" {
			return false
		}
		if comp != "" && !strings.EqualFold(a.Component, comp) {
			return false
		}
		if varFilter != "" && !strings.EqualFold(a.Variant, varFilter) {
			return false
		}
		ap := NormalizePlatform(a.Platform)
		if ap != targetPlatform && ap != "any" {
			return false
		}
		return NormalizeArch(a.Arch) == archFilter
	}

	pick := func(comp, varFilter string) *Asset {
		for i := range assets {
			if match(&assets[i], comp, varFilter, targetArch) {
				return &assets[i]
			}
		}
		for i := range assets {
			if match(&assets[i], comp, varFilter, "universal") {
				return &assets[i]
			}
		}
		return nil
	}

	if targetComponent != "" {
		return pick(targetComponent, targetVariant)
	}
	if a := pick("main", targetVariant); a != nil {
		return a
	}
	return pick("cli", targetVariant)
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
