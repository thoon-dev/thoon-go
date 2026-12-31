// Package thoon is a minimal zero-dependency Go SDK for Thoon updates, changelogs, and Crash Guard.
// Works for Go CLIs, Wails, Fyne, Gio, and Bubble Tea apps.
package thoon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
)

const DefaultBaseURL = "https://api.thoon.dev"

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
}

type Client struct {
	opts Options
	http *http.Client
}

type Asset struct {
	ID        string `json:"id"`
	Platform  string `json:"platform"`
	Arch      string `json:"arch"`
	Kind      string `json:"kind"`
	Component string `json:"component"`
	FileName  string `json:"fileName"`
	SHA256    string `json:"sha256"`
	URL       string `json:"url"`
}

type Release struct {
	Version string  `json:"version"`
	Notes   string  `json:"notes"`
	Assets  []Asset `json:"assets"`
}

type Skew struct {
	MinVersion string
	Status     string
}

type UpdateResult struct {
	Status  string // "available", "current", "manual_update_required"
	Release *Release
	Asset   *Asset
	Skew    *Skew
}

type CrashReport struct {
	ErrorType string `json:"errorType"`
	Message   string `json:"message"`
	Signature string `json:"signature"`
}

type ChangelogEntry struct {
	ID          string `json:"id"`
	Version     string `json:"version"`
	Channel     string `json:"channel"`
	Notes       string `json:"notes"`
	PublishedAt string `json:"publishedAt"`
	Critical    bool   `json:"critical"`
}

type ChangelogPage struct {
	Channel    string           `json:"channel"`
	Releases   []ChangelogEntry `json:"releases"`
	NextCursor *string          `json:"nextCursor"`
}

func NewClient(opts Options) (*Client, error) {
	if strings.TrimSpace(opts.Org) == "" || strings.TrimSpace(opts.Project) == "" {
		return nil, errors.New("thoon: org and project are required")
	}
	opts.Channel = strings.TrimSpace(opts.Channel)
	if opts.Channel == "" {
		opts.Channel = "stable"
	}
	if opts.BaseURL == "" {
		opts.BaseURL = DefaultBaseURL
	}
	opts.BaseURL = strings.TrimRight(opts.BaseURL, "/")
	opts.FeedBaseURL = strings.TrimRight(opts.FeedBaseURL, "/")
	if opts.Platform == "" {
		opts.Platform = runtime.GOOS
	}
	if opts.Arch == "" {
		switch runtime.GOARCH {
		case "amd64":
			opts.Arch = "x86_64"
		case "arm64":
			opts.Arch = "aarch64"
		case "386":
			opts.Arch = "x86"
		case "arm":
			opts.Arch = "armv7"
		default:
			opts.Arch = runtime.GOARCH
		}
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	return &Client{opts: opts, http: hc}, nil
}

func (c *Client) feedBase() string {
	if c.opts.FeedBaseURL != "" {
		return fmt.Sprintf("%s/ch/%s", c.opts.FeedBaseURL, url.PathEscape(c.opts.Channel))
	}
	return fmt.Sprintf("%s/u/%s/%s/ch/%s", c.opts.BaseURL, url.PathEscape(c.opts.Org), url.PathEscape(c.opts.Project), url.PathEscape(c.opts.Channel))
}

func (c *Client) setHeaders(req *http.Request, includeLicense bool) {
	if c.opts.DeviceID != "" {
		req.Header.Set("X-Device-Id", c.opts.DeviceID)
	}
	if includeLicense && c.opts.LicenseKey != "" {
		req.Header.Set("X-License-Key", c.opts.LicenseKey)
	}
}

func (c *Client) CheckUpdate(ctx context.Context) (*UpdateResult, error) {
	q := url.Values{}
	q.Set("platform", c.opts.Platform)
	q.Set("arch", c.opts.Arch)
	q.Set("currentVersion", c.opts.CurrentVersion)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.feedBase()+"/generic.json?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	c.setHeaders(req, true)
	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	var skew *Skew
	if min := res.Header.Get("X-Thoon-Min-Version"); min != "" {
		skew = &Skew{MinVersion: min, Status: res.Header.Get("X-Thoon-Skew-Status")}
	}
	switch res.StatusCode {
	case http.StatusNoContent:
		return &UpdateResult{Status: "current", Skew: skew}, nil
	case http.StatusUpgradeRequired:
		return &UpdateResult{Status: "manual_update_required", Skew: skew}, nil
	case http.StatusOK:
		var rel Release
		if err := json.NewDecoder(res.Body).Decode(&rel); err != nil {
			return nil, err
		}
		asset := SelectAsset(rel.Assets, c.opts.Platform, c.opts.Arch)
		return &UpdateResult{Status: "available", Release: &rel, Asset: asset, Skew: skew}, nil
	default:
		return nil, fmt.Errorf("thoon: update check returned status %d", res.StatusCode)
	}
}

func (c *Client) DownloadVerified(ctx context.Context, asset *Asset, dst io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, asset.URL, nil)
	if err != nil {
		return err
	}
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("thoon: download returned status %d", res.StatusCode)
	}
	hasher := sha256.New()
	if _, err := io.Copy(io.MultiWriter(dst, hasher), res.Body); err != nil {
		return err
	}
	actual := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(actual, strings.TrimSpace(asset.SHA256)) {
		return fmt.Errorf("thoon: sha256 mismatch: expected %s, got %s", asset.SHA256, actual)
	}
	return nil
}

func (c *Client) ReportStart(ctx context.Context) error {
	return c.postReport(ctx, "boot-ok", map[string]string{
		"version":  c.opts.CurrentVersion,
		"channel":  c.opts.Channel,
		"platform": c.opts.Platform,
		"arch":     c.opts.Arch,
	})
}

func (c *Client) ReportCrash(ctx context.Context, report CrashReport) error {
	return c.postReport(ctx, "", map[string]string{
		"version":   c.opts.CurrentVersion,
		"channel":   c.opts.Channel,
		"platform":  c.opts.Platform,
		"arch":      c.opts.Arch,
		"errorType": report.ErrorType,
		"message":   report.Message,
		"signature": report.Signature,
	})
}

func (c *Client) postReport(ctx context.Context, suffix string, payload map[string]string) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	target := fmt.Sprintf("%s/c/%s?org=%s", c.opts.BaseURL, url.PathEscape(c.opts.Project), url.QueryEscape(c.opts.Org))
	if suffix != "" {
		target = fmt.Sprintf("%s/c/%s/%s?org=%s", c.opts.BaseURL, url.PathEscape(c.opts.Project), suffix, url.QueryEscape(c.opts.Org))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c.setHeaders(req, false)
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("thoon: report returned status %d", res.StatusCode)
	}
	return nil
}

func (c *Client) Changelog(ctx context.Context, since string, limit int) (*ChangelogPage, error) {
	q := url.Values{}
	if since != "" {
		q.Set("since", since)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	target := c.feedBase() + "/changelog.json"
	if len(q) > 0 {
		target += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	c.setHeaders(req, true)
	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("thoon: changelog returned status %d", res.StatusCode)
	}
	var page ChangelogPage
	if err := json.NewDecoder(res.Body).Decode(&page); err != nil {
		return nil, err
	}
	return &page, nil
}

func SelectAsset(assets []Asset, platform, arch string) *Asset {
	pick := func(component string) *Asset {
		for i := range assets {
			a := &assets[i]
			if a.Kind == "full" && a.Component == component && (a.Platform == platform || a.Platform == "any") && a.Arch == arch {
				return a
			}
		}
		for i := range assets {
			a := &assets[i]
			if a.Kind == "full" && a.Component == component && (a.Platform == platform || a.Platform == "any") && a.Arch == "universal" {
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
