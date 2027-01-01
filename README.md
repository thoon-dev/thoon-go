# Thoon SDK for Go

Update checks, atomic verified downloads, changelogs, and Crash Guard reports for Go desktop apps, CLIs, and embedded systems published with [Thoon](https://thoon.dev). Zero external runtime dependencies (standard library only).

> [!WARNING]
> Experimental, before v1. The API can still change.

```bash
go get github.com/thoon-dev/thoon-go@latest
```

```go
import thoon "github.com/thoon-dev/thoon-go"

client, err := thoon.NewClient(thoon.Options{
	Org:            "acme",
	Project:        "mytool",
	Channel:        "stable",
	CurrentVersion: "1.2.0",
})
if err != nil {
	return err
}

update, err := client.CheckUpdate(ctx)
if err != nil {
	return err
}
if update.Status == thoon.StatusAvailable && update.Asset != nil {
	err = client.DownloadVerifiedToFile(ctx, update.Asset, "/tmp/mytool-update")
}
```

## Features

- Bounded default HTTP timeouts (`10s` metadata, `5s` telemetry, `15s` dial/TLS/header with no total timeout for downloads).
- Safe redirect policy (max 5 hops, blocks non-HTTP(S) schemes and HTTPS-to-HTTP downgrades, strips `Authorization`, `X-License-Key`, `X-Device-Id`, and `Cookie` on origin change).
- `ETag` / `If-None-Match` / `304 Not Modified` (`StatusNotModified`), `X-Thoon-Offered`, and structured `426` (`StatusManualUpdateRequired`).
- Pre-flight `sha256` validation (strips `sha256:` prefix, requires 64 hex chars), constant-time verification, and atomic `DownloadVerifiedToFile`.
- `Changelog(ctx, ChangelogOptions{Since, Limit, Cursor, IfNoneMatch})`.
- `ReportStartWith(ctx, ReportStartOptions{Campaign, RollbackFromVersion, RebootReason})` and `zero_telemetry` auto-disable.
- Shared `Lifecycle` coordinator with `OnError` callback for `wails` and `fyne`.

| Package | For |
| --- | --- |
| `thoon` | Update checks, verified downloads, changelog, Crash Guard, and shared lifecycle |
| [`selfupdate`](selfupdate) | `go-selfupdate`, through Thoon's GitHub Releases API |
| [`wails`](wails) | Wails v2 and v3 |
| [`fyne`](fyne) | Fyne |

## Test

```bash
go vet ./...
go test -race ./...
```

## Other languages

[TypeScript](https://github.com/thoon-dev/thoon-ts) · [Rust](https://github.com/thoon-dev/thoon-rs) · [Swift](https://github.com/thoon-dev/thoon-swift) · [Python](https://github.com/thoon-dev/thoon-python) · [.NET](https://github.com/thoon-dev/thoon-dotnet) · [Dart and Flutter](https://github.com/thoon-dev/thoon-dart) · [Java and Kotlin](https://github.com/thoon-dev/thoon-java) · [C++](https://github.com/thoon-dev/thoon-cpp)

[Thoon](https://thoon.dev) · [Docs](https://docs.thoon.dev) · [CLI and GitHub Actions](https://github.com/thoon-dev/thoon) · [Examples](https://github.com/thoon-dev/examples)

## License

[MIT](LICENSE)
