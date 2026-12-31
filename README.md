# Thoon SDK for Go

Update checks, verified downloads and crash reports for Go apps that are published with [Thoon](https://thoon-docs.thoon.workers.dev). Standard library only.

> [!WARNING]
> Experimental, before v1. The API can still change.

```bash
go get github.com/thoon-dev/thoon-go@v0.2.0
```

```go
import thoon "github.com/thoon-dev/thoon-go"

client, err := thoon.NewClient(thoon.Options{
	Org:            "acme",
	Project:        "mytool",
	Channel:        "stable",
	CurrentVersion: "1.2.0",
	BaseURL:        "https://thoon-api.thoon.workers.dev",
})
if err != nil {
	return err
}

update, err := client.CheckUpdate(ctx)
if err != nil {
	return err
}
if update.Status == "available" && update.Asset != nil {
	// Fails if the SHA-256 differs. Install the file only when this returns nil.
	err = client.DownloadVerified(ctx, update.Asset, file)
}
```

`BaseURL` defaults to `https://api.thoon.dev`, which is not live yet. Until it is, set it to `https://thoon-api.thoon.workers.dev`.

| Package | For |
| --- | --- |
| `thoon` | Update checks, verified downloads, changelog and Crash Guard reports |
| [`selfupdate`](selfupdate) | `go-selfupdate`, through Thoon's GitHub Releases API |
| [`wails`](wails) | Wails v2 and v3 |
| [`fyne`](fyne) | Fyne |

Up to v0.1.0 the module was called `github.com/thoon-dev/thoon-sdk-go`. To upgrade, change the import path.

## Test

```bash
go vet ./...
go test ./...
```

## Other languages

[TypeScript](https://github.com/thoon-dev/thoon-ts) · [Rust](https://github.com/thoon-dev/thoon-rs) · [Swift](https://github.com/thoon-dev/thoon-swift) · [Python](https://github.com/thoon-dev/thoon-python) · [.NET](https://github.com/thoon-dev/thoon-dotnet) · [Dart and Flutter](https://github.com/thoon-dev/thoon-dart) · [Java and Kotlin](https://github.com/thoon-dev/thoon-java) · [C++](https://github.com/thoon-dev/thoon-cpp)

[Docs](https://thoon-docs.thoon.workers.dev) · [CLI and GitHub Actions](https://github.com/thoon-dev/thoon) · [Examples](https://github.com/thoon-dev/examples)

## License

[MIT](LICENSE)
