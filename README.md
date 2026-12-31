# Thoon Go SDK

Update checks, verified downloads and crash reports for Go apps that are published with [Thoon](https://thoon-docs.thoon.workers.dev). Standard library only. The API can still change before v1.

```bash
go get github.com/thoon-dev/thoon-sdk-go@v0.1.0
```

```go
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
if update.Status == "available" && update.Asset != nil {
	// Fails if the SHA-256 differs. Install the file only when this returns nil.
	err = client.DownloadVerified(ctx, update.Asset, file)
}
```

`BaseURL` defaults to `https://api.thoon.dev`, which is not live yet. Until it is, set it to `https://thoon-api.thoon.workers.dev`.

| Package | For |
| --- | --- |
| `thoon` | Update checks, verified downloads, changelog and Crash Guard reports |
| `selfupdate` | `go-selfupdate`, through Thoon's GitHub Releases API |
| `wails` | Wails v2 and v3 |
| `fyne` | Fyne |

Other languages: [`thoon-dev/sdks`](https://github.com/thoon-dev/sdks). CLI and GitHub Actions: [`thoon-dev/thoon`](https://github.com/thoon-dev/thoon).

## License

[MIT](LICENSE)
