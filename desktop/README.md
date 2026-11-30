# ipadecrypt desktop app

A native desktop window around the `ipadecrypt` CLI's built-in web GUI. It opens
the same interface as `ipadecrypt gui`, but as a real application window — its
own icon, no browser, no URL bar.

## How it works

`ipadecrypt-gui` is a thin launcher. It runs `ipadecrypt gui --no-browser`,
reads the local URL that command prints, and shows that page in the operating
system's own webview:

| OS | Webview | Needs |
|---|---|---|
| macOS | WebKit | nothing (system framework) |
| Linux | WebKit2GTK | `webkit2gtk` + GTK3 dev libraries |
| Windows | WebView2 | the Evergreen WebView2 runtime (preinstalled on Windows 11 and most Windows 10) |

Because the page is served by the ordinary CLI, every feature, prompt and
security check is identical to `ipadecrypt gui` — the server still binds to
`127.0.0.1` only and still requires its per-launch token. This wrapper only
supplies the window.

The CLI itself stays a separate, pure-Go, `CGO_ENABLED=0` binary, built and
released exactly as before. This app is a **separate Go module** (`desktop/`),
so its webview/CGO dependency never touches the CLI's build, CI, or releases.

`ipadecrypt-gui` finds the CLI in this order: `$IPADECRYPT_BIN`, then a copy of
`ipadecrypt` next to itself (how the packaged app ships), then `PATH`.

## Build

Each platform builds its own binary — a native webview can't be cross-compiled.
Go 1.25+ and a C compiler are required (CGO).

### macOS

Produces `dist/Ipadecrypt.app`, with the CLI bundled inside it:

```sh
cd desktop
./packaging/macos/build-app.sh            # or: ./packaging/macos/build-app.sh 1.2.3
open dist/Ipadecrypt.app
```

No extra libraries are needed; WebKit is part of macOS. The script ad-hoc signs
the app; the first launch may still need right-click → Open.

### Linux

Install the webview libraries, then build:

```sh
# Debian/Ubuntu
sudo apt install libgtk-3-dev libwebkit2gtk-4.1-dev
# Fedora
sudo dnf install gtk3-devel webkit2gtk4.1-devel

cd desktop
go build -o ipadecrypt-gui .
```

Put the `ipadecrypt` CLI next to `ipadecrypt-gui` (or on `PATH`). A sample
launcher is in `packaging/linux/ipadecrypt-gui.desktop` — edit its paths and
copy it to `~/.local/share/applications/`.

### Windows

```powershell
cd desktop
go build -o ipadecrypt-gui.exe .
```

Put `ipadecrypt.exe` next to `ipadecrypt-gui.exe`. If the window is blank,
install the [WebView2 runtime](https://developer.microsoft.com/microsoft-edge/webview2/).

## Running without the CLI beside it

```sh
IPADECRYPT_BIN=/path/to/ipadecrypt ./ipadecrypt-gui
```
