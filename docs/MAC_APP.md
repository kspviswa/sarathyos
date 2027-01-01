# The Mac app

`app/` is a Tauri 2 app around the client. It adds a window, a menu bar icon and the
Mac's own folder picker. It holds no policy: every decision is made and recorded by `sc`,
which the app carries inside it.

## Build and run

Needs Go 1.23, Rust 1.88 and Node. The first build downloads the Rust libraries in
`Cargo.lock` and the Tauri bundler.

```bash
./app/build.sh
```

```bash
open "app/target/release/bundle/macos/Sarathy Client.app"
```

## How it works

- **Starting and stopping.** The app runs `sc run --stop-with-stdin` and holds its
  standard input. When the app quits or crashes the pipe closes and the client stops, so
  it is never left running unseen. If a client is already running, the app shows that one
  and does not offer to stop it.
- **The window** shows the client's local page. Closing it leaves the client running in
  the menu bar, and the app leaves the Dock. The first time, the app says so and offers to
  quit instead. To quit, use the menu bar icon or Cmd+Q.
- **The menu bar icon** is solid when connected, has a mark when something needs doing
  (not paired, not connected, stopped by a problem) and is faint when stopped. A number
  beside it counts requests waiting for you.
- **The page has no access to Tauri.** It can ask for two things by following a
  `sarathy://` link: start the client and pick a folder. The app catches the
  link, and gives the page only the path you chose. The client then checks that path like
  any other.
- **Finding programs.** Apps opened from Finder see few folders in `PATH`, so the app adds
  the usual ones for Homebrew, Go, Claude Code and opencode. A tool installed somewhere
  else shows as "not installed".

A coding agent uses your own login unless you choose a separate key. Keys are set in a
terminal, so that they never pass through the page, which shows the exact command.

## Icons

`app/icons/icon.svg` puts Sarathy's own character at a laptop. The `tray-*.svg` files are
the same head in one colour. `app/icons/make.sh` redraws the image files from them.

## Signing for other Macs

`build.sh` signs the app only for the Mac that built it. Another Mac will refuse to open
it. To give it to others you need a paid Apple Developer account:

1. Create a "Developer ID Application" certificate and set `APPLE_SIGNING_IDENTITY` to
   its name.
2. For notarisation set `APPLE_API_ISSUER`, `APPLE_API_KEY` and `APPLE_API_KEY_PATH`.
3. Run `app/build.sh`. Tauri signs the app and the client inside it, sends it to Apple
   and attaches the answer.

Keep those values out of this repository. None of this has been tried yet.
