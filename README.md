# Handshake Validator

A [Pwnagotchi](https://pwnagotchi.ai/) plugin that checks every captured handshake with `hcxpcapngtool` and moves incomplete or unusable captures into a quarantine folder, so you don't find out a capture was useless only when you try to crack it.

Validation runs automatically every time the unit goes to sleep, and can also be triggered on demand from a built-in web UI page. No companion app is required — the plugin is fully self-contained — but it also exposes a small JSON API for anyone who wants to drive it from an external app or script.

## Features

- **Automatic validation** on every sleep cycle (`on_sleep` hook), with no manual intervention needed.
- **Standalone web UI** at `/plugins/handshake-validator/` — run a check and manage quarantined files from any browser, no app required.
- **Incremental checking** — only files that are new or changed since the last run are re-checked, so repeated runs are fast even with hundreds of captures.
- **Safe quarantine** — incomplete captures are moved (not deleted) into an `incomplete/` subfolder using an atomic link-then-unlink operation, so a file is never silently overwritten or lost. You review and delete them explicitly.
- **Self-healing status** — if a check is interrupted by an unexpected error, the plugin always resets its running state on the next poll instead of getting stuck.
- **Optional JSON API** for companion apps or scripts, documented below.

## How validation works

For each capture file (`.pcap` / `.pcapng`) directly inside the handshakes folder (subfolders, including the quarantine folder itself, are never scanned):

1. The file's current size and modification time are compared against the last known-good result. If unchanged, the file is skipped.
2. Otherwise, `hcxpcapngtool -o <tmp>.22000 <file>` is run against it.
3. If the tool exits successfully:
   - If a non-empty `.22000` hash file was produced, the capture is considered valid, and its size/mtime are recorded so it isn't re-checked next time.
   - If no hash was produced, the capture has no crackable handshake and is moved into `incomplete/` inside the handshakes folder.
4. If the tool fails to run, times out, or the file changed on disk while it was being checked (e.g. bettercap wrote more data to it mid-check), the result is discarded and logged as an error. The file is left untouched and will be re-checked on the next run.

A hash file produced by `hcxpcapngtool` only means the handshake has at least the minimum data hashcat can work with (typically M1+M2); it is not a guarantee that all four EAPOL messages are present.

## Requirements

- Pwnagotchi with plugin support (standard on any modern image).
- [`hcxtools`](https://github.com/ZerBea/hcxtools) installed, providing `hcxpcapngtool`. This is already present on most Pwnagotchi images (it's used by the bundled `hashie` plugin); check with:
  ```bash
  which hcxpcapngtool
  ```

## Installation

1. Copy the plugin file to your device's custom plugins folder:
   ```bash
   scp handshake-validator.py pi@<device-ip>:/tmp/handshake-validator.py
   ssh pi@<device-ip>
   sudo install -D -m 0644 /tmp/handshake-validator.py /etc/pwnagotchi/custom-plugins/handshake-validator.py
   ```
2. Enable it in `/etc/pwnagotchi/config.toml`:
   ```toml
   main.plugins.handshake-validator.enabled = true
   ```
3. Restart Pwnagotchi:
   ```bash
   sudo systemctl restart pwnagotchi
   ```
4. Confirm it loaded:
   ```bash
   sudo grep -i handshake-validator /etc/pwnagotchi/log/pwnagotchi.log
   ```

## Configuration

All options are optional; sensible defaults are used if omitted.

```toml
main.plugins.handshake-validator.enabled = true
main.plugins.handshake-validator.tool_path = "hcxpcapngtool"   # path or name of the binary
main.plugins.handshake-validator.timeout_seconds = 10          # per-file timeout for the tool
```

The handshakes folder itself is **not** configured here — the plugin reads it from `bettercap.handshakes` in your existing config, the same setting Pwnagotchi and bettercap already use.

## Usage

### Automatic

Nothing to do — every time the unit enters sleep, the plugin checks any new or changed capture files and quarantines incomplete ones. If a check is already running (e.g. triggered manually) when the unit sleeps again, the automatic run is skipped rather than queued twice.

### Web UI

Open `http://<device-ip>:8080/plugins/handshake-validator/` in a browser (same credentials as the rest of the Pwnagotchi web UI). The page shows:

- Whether `hcxpcapngtool` was found.
- The current status: idle (with the results of the last run) or running (with live progress, auto-refreshing every 2 seconds).
- A **Run check now** button.
- A table of quarantined files with size, modified date, and a **Delete** button for each.

### JSON API (for companion apps)

All endpoints live under `/plugins/handshake-validator/` and use HTTP Basic Auth, same as the rest of the Pwnagotchi web UI. All state-changing endpoints use `GET` rather than `POST`, to avoid Pwnagotchi's CSRF protection on its JSON API (which has no practical way to supply a CSRF token to an external client).

| Endpoint | Method | Description |
|---|---|---|
| `/status` | GET | Current status: `{running, total, checked, skipped, quarantined, errors}` |
| `/check` | GET | Starts a check if none is running. Returns `202` with the initial status, or `409` with the current status if one is already running. |
| `/quarantine` | GET | Lists quarantined files: `{files: [{name, displayName, format, modifiedAt, sizeBytes}]}` |
| `/quarantine/delete?name=<filename>` | GET | Permanently deletes one file from quarantine. Returns `400`/`404` for an invalid or missing filename. |

`name` must be a bare filename with no path separators; the plugin resolves and verifies it stays inside the quarantine folder before deleting anything.

## Troubleshooting

- **Plugin doesn't appear in the web UI's plugin list** — check `sudo grep -i handshake-validator /etc/pwnagotchi/log/pwnagotchi.log` for a loading error (typically a syntax error or wrong filename vs. the `config.toml` block name).
- **"not found, plugin disabled" in the log** — `hcxpcapngtool` isn't installed or isn't on the `PATH`; install `hcxtools` or set `tool_path` to its full path.
- **Check runs but nothing gets quarantined even though you expect it to** — remember files are skipped if their size and mtime match a previously successful check. Delete `/etc/pwnagotchi/handshake-validator-state.json` to force a full re-check of everything (the file is recreated automatically).
- **Status stuck on "running: true"** — this would indicate an unhandled crash mid-run; please open an issue with the relevant log lines, as the plugin is designed to always clear this state when a run ends, including on error.

## License

GPL3, consistent with the rest of the Pwnagotchi plugin ecosystem.