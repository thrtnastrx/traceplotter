# TracePlotter

Inspired by Angry IP Scanner and PingPlotter, with several enhancements.

## Screenshots

### Continuous traceroute

Hop table, focus bars, and rolling endpoint latency timeline with selectable times.

![TracePlotter main window](docs/screenshots/01-main-window.jpg)

### Previous traces

Load a saved multi-target session from the toolbar dropdown (with per-trace delete).

![Previous traces dropdown](docs/screenshots/02-previous-traces.jpg)

### Save trace

Name and keep the current traceroute session for later.

![Save Trace dialog](docs/screenshots/03-save-trace.jpg)

### Subnet scan

Scan an IPv4 CIDR or range, then add all responders, add all, or add selected IP's to continuous traceroute monitor.

![Subnet scan over TracePlotter](docs/screenshots/04-subnet-scan-overlay.jpg)

![Subnet scan results](docs/screenshots/05-subnet-scan-results.png)

### Multi-target monitoring

After a subnet scan, many hosts can be traced at once with shared hop and timeline views.

![Multi-target timeline](docs/screenshots/07-multi-target-timeline.jpg)

## Features

- Multiple continuously sampled traceroute targets
- Live hop table with sent, loss, and latency statistics
- Rolling latency timeline (drag to scrub history; right-click to reset to live)
- Configurable green / yellow / red latency bands (Options) shared by the time graph, hop colors, and alerts
- Subnet IPv4 CIDR/range scan with optional TCP port probes (Angry IP–style lists) and open-ports column
- Add scan responders, all hosts, or selected hosts into continuous traceroute
- PingPlotter-style audio alerts (good / warning / critical / lost packet) using the same alert MP3s
  - Per-event enable/disable and sound pickers in Options
  - Trigger modes: every matching sample, or only when the latency band changes
  - Arm all targets, clear all, or right-click (multi-select) to enable/disable per host
  - Speaker icon next to a host only while its alert sound is playing
  - Alerts wait until a target has three destination samples (avoids startup chatter)
- Open a responding hop IP or host in SecureCRT (SSH2); Options → SecureCRT sets executable path, username, port, new-tab, tab name, and accept-host-keys
- Saved traces with load / delete from the toolbar
- Unprivileged `/sbin/ping` and `/usr/sbin/traceroute` on macOS (no `sudo` by default)
- `/24` default scan safety cap; `/23` and `/22` require confirmation

## macOS app (Apple Silicon)

Download the latest **`TracePlotter-*-macos-arm64.zip`** from
[Releases](https://github.com/thrtnastrx/traceplotter/releases), unzip, and move
`TracePlotter.app` to Applications.

The release build is unsigned. On first launch, right-click → **Open**, or:

```bash
xattr -cr /Applications/TracePlotter.app
```

Requires macOS 13+ on Apple Silicon.

To rebuild locally:

```bash
./scripts/build-macos-app.sh
```

That writes `dist/TracePlotter.app` and `dist/TracePlotter-<version>-macos-arm64.zip`.

## Run from source

Install an arm64 Python 3.12+ (Homebrew or python.org), then:

```bash
./scripts/run-traceplotter.sh
```

The script creates `.venv`, installs the project, verifies the Python architecture is
`arm64`, and starts the app. To skip dependency installation after the first run:

```bash
TRACEPLOTTER_SKIP_INSTALL=1 ./scripts/run-traceplotter.sh
```

Tests:

```bash
.venv/bin/python -m pytest
```

Saved data lives under `~/Library/Application Support/TracePlotter/` (migrated
automatically from `LabPingPlot` on first launch).

Subnet scans can target any reachable IPv4 network; they are not restricted to the local
LAN. Scanning a subnet does not imply that firewalls will permit ICMP replies.
