# Diagnostic Tool

Diagnostic Tool is one portable Windows program for a technician helping someone whose PC has a problem, and for recovering data from a drive that is failing. It has no installer, no service, no startup entry and no listening port.

Diagnostics. The person being helped double-clicks the program and chooses Start; that one consent authorizes the checks. Actions that change the PC ask on their own: Windows asks for administrator approval before drive recovery or crash dump changes, Clean up confirms before it deletes, and writing an image to a replacement drive confirms the drive. Read-only checks run in the background across the whole system, a dated findings PDF is saved in the user's Documents folder, and the technician has the big picture before any repair. Every command and change goes in an activity record. There is no screen sharing or remote desktop.

Drive recovery. From a drive's health window the technician opens a recovery window that offers:

- Rescue image: the whole drive to an image file and a GNU ddrescue map on another drive, easy areas first, stoppable and resumable, with a map strip of rescued, bad and untried areas. The failing drive is only ever read.
- Rescue copy of files: chosen folders to another drive, with a log of damaged and skipped files.
- Recover deleted or lost files: NTFS, FAT and exFAT volumes, including lost partitions found by their boot sectors, recovered to another drive with a report. Find files by type recovers photos, documents, video, audio, archives and databases by their contents where the file system is gone.
- Working from an image: open it as a drive read-only, unlock a BitLocker volume, copy a person's files, check recovered files, and write the image to a replacement drive.

A condition strip keeps the drive's condition in view during a rescue, and a run that is stopped, paused by heat or interrupted by a drive that stopped answering resumes from its map. Every window has a "?" button that opens a help pane for what the window does and what to watch for.

Rescue image and Fill the gaps have a "Cycle the USB port when the drive stops answering" setting, on by default. After a drive drop, the app saves the map and releases its source handles. One cycle of the verified port waits until the source access register is empty; the window names any remaining handles or calls. The cycle resets and reconnects the USB device; most hubs keep electrical power on. The run continues when the same drive returns by its own serial. If the cycle is refused or fails, or the drive does not return within 60 seconds, the window asks for a replug. A cycle still pending after the 60 second drop deadline is not sent. Turn the setting off to wait without an automatic cycle; "Cycle the port" is available during a dropped-drive wait when a cycle remains available.

The cycle is refused when the hub port or its occupant cannot be proved, another function or disk shares the device, a protected disk could be affected, or a source handle or timed call remains active. `toolkit usb-port --disk N` shows the topology and refusal reasons without cycling.

## Quick start

| Step | Command or action | Result |
|---|---|---|
| Build | `cargo build --release --locked` | `target/release/DiagnosticTool.exe` |
| Run | double-click `DiagnosticTool.exe` and choose Start | each check shows a progress bar, then the findings PDF is saved in Documents |
| Console tool | `toolkit space --path "C:\Users"` | the largest folders and files under that folder |

Requirements, release downloads and every command are under [Requirements](#requirements) and [Download and build](#download-and-build); the source is under the [MIT license](LICENSE) and [docs/development.md](docs/development.md) is the contribution guide.

## Screenshots

![The start window](docs/screenshots/start.png)

The start window, where the person being helped chooses Start.

![The main window after the checks](docs/screenshots/main.png)

The main window when the checks have finished and the report is saved.

![Hardware at a glance](docs/screenshots/hardware.png)

Hardware at a glance, opened with View hardware.

![The Windows drive space map](docs/screenshots/drive-space.png)

The Windows drive space map, listing folders and files by size.

![The event viewer](docs/screenshots/events.png)

The event viewer with an unexpected restart selected.

![The drive window](docs/screenshots/drive.png)

The drive window for a drive with media errors.

![The CPU graph](docs/screenshots/cpu-graph.png)

The processor and memory window on its CPU graph.

![The recovery window](docs/screenshots/recovery.png)

The recovery window for a failing drive, with its tools for getting data off it.

![A rescue image partway through](docs/screenshots/rescue-image.png)

A rescue image partway through its first pass, with the map of what has been read and the time left.

![Recover deleted or lost files](docs/screenshots/recover-files.png)

Recover deleted or lost files, listing deleted files by how much of each can be recovered.

![Find files by type](docs/screenshots/files-by-type.png)

Find files by type after a search of the whole drive.

![A rescue copy partway through](docs/screenshots/rescue-copy.png)

A rescue copy of folders partway through, noting damaged and skipped files.

The pictures show made-up readings, not those of a real PC. `cargo xtask screenshots` renders them again into `docs/screenshots/` from a debug build, without showing a window.

## Requirements

| Item | Requirement |
|---|---|
| Operating system | Windows 10 or 11, x86-64 |
| Privileges | The checks run as the current user. Drive recovery and changing crash dump settings start a second copy of the program through one Windows administrator prompt |
| Installation | None; the executable is self-contained and needs no Visual C++ redistributable |

## Download and build

Build from source with Rust 1.98.1, the `x86_64-pc-windows-msvc` target, Visual Studio Build Tools 2022 and the Windows SDK:

| Command | Does |
|---|---|
| `cargo build --release --locked` | builds `target/release/DiagnosticTool.exe` |
| `cargo xtask dist` | builds the reproducible release exe with its checksums into `dist/`; see [docs/RELEASE.md](docs/RELEASE.md) |
| `cargo xtask repro` | builds the same commit twice in clean directories and compares the hashes |
| `cargo xtask screenshots` | renders the README screenshots from made-up readings into `docs/screenshots/` |
| `cargo run --example sample_report` | writes a synthetic report to `output/pdf/` without reading this PC |
| `cargo fmt --all --check` | formatting gate |
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | lint gate |
| `cargo test --locked --workspace` | tests |
| `cargo deny check advisories bans sources` | dependency advisories, bans and sources |
| `cargo run --locked -p deny-patched` | the advisory check again with `patches/rmcp` as its crates.io release, since cargo deny skips path and git crates; `tools/deny-patched` |

A release is one file, `DiagnosticTool-<version>.exe`, published with its SHA-256. Verify a download with `Get-FileHash .\DiagnosticTool-<version>.exe -Algorithm SHA256` or `sha256sum -c SHA256SUMS` and compare it with the published `SHA256SUMS`.

## Usage

Run `DiagnosticTool.exe` and choose Start. The window lists each check with a progress bar and Pause, Stop and View hardware buttons; the user can keep working, because checks run one at a time at below-normal priority. When the checks finish, or the user stops them, the report is saved and the window offers Open report, Show in folder and Close.

Result rows end green when nothing was found, amber when something is worth a look and red for a serious fault. Rows with a tool open it when clicked:

| Check | Opens |
|---|---|
| Windows drive space | a map of the Windows drive by folder and file size, the largest files, and Clean up for temporary files and the Recycle Bin, removed only after confirmation |
| Recent system events, App crashes, Service failures, Hardware and driver events | an event viewer filtered by level, age and text |
| Restart and crash settings, Crash dump readiness | a window that says whether the next crash leaves a dump, with Set up and Put back for the settings |
| Drive health status, Drive wear and errors | the drive window: health, SMART and NVMe figures, a speed test, a read check and the Recovery button |
| CPU and memory | processor, memory and board details, and live CPU and memory graphs |

The checks are Windows version, hardware inventory (without serial numbers), Windows drive space, restart and crash settings, recent system events, app crashes, service failures, update history, CPU and memory, drive health status, hardware and driver events, drive wear and errors, and crash dump readiness. A check that cannot run is reported as unavailable with its reason, never as passed.

### Command line

| Command | Does |
|---|---|
| `DiagnosticTool.exe` | opens the diagnostic window |
| `DiagnosticTool.exe --recovery --disk N` | opens the recovery window for physical drive N; the drive window's Recovery button starts it through one administrator prompt |
| `DiagnosticTool.exe --recovery --image FILE` | opens the recovery window for a rescue image |
| `DiagnosticTool.exe --recovery-command status` | prints the state of the elevated recovery copy's open windows as JSON |
| `DiagnosticTool.exe --crash-dumps` | opens the crash dump settings window, elevated |
| `DiagnosticTool.exe --recover-files --image IMAGE --to FOLDER [options]` | recovers files from an image with no window |
| `DiagnosticTool.exe --help` | lists the options of `--recover-files` |
| `toolkit <tool>` | console tools, read-only except `usb-port --cycle`: events, timeline, crashes, drives, usb-port (reads the topology, and with `--cycle` resets one port), startup, network, perf, battery, space, hash, drivers, updates; `toolkit help` lists them, `toolkit <tool> --help` gives a tool's options, and `--json` gives the same readings as structured fields |
| `toolkit space --path "C:\Users\example\AppData"` | show the largest folders and files under a folder in the local console. Use `--top` for the row limit, `--depth` for levels below the folder, `--seconds` for the scan limit, and `--json` for structured results. |

`--recover-files` options:

| Option | Does |
|---|---|
| `--volume N` | the volume to read, numbered from 1 as the run lists them; default the largest file-system volume |
| `--all` | recovers every file on the volume (default) |
| `--deleted-only` | recovers only deleted files |
| `--deleted-folder NAME` | puts deleted files under that folder of the destination |
| `--damaged-folder NAME` | puts files that end damaged under that folder |
| `--by-type` | one folder per kind of file instead of the source's folders |

The destination folder must exist, on another drive. Progress goes to standard output; exit 0 is complete, 1 is stopped or incomplete (run it again into the same folder to finish), 2 is a command line or image that could not be used. Ctrl+C stops cleanly.

### Recovery command channel

The elevated recovery copy accepts commands from the same user and Windows session through `DiagnosticTool.exe --recovery-command <verb> [--window ID] [--to FOLDER]`. Use `status` to find a stable window ID, then `open-tool <rescue-image|rescue-copy|recover-files|find-by-type|image-as-drive|unlock-bitlocker|migrate-files|check-files|write-image>`, `watch`, `start`, `stop`, `resume`, `cycle-port`, `fill-gaps start`, `fill-gaps stop`, `inspector open`, `inspector close`, or `close`. `open-tool` takes a commandable recovery main window ID and replies with the tool window ID. `cycle-port` takes a commandable Rescue image window waiting for its dropped drive and returns whether the one request is pending or sent. Each Rescue image status includes `port_cycle` availability, its reason when unavailable, request state, result and abandoned source calls. `watch` prints a JSON line when status changes and a heartbeat every 30 seconds; Ctrl+C ends it. The client resolves `--to` to an absolute path; every command start checks that the caller can create and remove a file in the effective folder. A linked or junction destination is refused by command even when the GUI follows it. On Windows, a quoted path ending in a backslash needs that backslash doubled, for example `--to "D:\rescue\\"`.

Commands print one JSON reply; `watch` prints JSON lines. Pipe the client's output or use `Start-Process -Wait` to wait for this GUI-subsystem executable from a shell. Exit 0 means done or accepted, exit 1 means refused, exit 2 means no recovery copy answered, invalid command syntax, an unverified server, or an unknown result after a timeout, and Ctrl+C exits 130. Read status before retrying an unknown result. Stop reports `stopping` while the worker saves its map; use `status` or `watch` to see completion. An ended run reports `stopped` with its reason and `start` resumes it. A command cannot confirm an uncertain map or destination, start a forwarded window before a person starts it in the GUI, or close a running rescue.

## Site settings

A build can carry settings from an optional `site.toml` at the repository root: flat `key = "value"` lines read when the program is built. Without the file every key takes its default.

| Key | Meaning |
|---|---|
| `operator_name` | the technician's name shown to the person being helped, 1 to 12 characters with no space at either end; default "your technician" |
| `support_endpoint` and `support_operator_email` | both or neither; the remote support relay, an https address that is a bare host name with no port or path, used only by builds with the `live_support` feature and the activation marker |
| `update_base` and `update_public_key` | both or neither; an https base address (host name without a port, then a path with no trailing slash) where signed release manifests live, and the 128-hex-character P-256 public key that verifies them; without them the program does not update itself |

## Updates

When `update_base` and `update_public_key` are set, the window fetches a signed release manifest in the background at start. A newer version shows an Update button under Close once the report is saved; it downloads the program, checks it against the signed size and SHA-256, swaps it in and restarts. The check sends nothing about the PC. Release manifests are signed with a key held off the build machine.

## Remote support

The app can open an outbound WebSocket to the configured support service after you choose Start. It shows a pairing code for a new computer and gives you a Disconnect button. The support link requires a build with the `live_support` feature and the activation marker.

The technician's agent reaches a session through `operator_mcp.exe`, an MCP server over stdio, configured as `operator_mcp --relay https://<relay host>`. It signs in with the technician's own Access token from Cloudflare's Access client (its `access login`), read through the client on each connect and never stored. Its tools list sessions, read the main window and hardware view, click a replica control, read the action stream, run a cataloged command, open the console, send a line, interrupt it, read its output, list and run saved scripts and set keep awake.

## Privacy

| What | Where it goes |
|---|---|
| Windows version, hardware inventory, event logs, drive and update state, crash settings, drive health data | read locally; the report holds hardware without serial numbers, and free text from the PC passes through redaction |
| The findings PDF | saved on the PC in Documents |
| Remote action records | filtered on the PC and sent to the support service during an activated session |
| Remote machine identity | Windows protects the private key on the PC. The support service receives its public key and challenge signatures. |
| Search the web in the event viewer | sends only the event's source and event id, and only when clicked |
| A BitLocker recovery key | held in memory only, kept out of crash dumps, and never shown |
| The update check | sends nothing about the PC, and happens only in a build with update settings |
| The network check | sends ping echoes to the default gateway, 1.1.1.1 and 8.8.8.8 and DNS lookups for two well-known names, and nothing about the PC |
| The BitLocker key lookup sign-in window | opens Microsoft's own sign-in pages, only when the user chooses it |

Nothing leaves the machine except remote support in a build configured for it once the user starts a session, the update check in a build with update settings, the event viewer's Search the web when clicked, the network check's pings and lookups, and the BitLocker key lookup's Microsoft sign-in window when chosen. Recovery never writes to the drive being rescued.

## Documents

| File | Content |
|---|---|
| [DESIGN.md](DESIGN.md) | architecture, consent model and how to add checks and repairs |
| [docs/RELEASE.md](docs/RELEASE.md) | release build, checks and reproduction |
| [docs/development.md](docs/development.md) | toolchain, checks and commit style |
| [CHANGELOG.md](CHANGELOG.md) | changes by version |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | dependency notices |

## License

MIT; see [LICENSE](LICENSE). Third-party components and their licenses are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
