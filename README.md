# FileSentinel

[![Build](https://github.com/YOUR-USERNAME/FileSentinel/actions/workflows/build.yml/badge.svg)](https://github.com/YOUR-USERNAME/FileSentinel/actions/workflows/build.yml)

**A cross-platform file integrity monitoring (FIM) command-line tool written in C.** FileSentinel creates a SHA-256 baseline of a directory and helps identify files that have been added, modified, deleted, or had tracked metadata changed.

> **Status:** Educational MVP / active development. The Linux build has been compiled and smoke-tested. The Windows backend is included but has not yet been independently validated on a Windows machine. Do not use this version as a production security control.

## Features

- SHA-256 file hashing.
- Baseline creation and comparison scans.
- Detection of new, modified, deleted, and tracked-metadata-changed files.
- Directory change notifications (`inotify` on Linux; `ReadDirectoryChangesW` on Windows).
- Native cryptographic backend per platform (OpenSSL on Linux; Windows CNG/BCrypt on Windows).
- Simple CLI interface with no third-party runtime service.

## Supported platforms

| Platform | Directory scanning | Hashing | Change notifications | Build status |
|---|---|---|---|---|
| Linux | Recursive | OpenSSL SHA-256 | `inotify` (selected directory only) | Linux build tested |
| Windows | Recursive | Windows CNG / BCrypt SHA-256 | `ReadDirectoryChangesW` (subtree) | Included; validation pending |

## How it works

1. **Baseline:** FileSentinel walks the selected directory, hashes supported files, and saves their tracked metadata to `filesentinel.baseline`.
2. **Scan:** It walks the directory again and compares the current state with the saved baseline.
3. **Report:** It reports new, modified, deleted, and metadata-changed files.
4. **Monitor:** It listens for filesystem notifications and records events in `filesentinel.events`.

A notification means the filesystem reported an event; it does not by itself prove that a file is maliciously changed. Run `scan` to compare file contents with the baseline.

## Build

### Linux (Ubuntu / Debian)

Install the compiler, Make, and OpenSSL development headers:

```bash
sudo apt update
sudo apt install build-essential make libssl-dev
```

Clone the repository and build:

```bash
git clone https://github.com/YOUR-USERNAME/FileSentinel.git
cd FileSentinel
make
```

Or compile directly:

```bash
gcc -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -O2 \
  src/filesentinel.c -o filesentinel -lcrypto
```

### Windows (MSYS2 UCRT64)

Install MSYS2, open the **UCRT64** terminal, and install the toolchain:

```bash
pacman -S --needed mingw-w64-ucrt-x86_64-gcc make
```

Clone and build from that terminal:

```bash
git clone https://github.com/YOUR-USERNAME/FileSentinel.git
cd FileSentinel
make
```

Windows uses the built-in BCrypt API, so OpenSSL is not required. The Windows implementation currently uses narrow-character Windows APIs; non-ASCII paths may not work correctly in every Windows locale.

## Quick start

Create a directory to monitor and add a few test files:

```bash
mkdir fim-lab
printf "original content\\n" > fim-lab/example.txt
```

Create a baseline:

```bash
./filesentinel baseline ./fim-lab
```

Change, add, or delete a file, then scan again:

```bash
printf "changed content\\n" >> fim-lab/example.txt
printf "new file\\n" > fim-lab/another.txt
./filesentinel scan ./fim-lab
```

On Windows, run the equivalent commands with `filesentinel.exe` and Windows-compatible shell commands.

Start filesystem event monitoring:

```bash
./filesentinel monitor ./fim-lab
```

Make a change in another terminal and stop monitoring with `Ctrl+C`. View the local event log:

```bash
./filesentinel events
```

## Commands

```text
filesentinel baseline <directory>  Create or replace the baseline
filesentinel scan <directory>      Compare current files with the baseline
filesentinel monitor <directory>   Watch for filesystem notifications
filesentinel events                Display the event log
filesentinel help                  Display command usage
```

The baseline and event log are written to the **current working directory**. Keep these files outside the directory being monitored. Back up the baseline separately if you need to preserve it.

## Repository layout

```text
FileSentinel/
├── .github/
│   └── workflows/
│       └── build.yml
├── src/
│   └── filesentinel.c
├── .gitignore
├── CONTRIBUTING.md
├── LICENSE
├── Makefile
├── README.md
└── SECURITY.md
```

## Current limitations

This is a learning MVP, not a production endpoint detection or response agent.

- Linux real-time monitoring currently watches the selected directory, not every nested directory recursively. Run periodic scans to cover nested files.
- Filesystem notifications can be missed or coalesced; scans are the integrity check.
- The baseline is a local, unsigned text file. An attacker with sufficient privileges may alter both the monitored files and the baseline.
- Linux tracks mode, UID, and GID. Windows metadata and ACL coverage is more limited; Windows ACL auditing is not implemented.
- Windows currently uses ANSI path APIs rather than full UTF-16 path handling.
- Symlinks/reparse points, hard links, alternate data streams, extended attributes, and reliable rename correlation are not comprehensively handled.
- The tool does not identify which user or process caused a change.
- File access errors may prevent some files from being included in a scan. Run with suitable permissions and review the output.

## Roadmap

- [ ] Validate Windows build and runtime behavior on native Windows.
- [ ] Add recursive Linux event-watch registration and recovery.
- [ ] Add UTF-16 Windows path support.
- [ ] Add automated functional tests and performance benchmarks.
- [ ] Add signed baseline manifests and safer baseline storage.
- [ ] Explore SQLite event/baseline storage and process attribution integrations.

## Contributing

Bug reports, test cases, and focused improvements are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Please read [SECURITY.md](SECURITY.md) before reporting a potential vulnerability. Do not rely on FileSentinel as your only protection for important data.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
