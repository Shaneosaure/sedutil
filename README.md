# SEDUtil · Windows x64 beta

[Download a Windows x64 prerelease](https://github.com/Shaneosaure/sedutil/releases).

`sedutil-rs.exe` is the command-line interface. `sedutil-gui.exe` is the
desktop interface for the same Rust engine.

`sedutil-rs inspect --json` reads the identity and TCG Opal Discovery 0 data
of an explicitly selected USB or NVMe disk on Windows x64. The USB path sends standard
SCSI INQUIRY and SECURITY PROTOCOL IN. The NVMe probe uses Windows storage metadata
and the StorNVMe translation of SECURITY PROTOCOL IN to Security Receive.
Windows requires a read/write handle for
this pass-through IOCTL, so use an elevated terminal. The separate
`inspect-lr0` command reads the global locking range via an authenticated
Opal session.

The JSON includes the Windows serial number when available, SCSI identity,
Discovery feature codes, Locking flags and the Opal V2 ComID. Feature codes
are decimal JSON integers. `media_encryption`, `locking_enabled` and `locked`
are separate observations. Discovery 0 does not expose the detailed LR0 state.
The serial number is disk-identifying data and can be redacted before sharing
the output.

When Discovery 0 returns a supported Block SID descriptor (feature code
`0x0402`, decimal 1026), `discovery.block_sid` reports the descriptor version,
whether the SID and manufacturer SID (MSID) PIN values match, whether SID authentication
is currently blocked, and whether a hardware reset can clear that block.
These flags describe the reported state before provisioning. SID equality
alone does not establish whether provisioning is safe. An absent descriptor
or an unknown version leaves the field unavailable. Inspection reads no PIN
and sends no authentication or configuration command.
[TCG Block SID Authentication](https://trustedcomputinggroup.org/resource/tcg-storage-feature-set-block-sid-authentication-specification/)

The reported `legacy_scsi_salt_hex` is the eight unmodified INQUIRY Vendor ID
bytes followed by twelve zero bytes. This is the explicit compatibility
profile for disks initialized through the sedutil 1.20.0 Linux SCSI path. The
RustCrypto PBKDF2-HMAC-SHA1 implementation derives the Admin1 HostChallenge
using the same 75,000 iterations and 32-byte output as the reference
implementation. The regression tests use public test inputs. The reference
implementation is the C++ tag `sedutil-win-v0.1.0-rc.1` at
`cbd3c5187b24e19ce9a4241e40ab2e55f902df6a`.

The historical salt is shared by devices that return the same SCSI Vendor
ID. The `--legacy-scsi-salt` compatibility profile is available for
credentials already set with that derivation.

New SID credentials use `--device-serial-v1`. This profile derives the
Opal challenge with PBKDF2-HMAC-SHA-256 (600,000 iterations, 32-byte output).
Its deterministic, public salt is SHA-256 of the displayed SCSI INQUIRY
vendor in UTF-8, prefixed with its 8-byte big-endian byte length, followed
by the verified Windows serial in UTF-8. Use the same profile when activating the
Locking SP and authenticating as Admin1. If a different adapter or driver
changes the reported vendor or serial, use the connection that exposes the
original identity. The tool attempts only the selected profile.

The parser follows TCG Storage Architecture Core 2.01 §3.3.6 and reads the
Opal V2 fields defined in the Opal SSC. Discovery reports geometry and DataStore
limits when their supported feature descriptors are present. The Windows transport checks the
adapter's alignment mask, actual transfer length, SCSI status and sense
bounds. [TCG Core](https://trustedcomputinggroup.org/resource/tcg-storage-architecture-core-specification/)
· [Opal SSC](https://trustedcomputinggroup.org/wp-content/uploads/TCG-Storage-Opal-SSC-v2.30_pub.pdf)
· [Windows SCSI pass-through](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddscsi/ni-ntddscsi-ioctl_scsi_pass_through_direct)

## Build and test

Install Rust with [rustup](https://rustup.rs/). For Windows, install the x64
Visual C++ tools and Windows SDK from Visual Studio Build Tools. Run the
commands from the repository root so rustup and Cargo pick up the pinned
toolchain and the Windows CFG and CET linker settings.

```text
cargo fmt --all -- --check
cargo fmt --manifest-path fuzz/Cargo.toml --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace --all-targets
```

On Windows x64, build both release executables and open the desktop app.

```powershell
cargo build --locked --workspace --release --target x86_64-pc-windows-msvc
.\target\x86_64-pc-windows-msvc\release\sedutil-rs.exe --version
Start-Process .\target\x86_64-pc-windows-msvc\release\sedutil-gui.exe
```

On Linux or WSL, run the synthetic parser corpus under libFuzzer.

```bash
rustup toolchain install nightly-2026-11-05 --profile minimal
cargo install --locked --version 0.13.2 cargo-fuzz
mkdir -p fuzz/corpus/device_response
cargo +nightly-2026-11-05 fetch --locked --manifest-path fuzz/Cargo.toml
CARGO_NET_OFFLINE=true cargo +nightly-2026-11-05 fuzz run device_response \
  fuzz/corpus/device_response tests/fixtures -- -max_len=2048 -max_total_time=30
```

For a local dependency audit, install
[cargo-deny 0.20.2](https://github.com/EmbarkStudios/cargo-deny/releases/tag/0.20.2)
and check both lockfiles from this directory.

```text
cargo deny --locked check
cargo deny --locked --workspace --target x86_64-pc-windows-msvc check
cargo deny --locked --manifest-path fuzz/Cargo.toml --config deny.toml check
```

## Find disks

Run `sedutil-rs list --json` in elevated PowerShell. It lists Windows disk
interfaces and tries Discovery 0 on USB/SCSI and NVMe devices. The `opal_status`
field distinguishes advertised Opal 2.0, advertised Opal 1.0, a successful
response without either descriptor, an unavailable probe and an unsupported
transport. `unavailable_interfaces` counts disks whose Windows interface
could not be opened or identified during the scan. NVMe support is limited to
discovery. If the Windows driver rejects the command, the probe is unavailable.
Native SATA is listed by Windows bus type and has an unsupported transport status.
[StorNVMe SCSI translation](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/stornvme-scsi-translation-support)

## Desktop app

Open `sedutil-gui.exe` and approve the Windows elevation prompt. The
**Disques** list refreshes on Windows disk-interface arrival and removal
notifications. The automatic scan sends INQUIRY and Discovery 0 to USB/SCSI
devices, and Discovery 0 to NVMe devices.

- **Vue d’ensemble** shows Windows disk state, the last verified LR0 state
  and actions for inspection, provisioning checks and LR0 changes. The
  mount checkbox controls whether lock and unlock also change Windows disk
  state.
- **Inspection** shows the result of a fresh disk scan when you click
  **Inspecter le disque**. It displays Windows metadata for all listed
  transports and Discovery 0 for USB/SCSI or NVMe disks that return it.
- **Plages Opal** reads LR0, one numbered range or the entire locking table.
  The desktop app defaults to the compatible read/write Opal session for
  these reads. Both session modes use GET for range data. Clear the session
  checkbox to request a read-only session.
- **Provisionnement Opal** sets a new SID password and activates the Locking SP in separate steps.
- **Récupération** previews PSID Revert and offers a confirmed reset for eligible offline USB/SCSI disks.
- The eye buttons show or hide Windows serial numbers, PSID and passwords locally.
- **Journal** shows completed operations and errors. The diagnostic export
  uses a Windows save dialog and masks serial numbers in the JSON file.

For SID and Admin1 actions, verify the displayed disk and enter its
password. New SID credentials use **Série du disque (v1)**. For existing
credentials, select the profile used when the password was set. The app
cancels a pending confirmation on a disk-interface change. Operations
recheck the selected disk's number and serial on the device handle.

For hardware acceptance, open the GUI with the test disk disconnected.
Connect it and verify that it appears with the expected Opal status. Read
LR0 and a numbered range. Test lock and unlock on a data volume with a
witness file as described below, then disconnect the device and verify
that its row disappears. For an internal NVMe disk, check its Discovery 0 result
in **Inspection** and verify that locking controls are disabled.

## Hardware acceptance test

In elevated PowerShell, identify the T7 by its model, serial number, USB bus
and capacity. Disk numbers can change after reconnecting the drive.

```powershell
Get-Disk | Select-Object Number, FriendlyName, SerialNumber, BusType, Size
```

Replace `N` with the number of that exact disk.

```powershell
.\target\x86_64-pc-windows-msvc\release\sedutil-rs.exe inspect --json '\\.\PhysicalDriveN'
```

Compare the derived salt, Opal V2 base ComID and Locking flags with the
test disk's baseline. Record the OS, model, firmware and bridge/driver
together with the result. The test fixtures are synthetic. Support for a
specific drive and firmware requires this hardware check.

## Read global locking range (LR0)

Use elevated PowerShell. Verify the disk identity and set `$serial` to the
Windows serial number of the intended device. This command checks it again
on the same device handle before prompting.

```powershell
.\target\x86_64-pc-windows-msvc\release\sedutil-rs.exe inspect-lr0 --legacy-scsi-salt --serial $serial --json $device
```

Use the existing Admin1 password and its provisioning profile. The example
below uses historical credentials. Replace `--legacy-scsi-salt` with
`--device-serial-v1` for the devices newly provisioned by this tool.
The console prompt masks input and the CLI submits one authentication
attempt. A rejected attempt may count toward the device's lockout policy.
The CLI uses an Opal read-only session, reads columns 3 through 8 of the
global locking range and checks that the TPer acknowledges the session
close. Support for read-only sessions varies by firmware. On a device that
rejects the read-only session parameters, append `--compat-rw-session` to
explicitly request a read/write Opal session, as the reference CLI does.
The requested operation remains a GET of LR0. The command attempts one
session in the chosen mode and reports the mode as `session_mode`.

The `lr0` object contains `range_start`, `range_length`, and the read and
write enable and lock flags. The existing `discovery` object still describes
the drive-wide Discovery 0 state. On error, the command returns a nonzero
exit status and reports the failed stage or Opal status.

## Read locking ranges and MaxRanges

On a provisioned test disk, use the same serial and Admin1 credential as
for `inspect-lr0`.

```powershell
.\target\x86_64-pc-windows-msvc\release\sedutil-rs.exe inspect-locking --legacy-scsi-salt --serial $serial --json $device
.\target\x86_64-pc-windows-msvc\release\sedutil-rs.exe inspect-locking --legacy-scsi-salt --serial $serial --json $device --range 1
```

The CLI opens one authenticated session and reads `LockingInfo.MaxRanges`
followed by the selected Locking table rows. The JSON reports `max_ranges`
and an array of `ranges` indexed from LR0. LR0 is the global row and comes
in addition to the numbered rows counted by MaxRanges. An unfiltered scan
reads up to 256 rows including LR0. Specify `--range N` to read one row on
devices advertising more. `--compat-rw-session` selects the compatibility
session mode while the command reads the same cells.

## Provisioning and PSID Revert

Select the exact USB disk by serial in elevated PowerShell. These commands
read SCSI identity and Discovery 0 without opening an authenticated session.

```powershell
.\target\x86_64-pc-windows-msvc\release\sedutil-rs.exe provision-check --serial $serial --json $device
.\target\x86_64-pc-windows-msvc\release\sedutil-rs.exe psid-revert --dry-run --serial $serial --json $device
```

`provision-check` reports `discovery_checks_pass` and any `blockers`.
It checks for a synchronous TPer, an Opal V2 ComID, supported and inactive
locking, and a known Block SID state with SID matching MSID and SID
authentication unblocked. It also checks that the drive uses MSID as its
initial SID PIN. A passing result means the observed Discovery 0
state meets these checks. The command returns a JSON report even when checks
fail. Identity mismatches and transport errors return a nonzero exit status.

The PSID preview reports the target, its Opal transport capabilities, and
the destructive effect of a real revert. It takes no PSID and always
reports `psid_verified: false`. Discovery 0 alone does not establish that
the PSID authority is implemented.

The serial required for PSID confirmation is the serial reported by Windows.
Use the eye button next to **Série Windows** to view it. The order of the
characters can differ from the physical label. Enter the PSID from the label
in the separate PSID field.

`take-ownership` reads MSID in an unauthenticated Admin SP session, then
authenticates with it to set the new SID credential. `activate-locking-sp`
uses the current SID password and requires the Locking SP to be in
Manufactured-Inactive state. The desktop app asks for the same credentials.
Both operations validate Discovery 0 afterward. Use the same password and
profile for the initial Admin1 session after activation. These operations
do not configure LR0 lock bits or MBR shadowing.

```powershell
.\target\x86_64-pc-windows-msvc\release\sedutil-rs.exe take-ownership --device-serial-v1 --serial $serial --json $device
.\target\x86_64-pc-windows-msvc\release\sedutil-rs.exe activate-locking-sp --device-serial-v1 --serial $serial --json $device
```

**PSID Revert is destructive.** Use it only on an expendable or backed-up
disk. Take the verified disk offline in Windows before requesting the
revert. The CLI requires `--confirm-erase`, then asks you to type the exact
serial number and the PSID printed on the disk. The desktop app provides
the same confirmation in **Récupération**. The PSID is entered in a masked
field and passed directly to the disk. Neither the PSID nor MSID is included
in the JSON or journal. The tool leaves the disk offline and checks that
the reported locking state returned to its factory state. On an uncertain
result, inspect the disk before retrying.

```powershell
.\target\x86_64-pc-windows-msvc\release\sedutil-rs.exe psid-revert --confirm-erase --serial $serial --json $device
```

## Enable global locking range (LR0)

On a test disk with an active Locking SP, run this once if `inspect-lr0`
reports either locking-enable flag as false. Use the same physical disk
path and Windows serial number required by `inspect-lr0`.

```powershell
.\target\x86_64-pc-windows-msvc\release\sedutil-rs.exe enable-lr0-locking --legacy-scsi-salt --serial $serial --json $device
```

The command authenticates as Admin1 in a read/write session. It requires
an unlocked LR0, sets `ReadLockEnabled` and `WriteLockEnabled`, and reads
back the LR0 state before closing the session. It leaves the range unlocked
and keeps the current Windows disk state. If both flags are already set,
the report shows `changed: false`. On an ambiguous response, inspect LR0
before retrying.

## Unlock global locking range (LR0)

Select the intended USB disk in elevated PowerShell and set `$serial` to its
Windows serial number and `$device` to its physical drive path.

```powershell
.\target\x86_64-pc-windows-msvc\release\sedutil-rs.exe unlock-lr0 --legacy-scsi-salt --serial $serial --json $device
```

This command authenticates once as Admin1 in a read/write session. It reads
LR0 before sending a single Set of `ReadLocked` and `WriteLocked` to false.
It skips the Set when both bits are already clear. A second Get after Set
verifies both lock bits and the prior range geometry and locking-enable
settings before the CLI closes the session. It then brings the disk online
and refreshes its partition information, including when LR0 is already
unlocked. Windows applies its existing mount and drive letter policy. If
the Windows step fails, the error reports that the Opal unlock was verified.
The JSON reports `changed`, `lr0_before` and the verified `lr0` state.

On an ambiguous Set response or failed readback, inspect LR0 separately
before retrying. Authentication or Set is never resent automatically.
For hardware acceptance, verify that Windows can read the test volume and
compare the SHA-256 of a known witness file against its baseline digest.
For the Global Range, the Opal RangeStart and RangeLength table values are
both zero even though LR0 covers the user-addressable LBA range.

## Lock global locking range (LR0)

Use the same identity selection as for unlock and close files and
applications using the target disk.

```powershell
.\target\x86_64-pc-windows-msvc\release\sedutil-rs.exe lock-lr0 --legacy-scsi-salt --serial $serial --json $device
```

After authentication and the initial LR0 read, the command requires both
LR0 locking-enable flags to be set. It takes the identified disk offline
and verifies the Windows state on the same handle before any LR0 Set. It
changes only ReadLocked and WriteLocked to true, checks readback and closes
the session. The disk stays offline if a later Opal step fails. Inspect LR0
before bringing it back online after an ambiguous result.

For hardware acceptance, start with an online, unlocked disk and a verified
witness file. After `lock-lr0`, expect `changed: true`, both lock bits set
and the disk offline in Windows. A second lock should return `changed: false`.
After `unlock-lr0`, check that both bits are clear, Windows sees the disk
online and the witness file's SHA-256 matches. Avoid concurrent changes to
Windows disk state during the test.

### Manual Windows disk state

```powershell
.\target\x86_64-pc-windows-msvc\release\sedutil-rs.exe lock-lr0 --legacy-scsi-salt --serial $serial --json $device --no-auto-unmount
.\target\x86_64-pc-windows-msvc\release\sedutil-rs.exe unlock-lr0 --legacy-scsi-salt --serial $serial --json $device --no-auto-mount
```

With `--no-auto-unmount`, take the disk offline before running `lock-lr0`.
The command checks this before prompting and again before any LR0 Set.
With `--no-auto-mount`, bring the disk online yourself after a successful
`unlock-lr0`. Existing scripts can still pass `--auto-unmount` and
`--auto-mount` to request the default behavior explicitly.

## CI, release and maintenance

- Rust CI runs on branch pushes and PRs. It tests on Ubuntu and Windows,
  fuzzes the parser on Linux, checks both Cargo lockfiles against RustSec and
  the local dependency policy, and scans Rust and Actions workflows with
  CodeQL. The weekly run uses the default branch. Download the Windows x64
  ZIP with both executables and third-party notices from the run's Artifacts.
- The release job consumes the Windows ZIP from the same run after the
  tests, fuzzing and scans finish. A signed annotated tag matching the Cargo
  version triggers publication. The job verifies the tag signature through
  GitHub, verifies the checksum and attests the ZIP before creating the
  prerelease. Use `git tag -s` and push only the intended release tag.
- Enable Actions on the fork. Use this workflow as the advanced CodeQL
  setup. Disable the GitHub CodeQL default setup if it is active because it
  conflicts with SARIF uploads from this workflow. Enable Dependabot alerts
  and security updates in repository settings. Weekly version updates for
  Cargo and Actions use `.github/dependabot.yml` from the default branch and
  require opting into version updates on the fork. Configure push
  protection and require the tests and scans on the integration branch.
- Check provenance after downloading a published ZIP with
  `gh attestation verify <archive.zip> --repo Shaneosaure/sedutil`. Compare
  its SHA-256 with `SHA256SUMS.txt`.

## Project history and license

The Rust CLI and desktop app are licensed under [GPL-3.0-or-later](LICENSE.txt). The earlier
sedutil C++ implementation was developed by Bright Plaza Inc. (Copyright
2014–2017) and other contributors. Its source, build instructions and
notices remain available in the [historical tree](https://github.com/Shaneosaure/sedutil/tree/5af6caf6f73050dc689ade3cb63678d1bf81ea39).
The patched Windows C++ reference is available as [sedutil-win-v0.1.0-rc.1](https://github.com/Shaneosaure/sedutil/releases/tag/sedutil-win-v0.1.0-rc.1).

## Roadmap and acceptance criteria

| Milestone | Acceptance criterion |
| --- | --- |
| USB/SCSI inspection | The CLI reports the test T7's expected salt, ComID and Locking flags. |
| Authenticated inspection | Read LR0 with the existing Admin1 credential via masked input. Select the compatibility profile explicitly and bound authentication to one attempt. Test malformed Opal packet and token responses and timeouts using replay fixtures. |
| Lock and unlock | Verify the selected physical drive by identity. Complete a lock, USB power cycle and unlock with the test file's SHA-256 preserved. |
| Provision and PSID Revert | Gate destructive operations on the exact disk identity and confirmation. Verify the post-operation state and handle ambiguous completion without automatic retries. Validate on expendable media. |
| NVMe detection | Report Discovery 0 or the Windows probe error. Keep session operations on USB/SCSI. |
