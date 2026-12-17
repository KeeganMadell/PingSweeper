# Net Sentinel

Net Sentinel is a Windows 10/11 command-line LAN host discovery and monitoring
tool. It uses Windows `ping` without requiring administrator rights and keeps
its scanning logic separate from the CLI so a later GUI can reuse the core.

> Only scan networks you own or have permission to test. ICMP-filtered devices
> may not respond, so an unresponsive host is not proof that a device is absent.

## Requirements and installation

- Windows 10 or 11
- Python 3.11 or newer
- No third-party runtime packages

From the project directory, create and activate a virtual environment, then
install the project:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install .
```

To install the test dependency and run the test suite:

```powershell
python -m pip install ".[test]"
python -m pytest
```

You can also run the script directly without installing:

```powershell
python .\net_sentinel.py --help
```

## Usage

When no target is supplied, Net Sentinel discovers an active IPv4 adapter and
scans its subnet. If multiple adapters are eligible (for example, a VPN and a
physical adapter), select one explicitly:

```powershell
net-sentinel
net-sentinel --list-interfaces
net-sentinel --interface "Wi-Fi"
```

Targets can be individual IPv4 addresses, CIDRs, inclusive ranges, or a
comma-separated mix:

```powershell
net-sentinel 192.168.1.25
net-sentinel 192.168.1.0/24
net-sentinel 192.168.1.10-50
net-sentinel 192.168.1.1,192.168.1.10-20,10.0.0.0/30
```

Common options:

```text
--workers 100             Maximum concurrent pings (1-512)
--timeout 1.0             Seconds per ping attempt (0.05-60)
--retries 1               Additional attempts after the first
--ports                   Check common TCP ports on responsive hosts
--ports 22,80,443         Check only the listed TCP ports
--watch 30                Repeat every 30 seconds; report changes only
--csv results.csv         Export results as CSV
--json results.json       Export results as JSON
--text results.txt        Export a readable table
--label MAC=NAME          Save a friendly device label
--verbose                 Show diagnostic logging
```

Networks larger than `/16` produce a warning and require `--allow-large`.
Scans are capped at one million addresses. Target parsing supports `/31` and
`/32` networks; the normal network and broadcast addresses are excluded for
larger subnets.

Device history is stored at `%APPDATA%\NetSentinel\devices.json`, keyed by MAC
address. Labels can be set while scanning, for example:

```powershell
net-sentinel 192.168.1.0/24 --label "00-1B-63-00-00-01=Office printer"
```

The device diff reports newly seen devices, devices that went offline, devices
that returned, and IP changes. A scan interrupted with Ctrl+C retains completed
results and does not mark unscanned devices offline.

### Example output

```text
Scanning 254 target(s)...
[+] 192.168.1.1 responded
Progress: 254/254
IP             RTT ms  TTL  OS GUESS  MAC                VENDOR  HOSTNAME  PORTS  LABEL
-------------  ------  ---  --------  -----------------  ------  --------  -----  -----
192.168.1.1    1.2     64   Linux/Unix 00:1B:63:00:00:01  Apple   router    80     Gateway

1 host(s) responded; 254/254 target(s) completed.
```

## Design and limitations

- Adapter details come from structured Windows PowerShell
  `Get-NetIPConfiguration` output. Ambiguous adapter selection is reported
  rather than silently guessing.
- A host counts as live only when the ping output contains a valid TTL echo
  reply and the command exits successfully. Because response text varies by
  Windows language, successful replies that omit the standard TTL marker may
  not be recognized.
- RTT and TTL-based OS family are approximate. TTL guesses cannot identify an
  operating system reliably.
- Hostnames use reverse DNS first and NetBIOS as a fallback. MAC addresses are
  read from the local ARP cache and may be unavailable across routed networks.
- Vendor lookup uses a small bundled offline OUI table. Unknown OUIs remain
  blank; no online lookup is performed.
- Port checks are optional, limited to TCP connect attempts, and do not exploit
  or authenticate to services.
- Watch mode can only identify a device by MAC when the ARP cache provides one.

## Build a single-file executable

Install PyInstaller and build from PowerShell in the project directory:

```powershell
python -m pip install pyinstaller
pyinstaller --onefile --name NetSentinel `
  --add-data "lanternsweep\core\oui.json;lanternsweep\core" `
  net_sentinel.py
```

The executable is written to `dist\NetSentinel.exe`. Run
`dist\NetSentinel.exe --help` to inspect its options.

## Project layout

```text
lanternsweep/
  cli/                 Arguments, progress, watch workflow
  core/                Targets, adapters, scanner, enrichment, storage, reports
tests/                 Offline unit tests
net_sentinel.py        Script entry point
pyproject.toml         Packaging and test configuration
```
