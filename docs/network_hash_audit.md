# Network Device Password Hash Audit

## What This Script Does

`scripts/audit_hash.sh` reads a device inventory CSV, logs into each device over SSH, runs fixed show commands per network OS, saves the raw command output under `raw/`, extracts the configured password hash from that output, compares it with a local golden file, and writes a summary report to `report.csv`.

It supports two SSH authentication modes:

- `key`: default mode for SSH key or agent-based login
- `password`: prompts for username/password at runtime, then reuses them for the full batch run

The parsing logic is intentionally strict:

- It only looks for the exact command output shapes documented below.
- It does not try to normalize or guess unsupported variants.
- It marks missing, redacted, and SSH failures explicitly so the CSV remains audit-friendly.

## Directory Layout

```text
.
├── docs/
│   └── network_hash_audit.md
├── examples/
│   ├── devices.csv
│   └── golden/
│       ├── eos_admin.txt
│       ├── eos_enable.txt
│       ├── iosxe_admin.txt
│       ├── iosxe_enable.txt
│       ├── iosxr_admin.txt
│       ├── iosxr_root.txt
│       └── nxos_admin.txt
├── scripts/
│   └── audit_hash.sh
└── .gitignore
```

## devices.csv Format

The inventory file must be a CSV with the header:

```csv
device,ip,os
```

Supported `os` values:

- `iosxr`
- `iosxe`
- `nxos`
- `eos`

Example:

```csv
device,ip,os
xr-edge-01,192.0.2.10,iosxr
xe-campus-01,192.0.2.20,iosxe
nx-core-01,192.0.2.30,nxos
eos-leaf-01,192.0.2.40,eos
```

## Golden File Format

Each golden file contains one approved hash value per line. Matching is a line-by-line exact string comparison against the extracted hash.

Mappings:

- `iosxr admin` -> `iosxr_admin.txt`
- `iosxr root` -> `iosxr_root.txt`
- `iosxe admin` -> `iosxe_admin.txt`
- `iosxe enable` -> `iosxe_enable.txt`
- `nxos admin` -> `nxos_admin.txt`
- `eos admin` -> `eos_admin.txt`
- `eos enable` -> `eos_enable.txt`

Do not store real secrets in the sample files under `examples/golden/`.

## Fixed Commands and Expected Output

The script uses only the following commands and output formats.

### iosxr

- Admin command: `show run username admin | include secret`
- Admin output: `secret 10 <hash value>`
- Root command: `show run username root | include secret`
- Root output: `secret 10 <hash value>`

### iosxe

- Admin command: `show run | section admin`
- Admin output: `username admin privilege 15 secret 9 <hash value>`
- Enable command: `show run | section enable secret`
- Enable output: `enable secret 9 <hash value>`

### nxos

- Admin command: `show run | section admin`
- Admin output: `username admin password 5 <hash value> role network-admin`

### eos

- Admin command: `show running-config | include ^username admin\b`
- Admin output: `username admin privilege 15 role network-admin secret sha512 <hash value>`
- Enable command: `show run section enable password`
- Enable output: `enable password sha512 <hash value>`

## Environment Variables

The script supports these environment variables:

- `AUTH_MODE`: SSH authentication mode, `key` or `password`. Defaults to `key`.
- `AUDIT_USER`: SSH username. Prompted when empty.
- `AUDIT_PASSWORD`: Optional password for `password` mode. Interactive prompt is recommended so the password does not need to be exported or stored.
- `SSH_LEGACY_COMPAT`: Set to `1` to allow legacy SSH algorithms such as `diffie-hellman-group14-sha1` and `ssh-rsa` for older devices.
- `RAW_DIR`: Raw command output directory. Defaults to `raw`.
- `GOLDEN_DIR`: Golden hash directory. Defaults to `examples/golden`.
- `REPORT`: Output CSV path. Defaults to `report.csv`.

The default inventory file path is `devices.csv`. You can also pass a CSV path as the first argument.

## Authentication Modes

### Key Mode

Default:

```bash
AUDIT_USER=netaudit ./scripts/audit_hash.sh examples/devices.csv
```

This mode keeps `BatchMode=yes` and is intended for SSH keys or `ssh-agent`.

### Password Mode

Interactive prompt:

```bash
./scripts/audit_hash.sh --auth-mode password examples/devices.csv
```

or:

```bash
./scripts/audit_hash.sh --prompt-password examples/devices.csv
```

When `AUDIT_USER` is empty, the script prompts for the username. In password mode it also prompts for the password with hidden input. The password is kept only in the running shell process and is not written to `devices.csv`, `report.csv`, `raw/`, or any repository file.

## Run Command

Minimal example from the repository root:

```bash
AUDIT_USER=netaudit GOLDEN_DIR=examples/golden ./scripts/audit_hash.sh examples/devices.csv
```

Password-mode example:

```bash
GOLDEN_DIR=examples/golden ./scripts/audit_hash.sh --prompt-password examples/devices.csv
```

Password-mode example for older SSH devices:

```bash
AUDIT_USER=admin AUDIT_PASSWORD=lab123 SSH_LEGACY_COMPAT=1 ./scripts/audit_hash.sh --auth-mode password devices.csv
```

Using the default input filename:

```bash
cp examples/devices.csv devices.csv
AUDIT_USER=netaudit ./scripts/audit_hash.sh
```

## Output

### Raw Output

The script writes the complete device response for each check to `raw/<device>.<check>.txt`.

Examples:

- `raw/xr-edge-01.admin.txt`
- `raw/xr-edge-01.root.txt`
- `raw/xe-campus-01.enable.txt`

### report.csv

Header:

```csv
device,ip,os,check,observed,status
```

Sample:

```csv
device,ip,os,check,observed,status
xr-edge-01,192.0.2.10,iosxr,admin,$6$abc123,PASS
xr-edge-01,192.0.2.10,iosxr,root,REDACTED,REDACTED
xe-campus-01,192.0.2.20,iosxe,enable,SSH_ERROR,SSH_ERROR
```

## report.csv Status Values

- `PASS`: A hash was extracted and matched a line in the mapped golden file.
- `FAIL`: A hash was extracted but did not match any line in the mapped golden file.
- `MISSING`: The expected configuration line was not found, or the extracted token was empty/invalid for the strict format.
- `REDACTED`: The device returned `redacted` or a string of asterisks instead of a usable hash.
- `SSH_ERROR`: The SSH command failed for that device/check. The raw output file still captures the command error text.
- `NO_GOLDEN`: A usable hash was extracted, but the mapped golden file was missing or empty.
- `SKIP`: The row was skipped, typically because the CSV line was malformed or the OS value was unsupported.

## Minimal Example

1. Populate the golden placeholder files with approved hashes.
2. Update `examples/devices.csv` with your device IPs.
3. Run:

```bash
AUDIT_USER=netaudit GOLDEN_DIR=examples/golden ./scripts/audit_hash.sh examples/devices.csv
```

4. Review:

- `report.csv` for the summary
- `raw/` for the original command output kept for audit evidence

## Known Limitations

- If the device returns `redacted` or only asterisks, the script cannot do a precise hash comparison and reports `REDACTED`.
- The parser is intentionally strict and only recognizes the documented fixed formats. Slightly different device output will be treated as `MISSING`.
- The script expects SSH reachability. Key mode is designed for non-interactive SSH login, while password mode prompts once and reuses the supplied credentials for the batch.
- Password mode relies on OpenSSH `SSH_ASKPASS` support. This is standard on Linux systems with OpenSSH, but should still be validated in your target environment.
- Some older devices require legacy SSH algorithms that are disabled by default on newer Linux distributions. Use `SSH_LEGACY_COMPAT=1` only when needed because it lowers SSH security for that run.
