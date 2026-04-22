# Network Device Password Hash Audit

This repository contains a Bash-based batch audit workflow for collecting password hash configuration from network devices, comparing the observed values with approved golden hashes, and producing an auditable CSV report plus raw command output.

The script supports both SSH key mode and interactive password mode. In password mode it prompts for the username and password at runtime instead of storing the password in repository files.

Start with [docs/network_hash_audit.md](/Users/yaoyao/Documents/myproject/check_sw-rt_secret_hash/docs/network_hash_audit.md) for the full usage guide.
