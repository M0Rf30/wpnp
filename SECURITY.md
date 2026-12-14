# Security policy

The crates in this workspace talk to untrusted peers on public networks. Bugs that let a remote
peer crash a process, exhaust its memory or CPU, read or write files outside the shared or
download folders, or impersonate another user are security issues.

## Reporting

Report privately through GitHub's "Report a vulnerability" button on the repository's Security
tab. Please do not open a public issue for it. Include the crate and version, what a remote peer
has to send, and what happens.

## Supported versions

Only the latest published release of each crate receives fixes.

## Scope notes

- The WPN "cipher" (`wpnp-cipher`) is an obfuscation layer required for compatibility. It gives
  no confidentiality or integrity, and reports that it can be broken are not vulnerabilities.
- OpenNap sends passwords in clear text by protocol design.
