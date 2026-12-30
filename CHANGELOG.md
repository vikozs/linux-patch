# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
semantic versioning.

## [1.1.0] - 2026-12-30

### Security
- Package names from the plan are validated and quoted before they reach the
  install script.
- Remote output is split on newlines only, so unusual characters in it cannot be
  mistaken for a section header.
- Hosts are matched by their full `user@host:port` label, and a host that is in
  the plan but not in the `-H` list is skipped and reported as `not_in_hosts`.

### Added
- `--install-timeout` (default 3600 seconds) for the install itself. A run that
  hits it is reported as `unknown_timeout`.

### Fixed
- A failed `check-update` is reported as a failure, not as zero pending updates.
  Missing security advisory data is reported too, and a security-only apply
  refuses to guess.
- `--reboot` reboots only after a successful install that created a new
  transaction, and waits for a new boot id instead of any answer over SSH.
- After a reboot timeout the remaining hosts really are left untouched and are
  listed as `not_attempted`.
- A plan made with `discover --security` stays security-only in apply.
- Package names that contain a dash and a digit, such as `java-17-openjdk`, are
  matched to their advisories.
- A timed-out run keeps the output received so far. With password sudo, the
  staged script goes to `/dev/shm` when possible, so a full `/tmp` no longer
  prevents a connection.

## [1.0.0] - 2026-07-31

Initial release.

### Added
- `discover` mode: collect pending updates per host, tag security advisories
  with severity, detect reboot-required, write a patch plan (JSON) and a
  formatted Excel report.
- `apply` mode: install updates from a plan with per-host confirmation,
  re-validating each host against live `dnf check-update` output before
  installing. Records the resulting transaction id.
- `--security` to restrict a plan and an apply to security-advisory packages.
- `--reboot`: opt-in, serialized reboots. Each host is rebooted and waited for
  before the next is touched; a host that does not return aborts the loop.
- `rollback` mode: `dnf history undo` for a single host and transaction.
- `report` mode: re-render an existing plan to Excel with no SSH.
- Shared `ssh_exec.py` transport and `xlsx_safe.py` Excel safety layer from the
  linux-audit family.
- Test suite covering the parsers, plan assembly, apply reconciliation, script
  generation, and report generation. GitHub Actions CI on Python 3.9-3.12.
