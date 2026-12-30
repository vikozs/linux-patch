# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
semantic versioning.

## [1.2.0] - 2026-12-30

### Added
- Exit code 3 when a host failed, was not reached or was left out, and 2 with a
  short message for a missing file.
- Results are written after every host, also when apply is interrupted.
- The report lists every security advisory of a package. The severity shown for
  the package is the highest one.
- `not_applied` in the results, for packages of a failed install.
- IPv6 addresses with a port in the host list: `[2001:db8::1]:2222`.

### Changed
- The prompt and the report name a host as in the host list. The name it reports
  is shown next to it.
- An unknown reboot state is shown as unknown, and hosts without advisory data are
  listed under Errors.
- Plan, results and report are readable by the owner only.

### Fixed
- Only packages that are still pending are installed. A planned package that was
  removed since no longer makes the host fail.
- The transaction id is recorded only if this run created it, so that a rollback
  cannot undo an unrelated change.
- Rows under "Obsoleting Packages" are not counted as updates, and a long package
  name on a line of its own is not lost.
- `python3` is not confused with `python3.11`.
- Output that was cut off is no longer taken for a full answer.
- `rollback` says why it failed, and refuses a `--txn` that is not a transaction id.
- Control characters from a host stopped the report, and reached the terminal.
- A host or user name that starts with `-` is refused.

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
