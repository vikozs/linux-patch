#!/usr/bin/env python3
"""
linux_patch.py: staged dnf patch management across a RHEL 9 fleet.

Fourth tool in the family (linux-audit, linux-harden, linux-diskspace). Reuses
ssh_exec.py (transport) and xlsx_safe.py (Excel safety).

Three modes:

    discover   SSH the fleet, collect pending updates, tag security advisories,
               detect reboot-required. Write a patch plan (JSON) and a report
               (xlsx). Changes nothing.

    apply      Consume a plan, RE-VALIDATE every host against live state (plans
               go stale), install the still-pending updates with per-host
               confirmation, optionally reboot (serialized, opt-in).

    rollback   Undo a single host's patch transaction (dnf history undo).

    report     Re-render an existing plan to xlsx. No SSH. (used by CI smoke)

Safety
------
  * apply re-runs `dnf check-update` before installing: the plan is a candidate
    list, never a licence to install blindly.
  * reboot is report-only by default. --reboot opts in, one host at a time,
    waiting for each to return before touching the next. One host failing to
    come back aborts the reboot loop; the rest of the fleet is left alone.
  * a dnf error on one host is data, not a crash: that host is flagged and the
    fleet carries on.

Run artifacts (plan JSON, xlsx) describe your infrastructure. Keep them out of
version control, see .gitignore.
"""

import argparse
import copy
import datetime as _dt
import json
import os
import re
import stat
import sys
import time

from ssh_exec import SSHConfig, host_label, parse_hosts, run_fleet, run_one

__version__ = "1.2.0"
BUILD = "2026-12-30.1.2.0"

PLAN_SCHEMA = "linux-patch.update-plan"
RESULT_SCHEMA = "linux-patch.patch-result"
SCHEMA_VERSION = "1.1"

EXIT_OK, EXIT_USAGE, EXIT_INCOMPLETE, EXIT_INTERRUPTED = 0, 2, 3, 130

# ---------------------------------------------------------------------------
# Remote collector
# ---------------------------------------------------------------------------
# One script, one round trip. Sections are fenced with unambiguous markers so
# the parser never has to guess where dnf's chatter ends. dnf check-update
# exits 100 when updates exist, so we swallow its rc explicitly.

# Rows of `check-update`: name.arch, version, repo. dnf puts a long name on a line
# of its own, and ends with the packages that would replace others. Those rows
# name installed packages, not updates.
_ROWS = r"""rows() {
  awk '/^Obsoleting/ {exit}
       /^(Last|Security)/ {next}
       NF==1 {held=$1; next}
       held != "" && NF==2 {print held"|"$1"|"$2}
       {held=""}
       NF>=3 {print $1"|"$2"|"$3}'
}
"""

DISCOVER_SCRIPT = r"""
set -u
export LC_ALL=C          # the output is parsed
""" + _ROWS + r"""
PM=dnf; command -v dnf >/dev/null 2>&1 || PM=yum
echo "===FACTS==="
echo "hostname=$(hostname -f 2>/dev/null || hostname)"
echo "distro=$( (. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME") || echo unknown)"
echo "pm=$PM"
echo "===UPDATES==="
# columns: name.arch  version-release  repo  (exit 100 = updates present)
pending=$($PM -q check-update 2>/dev/null); check_rc=$?
printf '%s\n' "$pending" | rows
echo "===SECURITY==="
# advisory  severity/type  package.arch
advisories=$($PM -q updateinfo list security 2>/dev/null); secinfo_rc=$?
printf '%s\n' "$advisories" | awk 'NF>=3 {print $1"|"$2"|"$3}'
echo "===CHECK==="
echo "check_rc=$check_rc"
echo "secinfo_rc=$secinfo_rc"
if [ "$check_rc" -ne 0 ] && [ "$check_rc" -ne 100 ]; then
  echo "check_err=$($PM -q check-update 2>&1 >/dev/null | tail -n 3 | tr '\n' ' ')"
fi
echo "===REBOOT==="
if command -v needs-restarting >/dev/null 2>&1; then
  if needs-restarting -r >/dev/null 2>&1; then echo "reboot_required=0"; else echo "reboot_required=1"; fi
else
  echo "reboot_required=unknown"
fi
echo "===HISTORY==="
# most recent transaction id, for reference
$PM -q history list 2>/dev/null | awk '/^ *[0-9]+ / {print $1; exit}'
echo "===END==="
"""


def build_install_script(packages, security_only, do_reboot):
    """Build the apply-side script for one host.

    Re-validates against live check-update, installs only the intersection of
    the plan and what is still pending, records the resulting transaction id,
    and (optionally) schedules a reboot AFTER emitting output so the report is
    captured before the host drops.

    The reboot runs only when the install succeeded and produced a new
    transaction. boot_id is reported so the caller can prove the host really
    went down and came back.
    """
    sec = "--security " if security_only else ""
    # Space-joined, shell-quoted package names.
    pkgs = " ".join(_shquote(p) for p in packages)
    if not packages:
        raise ValueError("no packages to install")
    reboot = ""
    if do_reboot:
        # nohup so the reboot survives our ssh channel closing; delay lets our
        # stdout flush and the ssh session return cleanly first.
        reboot = (
            '\nif [ "$install_rc" -eq 0 ] && [ "$txn_after" != "$txn_before" ]; then\n'
            '  echo "===REBOOT-SCHEDULED==="\n'
            '  nohup sh -c "sleep 3; systemctl reboot" >/dev/null 2>&1 &\n'
            'fi'
        )
    return "set -u\nexport LC_ALL=C          # the output is parsed\n" + _ROWS + r"""
PM=dnf; command -v dnf >/dev/null 2>&1 || PM=yum
last_txn() { $PM -q history list 2>/dev/null | awk '/^ *[0-9]+ / {print $1; exit}'; }
echo "===BOOTID==="
cat /proc/sys/kernel/random/boot_id 2>/dev/null
echo "===PRECHECK==="
# still-pending set, live
pending=$($PM -q %(sec)scheck-update 2>/dev/null); check_rc=$?
pending=$(printf '%%s\n' "$pending" | rows | cut -d'|' -f1)
printf '%%s\n' "$pending"
names=$(printf '%%s\n' "$pending" | sed 's/\.[^.]*$//')
todo=()
for p in %(pkgs)s; do
  if printf '%%s\n' "$names" | grep -qxF -- "$p"; then todo+=("$p"); fi
done
txn_before=$(last_txn)
echo "===INSTALL==="
if [ "$check_rc" -ne 0 ] && [ "$check_rc" -ne 100 ]; then
  install_rc=1
  echo "check-update failed (rc $check_rc), nothing installed"
  $PM -q check-update 2>&1 >/dev/null | tail -n 3
elif [ "${#todo[@]}" -eq 0 ]; then
  install_rc=0
  echo "nothing to do"
else
  $PM -y %(sec)supdate "${todo[@]}" </dev/null 2>&1
  install_rc=$?
fi
echo "install_rc=$install_rc"
echo "===TXN==="
txn_after=$(last_txn)
# only a transaction of this run: this is what gets fed to rollback
if [ "$txn_after" != "$txn_before" ]; then echo "$txn_after"; fi
echo "===POSTREBOOT==="
if command -v needs-restarting >/dev/null 2>&1; then
  if needs-restarting -r >/dev/null 2>&1; then echo "reboot_required=0"; else echo "reboot_required=1"; fi
else
  echo "reboot_required=unknown"
fi%(reboot)s
echo "===END==="
""" % {"sec": sec, "pkgs": pkgs, "reboot": reboot}


def build_rollback_script(txn):
    return r"""
set -u
PM=dnf; command -v dnf >/dev/null 2>&1 || PM=yum
echo "===ROLLBACK==="
$PM -y history undo %(txn)s </dev/null 2>&1
echo "rollback_rc=$?"
echo "===END==="
""" % {"txn": _shquote(str(txn))}


TXN_ID = re.compile(r"\d+|last(-\d+)?")
RPM_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._+-]*")


def _shquote(s):
    if re.fullmatch(r"[A-Za-z0-9._+:@%/-]+", s or ""):
        return s
    return "'" + str(s).replace("'", "'\\''") + "'"


# ---------------------------------------------------------------------------
# Parsers (pure, fully unit tested against captured dnf output)
# ---------------------------------------------------------------------------

def split_sections(stdout):
    """Split fenced collector output into {section: [lines]}.

    Tolerant of leading sudo/ssh noise before the first fence.
    """
    out = {}
    cur = None
    for line in stdout.split("\n"):     # splitlines() also breaks on \f, U+0085...
        m = re.match(r"^===([A-Z-]+)===$", line.strip())
        if m:
            name = m.group(1)
            cur = name
            out.setdefault(cur, [])
            continue
        if cur is not None:
            out[cur].append(line)
    return out


def parse_facts(lines):
    facts = {}
    for line in lines:
        if "=" in line:
            k, v = line.split("=", 1)
            facts[k.strip()] = v.strip()
    return facts


def parse_updates(lines):
    """[{name, arch, version, repo}] from `name.arch|version|repo` rows."""
    out = []
    for line in lines:
        parts = line.split("|")
        if len(parts) != 3:
            continue
        na, ver, repo = (p.strip() for p in parts)
        if not na or not ver:
            continue
        name, _, arch = na.rpartition(".")
        if not name:  # no dot: treat whole token as name
            name, arch = na, ""
        out.append({"name": name, "arch": arch, "version": ver, "repo": repo})
    return out


SEVERITIES = ("Critical", "Important", "Moderate", "Low")


def _severity_rank(sev):
    return SEVERITIES.index(sev) if sev in SEVERITIES else len(SEVERITIES)


def parse_security(lines):
    """{package_name: [(advisory, severity), ...]}, the most severe first.

    updateinfo rows look like: `RHSA-2024:1234 Important/Sec. openssl.x86_64`.
    Severity is the token before the first '/'.
    """
    out = {}
    for line in lines:
        parts = line.split("|")
        if len(parts) != 3:
            continue
        adv, sev, pkg = (p.strip() for p in parts)
        sev = sev.split("/", 1)[0]
        name = pkg.rsplit(".", 1)[0] if "." in pkg else pkg
        # Strip [epoch:]version-release from a full nevra. Work from the right:
        # names such as java-17-openjdk contain "-<digit>" themselves.
        m = re.match(r"(.+)-\d[^-]*-\d[^-]*$", name)
        if m:
            name = m.group(1)
        if (adv, sev) not in out.setdefault(name, []):
            out[name].append((adv, sev))
    return {n: sorted(advs, key=lambda x: _severity_rank(x[1]))
            for n, advs in out.items()}


def parse_reboot(lines):
    for line in lines:
        if line.startswith("reboot_required="):
            v = line.split("=", 1)[1].strip()
            return {"0": False, "1": True}.get(v, None)
    return None


def parse_history_id(lines):
    for line in lines:
        s = line.strip()
        if s.isdigit():
            return int(s)
    return None


def host_record(res):
    """Turn one discover Result into a per-host plan record."""
    def failed(error):
        return {"host": res.host, "reachable": False, "error": error,
                "facts": {}, "updates": [], "reboot_required": None,
                "counts": {"total": 0, "security": 0}}

    if not res.ok:
        return failed(res.error)
    sec = split_sections(res.stdout)
    if "END" not in sec:
        return failed("the output was cut off")
    facts = parse_facts(sec.get("FACTS", []))
    check = parse_facts(sec.get("CHECK", []))
    if check.get("check_rc", "0") not in ("0", "100"):
        # Zero updates here would read as "fully patched". It is unknown.
        return failed("check-update failed (rc %s): %s" % (
            check["check_rc"], check.get("check_err") or "no detail"))
    updates = parse_updates(sec.get("UPDATES", []))
    secmap = parse_security(sec.get("SECURITY", []))
    for u in updates:
        advs = secmap.get(u["name"], [])
        u["security"] = bool(advs)
        u["advisory"], u["severity"] = advs[0] if advs else (None, None)
        u["advisories"] = [{"id": i, "severity": s} for i, s in advs]
    nsec = sum(1 for u in updates if u["security"])
    return {
        "host": res.host,
        "hostname": facts.get("hostname") or res.host,
        "reachable": True,
        "error": None,
        "security_unknown": check.get("secinfo_rc", "0") != "0",
        "facts": facts,
        "reboot_required": parse_reboot(sec.get("REBOOT", [])),
        "last_txn": parse_history_id(sec.get("HISTORY", [])),
        "updates": sorted(updates, key=lambda u: (not u["security"], u["name"])),
        "counts": {"total": len(updates), "security": nsec},
    }


def parse_apply_result(res, planned):
    """Interpret an apply Result against the host's planned package list.

    Reconciliation happens here: only packages still in the live PRECHECK set
    were eligible; anything in the plan but absent from PRECHECK is reported as
    already-current (drift since discover), not failed.
    """
    if not res.ok:
        return {"host": res.host, "reachable": False, "error": res.error,
                "status": ("unknown_timeout"
                           if (res.error or "").startswith("timed out")
                           else "unreachable"), "applied": [], "skipped_current": [],
                "txn": None, "reboot_required": None, "rebooted": False}
    sec = split_sections(res.stdout)
    live_pending = {l.strip() for l in sec.get("PRECHECK", []) if l.strip()}
    planned_names = [p["name"] for p in planned]
    # rows are name.arch, and a name may have a dot of its own (python3.11)
    live_names = {lp.rpartition(".")[0] for lp in live_pending}
    eligible = [n for n in planned_names if n in live_names]
    already = [n for n in planned_names if n not in live_names]
    install = sec.get("INSTALL", [])
    rc = None
    for line in install:
        m = re.match(r"install_rc=(\d+)", line.strip())
        if m:
            rc = int(m.group(1))
    txn = parse_history_id(sec.get("TXN", []))
    reboot_req = parse_reboot(sec.get("POSTREBOOT", []))
    rebooted = "REBOOT-SCHEDULED" in sec
    boot_id = next((l.strip() for l in sec.get("BOOTID", []) if l.strip()), None)
    error = None
    if "END" not in sec:
        error = "the output was cut off"
        rc = None
    status = "applied" if rc == 0 else "failed"
    if rc == 0 and not eligible:
        status = "already_current"
    return {"host": res.host, "reachable": True, "error": error,
            "status": status, "applied": eligible if rc == 0 else [],
            "not_applied": [] if rc == 0 else eligible, "skipped_current": already,
            "install_rc": rc, "txn": txn, "reboot_required": reboot_req,
            "rebooted": rebooted, "boot_id": boot_id,
            "detail": "\n".join(install).strip()[:4000]}


# ---------------------------------------------------------------------------
# Plan assembly / IO
# ---------------------------------------------------------------------------

def _now():
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


def build_plan(records, security_only=False):
    hosts_ok = [r for r in records if r["reachable"]]
    items = sum(r["counts"]["total"] for r in hosts_ok)
    sec = sum(r["counts"]["security"] for r in hosts_ok)
    need_reboot = sum(1 for r in hosts_ok if r["reboot_required"])
    return {
        "schema": PLAN_SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "generated": _now(),
        "generator": {"tool": "linux-patch", "version": __version__, "build": BUILD},
        "options": {"security_only": security_only},
        "summary": {
            "hosts_total": len(records),
            "hosts_reachable": len(hosts_ok),
            "hosts_failed": len(records) - len(hosts_ok),
            "updates_total": items,
            "updates_security": sec,
            "hosts_reboot_required": need_reboot,
            "hosts_reboot_unknown": sum(1 for r in hosts_ok
                                        if r["reboot_required"] is None),
            "hosts_advisories_unknown": sum(1 for r in hosts_ok
                                            if r.get("security_unknown")),
        },
        "hosts": records,
    }


def make_private(path):
    """Create `path` for the owner only, or take the others' rights away.

    The files list what is missing on which host. Devices such as /dev/stdout are
    left alone.
    """
    fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
    try:
        if stat.S_ISREG(os.fstat(fd).st_mode):
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def write_plan(path, plan):
    make_private(path)
    with open(path, "w") as fh:
        json.dump(plan, fh, indent=2)
        fh.write("\n")


def load_plan(path):
    try:
        with open(path) as fh:
            plan = json.load(fh)
    except json.JSONDecodeError as e:
        raise ValueError("%s is not valid JSON: %s" % (path, e))
    if not isinstance(plan, dict) or plan.get("schema") != PLAN_SCHEMA:
        raise ValueError("not a %s file: %s" % (PLAN_SCHEMA, path))
    try:
        ok = all(isinstance(h["host"], str) and h["host"]
                 and all(isinstance(u["name"], str) for u in h["updates"])
                 for h in plan["hosts"] if h["reachable"] or h["host"])
    except (KeyError, TypeError):
        ok = False
    if not ok:
        raise ValueError("%s is not a complete plan" % path)
    return plan


# ---------------------------------------------------------------------------
# Excel report
# ---------------------------------------------------------------------------

NAVY = "1F3864"
HIGH = "C00000"
MED = "ED7D31"
LOW = "FFC000"
GOOD = "70AD47"
RULE = "D9D9D9"
PALE = "E2EFDA"

SEV_FILL = {
    "Critical": (HIGH, "FFFFFF"),
    "Important": (MED, "FFFFFF"),
    "Moderate": (LOW, "000000"),
    "Low": (PALE, "000000"),
}


def write_report(path, plan):
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from xlsx_safe import clean, guard, safe_sheet_name, sweep, verify

    wb = Workbook()
    used = set()

    def sheet(title):
        ws = wb.create_sheet(safe_sheet_name(title, used))
        return ws

    def header(ws, cols):
        ws.append(cols)
        for c in ws[1]:
            c.font = Font(bold=True, color="FFFFFF")
            c.fill = PatternFill("solid", fgColor=NAVY)
            c.alignment = Alignment(vertical="top", wrap_text=True)
        ws.freeze_panes = "A2"

    def row(ws, values):
        ws.append([clean(v) for v in values])
        for c in ws[ws.max_row]:
            guard(c)

    # Hosts are named as in the host list: what a machine calls itself may be
    # empty, or the same on two machines.
    hosts = plan["hosts"]
    ok = [h for h in hosts if h["reachable"]]

    # Summary
    ws = wb.active
    ws.title = safe_sheet_name("Summary", used)
    header(ws, ["Host", "Reported name", "Distro", "Updates", "Security",
                "Reboot needed"])
    for h in sorted(ok, key=lambda x: -x["counts"]["total"]):
        row(ws, [h["host"], h["hostname"], h["facts"].get("distro", ""),
                 h["counts"]["total"],
                 "unknown" if h.get("security_unknown") else h["counts"]["security"],
                 {True: "yes", False: "no"}.get(h["reboot_required"], "unknown")])
        if h["counts"]["security"] or h.get("security_unknown"):
            ws.cell(ws.max_row, 5).fill = PatternFill("solid", fgColor=MED)
            ws.cell(ws.max_row, 5).font = Font(color="FFFFFF")
        if h["reboot_required"] is not False:
            ws.cell(ws.max_row, 6).fill = PatternFill("solid", fgColor=LOW)

    # Pending Updates
    ws = sheet("Pending Updates")
    header(ws, ["Host", "Package", "Arch", "Available", "Repo", "Security", "Severity"])
    for h in ok:
        for u in h["updates"]:
            row(ws, [h["host"], u["name"], u.get("arch", ""), u["version"],
                     u.get("repo", ""), "yes" if u["security"] else "",
                     u.get("severity") or ""])
            if u["security"]:
                fill, font = SEV_FILL.get(u.get("severity"), (MED, "FFFFFF"))
                cell = ws.cell(ws.max_row, 6)
                cell.fill = PatternFill("solid", fgColor=fill)
                cell.font = Font(color=font)

    # Security Advisories
    ws = sheet("Security Advisories")
    header(ws, ["Host", "Advisory", "Severity", "Package", "Available"])
    for h in ok:
        for u in h["updates"]:
            if u["security"]:
                for adv in u.get("advisories") or [
                        {"id": u.get("advisory"), "severity": u.get("severity")}]:
                    row(ws, [h["host"], adv["id"] or "", adv["severity"] or "",
                             u["name"], u["version"]])

    # Reboot Required
    ws = sheet("Reboot Required")
    header(ws, ["Host", "Distro", "Pending updates"])
    for h in ok:
        if h["reboot_required"]:
            row(ws, [h["host"], h["facts"].get("distro", ""), h["counts"]["total"]])

    # Errors
    ws = sheet("Errors")
    header(ws, ["Host", "Error"])
    for h in hosts:
        if not h["reachable"]:
            row(ws, [h["host"], h.get("error") or "unreachable"])
            for c in ws[ws.max_row]:
                c.fill = PatternFill("solid", fgColor=HIGH)
                c.font = Font(color="FFFFFF")
        elif h.get("security_unknown"):
            row(ws, [h["host"], "security advisory data was not available"])

    # About
    ws = sheet("About")
    s = plan["summary"]
    about = [
        ("Tool", "linux-patch %s" % __version__),
        ("Build", plan["generator"].get("build", BUILD)),
        ("Generated", plan["generated"]),
        ("Hosts total", s["hosts_total"]),
        ("Hosts reachable", s["hosts_reachable"]),
        ("Hosts failed", s["hosts_failed"]),
        ("Updates total", s["updates_total"]),
        ("Security updates", s["updates_security"]),
        ("Hosts needing reboot", s["hosts_reboot_required"]),
        ("Hosts with unknown reboot state", s.get("hosts_reboot_unknown", "")),
        ("Security-only plan", str(plan.get("options", {}).get("security_only", False))),
        ("Note", "check-update output is a candidate list; apply re-validates "
                 "against live state before installing."),
    ]
    for k, v in about:
        row(ws, [k, v])
    ws.column_dimensions["A"].width = 22
    ws.column_dimensions["B"].width = 70

    for w in wb.worksheets:
        for col in "ABCDEFG":
            if w[col + "1"].value:
                w.column_dimensions[col].width = max(
                    w.column_dimensions[col].width or 0, 16)

    swept = sweep(wb)
    make_private(path)
    wb.save(path)
    bad = verify(path)
    if bad:
        raise RuntimeError("report has formula cells after sweep: %s" % bad)
    return swept


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def printable(msg):
    """Names and errors come from remote machines, so anything that could drive
    the terminal is shown as an escape instead."""
    return "".join(c if c.isprintable() or c == "\n"
                   else c.encode("unicode_escape").decode() for c in str(msg))


def say(msg):
    print(printable(msg).encode("utf-8", "backslashreplace").decode(),
          file=sys.stderr, flush=True)


def do_discover(hosts, cfg, args):
    say("linux-patch %s [build %s]: discover, %d host(s)"
        % (__version__, BUILD, len(hosts)))
    records = []
    for res in run_fleet(hosts, DISCOVER_SCRIPT, cfg, workers=args.workers):
        rec = host_record(res)
        records.append(rec)
        if rec["reachable"]:
            say("  %-40s %3d updates (%d security)%s"
                % (res.host, rec["counts"]["total"], rec["counts"]["security"],
                   {True: "  reboot-required", None: "  reboot state unknown"}.get(
                       rec["reboot_required"], "")))
            if rec["security_unknown"]:
                say("    ERROR: security advisory data was not available")
        else:
            say("  %-40s FAILED: %s" % (res.host, rec["error"]))
    records.sort(key=lambda r: (not r["reachable"], -r["counts"]["total"]))
    plan = build_plan(records, security_only=args.security)
    write_plan(args.plan, plan)
    write_report(args.output, plan)
    s = plan["summary"]
    say("\nPlan:   %s" % args.plan)
    say("Report: %s" % args.output)
    say("Totals: %d updates across %d hosts, %d security, %d need reboot, "
        "%d reboot state unknown"
        % (s["updates_total"], s["hosts_reachable"], s["updates_security"],
           s["hosts_reboot_required"], s["hosts_reboot_unknown"]))
    return plan


def _confirm(prompt, force):
    if force:
        return True
    try:
        return input(printable(prompt) + " [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def wait_for_host(host, cfg, old_boot_id, timeout=600, interval=10):
    """Poll until the host answers with a NEW boot id, or timeout.

    Answering alone proves nothing: the reboot is delayed a few seconds, so the
    old kernel is still up when the first probe lands.
    """
    if not old_boot_id:
        return False
    deadline = time.time() + timeout
    probe = SSHConfig(user=cfg.user, port=cfg.port, identity=cfg.identity,
                      escalate="none", host_key_checking=cfg.host_key_checking,
                      ssh_opts=cfg.ssh_opts, connect_timeout=8, cmd_timeout=15)
    probe.ssh_pass = cfg.ssh_pass
    while time.time() < deadline:
        r = run_one(host, "cat /proc/sys/kernel/random/boot_id", probe)
        lines = r.stdout.split() if r.ok else []
        if lines and lines[-1] != old_boot_id:
            return True
        time.sleep(interval)
    return False


def _untouched(rec, status, error=None):
    return {"host": rec["host"], "reachable": None, "error": error,
            "status": status, "applied": [], "skipped_current": [],
            "txn": None, "reboot_required": None, "rebooted": False}


def do_apply(plan, hosts, cfg, args):
    # A plan made with `discover --security` stays security-only.
    security = bool(args.security
                    or plan.get("options", {}).get("security_only"))
    say("linux-patch %s [build %s]: apply%s%s"
        % (__version__, BUILD, ", security-only" if security else "",
           ", reboot" if args.reboot else ""))
    by_label = {host_label(h): h for h in hosts}
    install_cfg = copy.copy(cfg)
    install_cfg.cmd_timeout = max(cfg.cmd_timeout, args.install_timeout)
    results = []
    # Written first, so that a path that cannot be written stops the run here, and
    # after every host, so that an interruption loses nothing.
    _write_results(args.results, plan, results, mode="apply")
    try:
        _apply_hosts(plan, results, by_label, security, cfg, install_cfg, args)
    finally:
        _write_results(args.results, plan, results, mode="apply")
        say("Results: %s" % args.results)
        _summarize_apply(results)
    return results


def _apply_hosts(plan, results, by_label, security, cfg, install_cfg, args):
    reboot_aborted = False
    for rec in plan["hosts"]:
        if not rec["reachable"]:
            continue
        if reboot_aborted:
            results.append(_untouched(rec, "not_attempted",
                                      "an earlier host did not come back"))
            continue
        host = by_label.get(rec["host"])
        if host is None:
            # -H is the boundary: never connect to a host only the plan names.
            say("  %-40s skipped: not in the -H host list" % rec["host"])
            results.append(_untouched(rec, "not_in_hosts",
                                      "not in the -H host list"))
            continue
        planned = rec["updates"]
        if security and rec.get("security_unknown"):
            say("  %-40s FAILED: advisory data was unavailable at discover"
                % rec["host"])
            results.append(_untouched(rec, "failed",
                                      "security advisory data unavailable"))
            continue
        bad = [u["name"] for u in planned if not RPM_NAME.fullmatch(u["name"])]
        if bad:
            say("  %-40s FAILED: invalid package name in plan: %r"
                % (rec["host"], bad[0]))
            results.append(_untouched(rec, "failed",
                                      "invalid package name in plan"))
            continue
        if security:
            planned = [u for u in planned if u.get("security")]
        if not planned:
            say("  %-40s nothing to apply" % rec["host"])
            continue
        name = rec.get("hostname") or rec["host"]
        prompt = ("  Apply %d update(s) to %s%s%s?"
                  % (len(planned), rec["host"],
                     "" if name == host["target"] else " (calls itself %s)" % name,
                     " + reboot" if args.reboot else ""))
        if not _confirm(prompt, args.force):
            results.append({"host": rec["host"], "reachable": True,
                            "status": "skipped", "applied": [],
                            "skipped_current": [], "txn": None,
                            "reboot_required": None, "rebooted": False})
            say("    skipped")
            continue
        do_reboot = bool(args.reboot)
        # Written before the change: if this run dies now, its state is not known.
        results.append(_untouched(rec, "interrupted"))
        _write_results(args.results, plan, results, mode="apply")
        script = build_install_script(sorted({p["name"] for p in planned}),
                                      security, do_reboot)
        res = run_one(host, script, install_cfg)
        out = parse_apply_result(res, planned)
        results[-1] = out
        _write_results(args.results, plan, results, mode="apply")
        say("    %s: %s%s" % (rec["host"], out["status"],
                             ": %s" % out["error"] if out["error"] else ""))
        if do_reboot and out.get("rebooted"):
            say("    waiting for %s to return..." % rec["host"])
            if wait_for_host(host, cfg, out["boot_id"], timeout=args.reboot_timeout):
                say("    %s is back" % rec["host"])
            else:
                reboot_aborted = True
                out["status"] = "reboot_timeout"
                say("    %s did not return in %ds, stopping, remaining hosts untouched"
                    % (rec["host"], args.reboot_timeout))
        elif do_reboot and out["status"] == "unknown_timeout":
            # The install may still be running and may still reboot the host.
            reboot_aborted = True
            say("    %s timed out in an unknown state, stopping, remaining "
                "hosts untouched" % rec["host"])


def do_rollback(host_target, txn, hosts, cfg, args):
    say("linux-patch %s [build %s]: rollback txn %s on %s"
        % (__version__, BUILD, txn, host_target))
    host = next((h for h in hosts
                 if host_target in (host_label(h), h["target"])),
                {"target": host_target, "user": None, "port": None})
    if not _confirm("  Undo transaction %s on %s?" % (txn, host_target), args.force):
        say("  aborted")
        return None
    cfg = copy.copy(cfg)
    cfg.cmd_timeout = max(cfg.cmd_timeout, args.install_timeout)
    res = run_one(host, build_rollback_script(txn), cfg)
    sec = split_sections(res.stdout)
    body = "\n".join(sec.get("ROLLBACK", []))
    rc = None
    m = re.search(r"rollback_rc=(\d+)", res.stdout)
    if m:
        rc = int(m.group(1))
    ok = res.ok and rc == 0
    error = res.error or ("the output was cut off" if rc is None else None)
    say("  done" if ok else "  FAILED: %s" % (error or "dnf returned %s" % rc))
    if body:
        say(body[:2000])
    return {"host": host_target, "txn": txn, "ok": ok, "rc": rc, "error": error,
            "detail": body}


def _write_results(path, plan, results, mode):
    doc = {
        "schema": RESULT_SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "generated": _now(),
        "generator": {"tool": "linux-patch", "version": __version__, "build": BUILD},
        "mode": mode,
        "plan": {"generated": plan.get("generated"),
                 "generator": plan.get("generator")},
        "hosts": results,
    }
    make_private(path)
    with open(path, "w") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")


# Statuses that mean the plan was not carried out as asked.
FAILED = ("failed", "reboot_timeout", "unreachable", "unknown_timeout", "interrupted")


def _summarize_apply(results):
    from collections import Counter
    c = Counter(r["status"] for r in results)
    say("\nApplied: %d  already-current: %d  skipped: %d  failed: %d"
        % (c.get("applied", 0), c.get("already_current", 0),
           c.get("skipped", 0),
           sum(c.get(k, 0) for k in FAILED)))
    left = c.get("not_attempted", 0) + c.get("not_in_hosts", 0)
    if left:
        say("Not touched: %d (see the results file)" % left)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_cfg(args):
    cfg = SSHConfig(
        user=args.user, port=args.port, identity=args.identity,
        escalate=args.escalate, ask_ssh_pass=args.ask_ssh_pass,
        ssh_pass_env=args.ssh_pass_env, ask_sudo_pass=args.ask_sudo_pass,
        sudo_pass_same_as_ssh=args.sudo_pass_same_as_ssh,
        host_key_checking=args.host_key_checking, ssh_opts=args.ssh_opt,
        connect_timeout=args.connect_timeout, cmd_timeout=args.cmd_timeout)
    cfg.resolve_passwords()
    return cfg


def _add_conn_args(ap):
    ap.add_argument("-H", "--hosts", metavar="FILE", help="host list file")
    ap.add_argument("-u", "--user", help="default SSH user")
    ap.add_argument("-p", "--port", help="default SSH port")
    ap.add_argument("-i", "--identity", help="SSH private key")
    ap.add_argument("--escalate", choices=("none", "sudo"), default="sudo")
    ap.add_argument("--ask-ssh-pass", action="store_true")
    ap.add_argument("--ssh-pass-env", metavar="VAR")
    ap.add_argument("--ask-sudo-pass", action="store_true")
    ap.add_argument("--sudo-pass-same-as-ssh", action="store_true")
    ap.add_argument("--ssh-opt", action="append", default=[], metavar="OPT")
    ap.add_argument("--host-key-checking", default="accept-new")
    ap.add_argument("--connect-timeout", type=int, default=10)
    ap.add_argument("--cmd-timeout", type=int, default=300)
    ap.add_argument("--workers", type=int, default=8)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="linux-patch",
        description="Staged dnf patch management for a RHEL 9 fleet.")
    ap.add_argument("--version", action="version",
                    version="linux-patch %s (build %s)" % (__version__, BUILD))
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("discover", help="collect pending updates, write plan")
    _add_conn_args(d)
    d.add_argument("--security", action="store_true",
                   help="mark plan as security-only (apply installs only those)")
    d.add_argument("--plan", default="patch_plan.json")
    d.add_argument("-o", "--output", default="patch_report.xlsx")

    a = sub.add_parser("apply", help="install updates from a plan")
    _add_conn_args(a)
    a.add_argument("--plan", required=True)
    a.add_argument("--security", action="store_true",
                   help="install only security-advisory packages")
    a.add_argument("--reboot", action="store_true",
                   help="reboot each host after apply, serialized (opt-in)")
    a.add_argument("--reboot-timeout", type=int, default=600,
                   help="seconds to wait for a host to return after reboot")
    a.add_argument("--install-timeout", type=int, default=3600,
                   help="seconds one host's install may take (default 3600)")
    a.add_argument("--results", default="patch_results.json")
    a.add_argument("-y", "--force", action="store_true",
                   help="skip per-host confirmation")

    r = sub.add_parser("rollback", help="undo one host's patch transaction")
    _add_conn_args(r)
    r.add_argument("--host", required=True)
    r.add_argument("--txn", required=True,
                   help="transaction id from the results of apply")
    r.add_argument("--install-timeout", type=int, default=3600,
                   help="seconds the undo may take (default 3600)")
    r.add_argument("-y", "--force", action="store_true")

    rp = sub.add_parser("report", help="re-render a plan to xlsx (no SSH)")
    rp.add_argument("--plan", required=True)
    rp.add_argument("-o", "--output", default="patch_report.xlsx")

    args = ap.parse_args(argv)

    if args.cmd == "rollback" and not TXN_ID.fullmatch(args.txn):
        ap.error("--txn is a transaction id, such as 48")
    try:
        if args.cmd == "report":
            plan = load_plan(args.plan)
            try:
                write_report(args.output, plan)
            except (KeyError, TypeError, AttributeError) as e:
                raise ValueError("%s is not a complete plan: %r" % (args.plan, e))
            say("Report: %s" % args.output)
            return EXIT_OK

        plan = load_plan(args.plan) if args.cmd == "apply" else None
        hosts = parse_hosts(args.hosts) if args.hosts else []
        if args.cmd != "rollback" and not hosts:
            ap.error("no hosts: pass -H/--hosts FILE")
        cfg = build_cfg(args)
        if args.cmd == "discover":
            hosts = do_discover(hosts, cfg, args)["hosts"]
            bad = any(not h["reachable"] or h["security_unknown"] for h in hosts)
        elif args.cmd == "apply":
            results = do_apply(plan, hosts, cfg, args)
            bad = any(r["status"] in FAILED + ("not_attempted",) for r in results)
        else:
            done = do_rollback(args.host, args.txn, hosts, cfg, args)
            bad = done is not None and not done["ok"]
    except (OSError, RuntimeError, ValueError) as e:
        say("error: %s" % e)
        return EXIT_USAGE
    except KeyboardInterrupt:
        say("\ninterrupted")
        return EXIT_INTERRUPTED
    return EXIT_INCOMPLETE if bad else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
