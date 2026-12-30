import json
import os
import stat

import pytest

import linux_patch as lp
from ssh_exec import Result

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


def fixture(name):
    with open(os.path.join(FIX, name)) as fh:
        return fh.read()


# --- section splitter -------------------------------------------------------

def test_split_sections_ignores_leading_noise():
    sec = lp.split_sections(fixture("discover_web01.txt"))
    assert set(sec) >= {"FACTS", "UPDATES", "SECURITY", "REBOOT", "HISTORY"}
    # the sudo noise before the first fence is dropped
    assert all("noise" not in "\n".join(v) for v in sec.values())


def test_split_sections_end_closes():
    sec = lp.split_sections("===A===\nx\n===END===\ntrailing")
    assert sec["A"] == ["x"]


# --- facts / updates / security --------------------------------------------

def test_parse_facts():
    sec = lp.split_sections(fixture("discover_web01.txt"))
    facts = lp.parse_facts(sec["FACTS"])
    assert facts["hostname"] == "web01.hostname.loc"
    assert facts["pm"] == "dnf"
    assert "Red Hat" in facts["distro"]


def test_parse_updates_splits_name_and_arch():
    sec = lp.split_sections(fixture("discover_web01.txt"))
    ups = lp.parse_updates(sec["UPDATES"])
    names = {u["name"] for u in ups}
    assert names == {"openssl", "openssl-libs", "kernel", "sudo", "vim-minimal"}
    ossl = next(u for u in ups if u["name"] == "openssl")
    assert ossl["arch"] == "x86_64"
    assert ossl["version"] == "1:3.0.7-25.el9_3"
    assert ossl["repo"] == "rhel-9-baseos"


def test_parse_security_maps_severity_by_name():
    sec = lp.split_sections(fixture("discover_web01.txt"))
    m = lp.parse_security(sec["SECURITY"])
    assert m["openssl"] == [("RHSA-2024:0012", "Important")]
    assert m["kernel"][0][1] == "Critical"
    assert "vim-minimal" not in m  # no advisory -> not security


def test_parse_reboot():
    sec = lp.split_sections(fixture("discover_web01.txt"))
    assert lp.parse_reboot(sec["REBOOT"]) is True
    assert lp.parse_reboot(["reboot_required=0"]) is False
    assert lp.parse_reboot(["reboot_required=unknown"]) is None


def test_parse_history_id():
    sec = lp.split_sections(fixture("discover_web01.txt"))
    assert lp.parse_history_id(sec["HISTORY"]) == 47


# --- host_record ------------------------------------------------------------

def test_host_record_tags_security_and_counts():
    res = Result("web01.hostname.loc", ok=True, stdout=fixture("discover_web01.txt"))
    rec = lp.host_record(res)
    assert rec["reachable"] is True
    assert rec["counts"]["total"] == 5
    assert rec["counts"]["security"] == 4  # openssl, openssl-libs, kernel, sudo
    assert rec["reboot_required"] is True
    # security updates sort first
    assert rec["updates"][0]["security"] is True
    vim = next(u for u in rec["updates"] if u["name"] == "vim-minimal")
    assert vim["security"] is False and vim["advisory"] is None


def test_host_record_unreachable():
    res = Result("dead.host", ok=False, error="Connection timed out")
    rec = lp.host_record(res)
    assert rec["reachable"] is False
    assert rec["error"] == "Connection timed out"
    assert rec["counts"]["total"] == 0


# --- apply reconciliation ---------------------------------------------------

def test_parse_apply_result_reconciles_drift():
    # plan had 5 packages; vim-minimal is NOT in the live PRECHECK set -> drifted
    planned = [{"name": n} for n in
               ["openssl", "openssl-libs", "kernel", "sudo", "vim-minimal"]]
    res = Result("web01.hostname.loc", ok=True, stdout=fixture("apply_web01.txt"))
    out = lp.parse_apply_result(res, planned)
    assert out["status"] == "applied"
    assert set(out["applied"]) == {"openssl", "openssl-libs", "kernel", "sudo"}
    assert out["skipped_current"] == ["vim-minimal"]
    assert out["txn"] == 48
    assert out["install_rc"] == 0


def test_parse_apply_result_failed_rc():
    planned = [{"name": "openssl"}]
    body = ("===PRECHECK===\nopenssl.x86_64\n===INSTALL===\n"
            "Error: nothing provides foo\ninstall_rc=1\n===TXN===\n===END===\n")
    out = lp.parse_apply_result(Result("h", ok=True, stdout=body), planned)
    assert out["status"] == "failed"
    assert out["install_rc"] == 1


def test_parse_apply_result_all_current():
    planned = [{"name": "openssl"}]
    body = ("===PRECHECK===\n===INSTALL===\nnothing to do\ninstall_rc=0\n"
            "===TXN===\n===END===\n")
    out = lp.parse_apply_result(Result("h", ok=True, stdout=body), planned)
    assert out["status"] == "already_current"
    assert out["applied"] == []


def test_parse_apply_result_detects_scheduled_reboot():
    planned = [{"name": "openssl"}]
    body = ("===PRECHECK===\nopenssl.x86_64\n===INSTALL===\ninstall_rc=0\n"
            "===TXN===\n50\n===POSTREBOOT===\nreboot_required=1\n"
            "===REBOOT-SCHEDULED===\n===END===\n")
    out = lp.parse_apply_result(Result("h", ok=True, stdout=body), planned)
    assert out["rebooted"] is True


# --- script builders --------------------------------------------------------

def test_install_script_security_and_reboot_flags():
    s = lp.build_install_script(["openssl", "kernel"], True, True)
    assert "--security update " in s and "--security check-update" in s
    assert "for p in openssl kernel;" in s
    assert "systemctl reboot" in s
    s2 = lp.build_install_script(["openssl"], False, False)
    assert "--security" not in s2
    assert "systemctl reboot" not in s2


def test_install_script_quotes_hostile_names():
    s = lp.build_install_script(["a; rm -rf /"], False, False)
    assert "'a; rm -rf /'" in s
    assert "; rm -rf / " not in s.replace("'a; rm -rf /'", "")


def test_rollback_script():
    assert "history undo 42" in lp.build_rollback_script(42)


# --- plan assembly / IO -----------------------------------------------------

def test_build_plan_summary():
    recs = [lp.host_record(Result("web01", ok=True,
                                  stdout=fixture("discover_web01.txt"))),
            lp.host_record(Result("dead", ok=False, error="timeout"))]
    plan = lp.build_plan(recs, security_only=True)
    s = plan["summary"]
    assert s["hosts_total"] == 2
    assert s["hosts_reachable"] == 1
    assert s["hosts_failed"] == 1
    assert s["updates_total"] == 5
    assert s["updates_security"] == 4
    assert s["hosts_reboot_required"] == 1
    assert plan["options"]["security_only"] is True
    assert plan["schema"] == lp.PLAN_SCHEMA


def test_plan_roundtrip(tmp_path):
    recs = [lp.host_record(Result("web01", ok=True,
                                  stdout=fixture("discover_web01.txt")))]
    plan = lp.build_plan(recs)
    p = tmp_path / "plan.json"
    lp.write_plan(str(p), plan)
    loaded = lp.load_plan(str(p))
    assert loaded["summary"]["updates_total"] == 5


def test_load_plan_rejects_wrong_schema(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text(json.dumps({"schema": "something-else"}))
    with pytest.raises(ValueError):
        lp.load_plan(str(p))


# --- Excel report -----------------------------------------------------------

def test_write_report_is_formula_clean(tmp_path):
    from xlsx_safe import verify
    recs = [lp.host_record(Result("web01", ok=True,
                                  stdout=fixture("discover_web01.txt"))),
            lp.host_record(Result("dead", ok=False, error="timeout"))]
    plan = lp.build_plan(recs)
    out = tmp_path / "r.xlsx"
    lp.write_report(str(out), plan)
    assert verify(str(out)) == {}
    from openpyxl import load_workbook
    wb = load_workbook(str(out))
    assert "Summary" in wb.sheetnames
    assert "Security Advisories" in wb.sheetnames
    assert "Reboot Required" in wb.sheetnames


def test_report_neutralizes_formula_injection(tmp_path):
    # a hostile package name that starts with '=' must not become a formula
    res = Result("h", ok=True, stdout=(
        "===FACTS===\nhostname=h\npm=dnf\n===UPDATES===\n"
        "=2+2.x86_64|1.0|repo\n===SECURITY===\n===REBOOT===\n"
        "reboot_required=0\n===HISTORY===\n1\n===END===\n"))
    plan = lp.build_plan([lp.host_record(res)])
    out = tmp_path / "r.xlsx"
    lp.write_report(str(out), plan)
    from openpyxl import load_workbook
    from xlsx_safe import verify
    assert verify(str(out)) == {}
    cell = load_workbook(str(out))["Pending Updates"]["B2"]
    assert "=2+2" in cell.value and cell.data_type == "s"


# --- apply safety -----------------------------------------------------------

BOOT = "11111111-old"


def _fake_host(tmp_path, check_rc=100, install_rc=0, new_txn=True):
    """Stub dnf, systemctl and nohup so generated scripts can really run."""
    count = tmp_path / "installed"
    (tmp_path / "dnf").write_text("""#!/bin/bash
case "$*" in
  *check-update*) cat %s/pending 2>/dev/null || echo "openssl.x86_64 3.0 repo"; echo "repo down" >&2; exit %d ;;
  *history*) [ -e %s ] && echo " 48 | x" || echo " 47 | x" ;;
  *update*) echo "$*" >> %s/asked; %s exit %d ;;
esac
""" % (tmp_path, check_rc, count, tmp_path, "touch %s;" % count if new_txn else "", install_rc))
    (tmp_path / "nohup").write_text("#!/bin/sh\ntouch %s/rebooted\n" % tmp_path)
    for t in ("dnf", "nohup"):
        (tmp_path / t).chmod(0o755)


def _run_locally(script, tmp_path):
    import subprocess
    env = dict(os.environ, PATH="%s:%s" % (tmp_path, os.environ["PATH"]))
    out = subprocess.run(["bash"], input=script + "\nwait\n", text=True, env=env,
                         capture_output=True, cwd=str(tmp_path))
    return Result("h", ok=True, stdout=out.stdout)


@pytest.mark.parametrize("name", ["$(touch pwned)", "`touch pwned`"])
def test_install_script_never_executes_a_name(tmp_path, name):
    _fake_host(tmp_path)
    _run_locally(lp.build_install_script([name], False, False), tmp_path)
    assert not (tmp_path / "pwned").exists()


@pytest.mark.parametrize("kw,reboots", [
    ({}, True), ({"install_rc": 1}, False), ({"new_txn": False}, False),
    ({"check_rc": 1}, False)])
def test_reboot_only_after_a_real_successful_install(tmp_path, kw, reboots):
    _fake_host(tmp_path, **kw)
    res = _run_locally(lp.build_install_script(["openssl"], False, True), tmp_path)
    out = lp.parse_apply_result(res, [{"name": "openssl"}])
    assert (tmp_path / "rebooted").exists() is reboots
    assert out["rebooted"] is reboots
    assert out["status"] == ("failed" if "install_rc" in kw or "check_rc" in kw
                             else "applied")


def test_discover_reports_check_update_failure(tmp_path):
    _fake_host(tmp_path, check_rc=1)
    rec = lp.host_record(_run_locally(lp.DISCOVER_SCRIPT, tmp_path))
    assert rec["reachable"] is False
    assert "rc 1" in rec["error"] and "repo down" in rec["error"]


def test_discover_accepts_rc_100(tmp_path):
    _fake_host(tmp_path, check_rc=100)
    rec = lp.host_record(_run_locally(lp.DISCOVER_SCRIPT, tmp_path))
    assert rec["reachable"] is True and rec["counts"]["total"] == 1


@pytest.mark.parametrize("nevra,name", [
    ("java-17-openjdk-1:17.0.10.0.7-2.el9.x86_64", "java-17-openjdk"),
    ("java-17-openjdk.x86_64", "java-17-openjdk"),
    ("openssl-libs-1:3.0.7-25.el9_3.x86_64", "openssl-libs"),
    ("kernel-5.14.0-362.el9.x86_64", "kernel"),
    ("openssl.x86_64", "openssl")])
def test_parse_security_nevra(nevra, name):
    assert list(lp.parse_security(["RHSA-1|Important/Sec.|" + nevra])) == [name]


def test_wait_for_host_needs_a_new_boot_id(monkeypatch):
    answers = iter([Result("h", ok=True, stdout=BOOT + "\n"),
                    Result("h", ok=False, error="refused"),
                    Result("h", ok=True, stdout="22222222-new\n")])
    calls = []

    def fake(*a):
        calls.append(a)
        return next(answers)
    monkeypatch.setattr(lp, "run_one", fake)
    monkeypatch.setattr(lp.time, "sleep", lambda s: None)
    assert lp.wait_for_host({}, lp.SSHConfig(), BOOT) is True
    assert len(calls) == 3


def test_wait_for_host_without_boot_id_fails(monkeypatch):
    monkeypatch.setattr(lp, "run_one", lambda *a: pytest.fail("must not probe"))
    assert lp.wait_for_host({}, lp.SSHConfig(), None) is False


def _host(name):
    return {"target": name, "user": None, "port": None}


def _apply(monkeypatch, tmp_path, labels, hosts, answer, security_only=False,
           reboot=False, back=True, force=True):
    import argparse
    seen = []

    def fake(host, script, cfg):
        seen.append((host, script, cfg.cmd_timeout))
        return answer
    monkeypatch.setattr(lp, "run_one", fake)
    monkeypatch.setattr(lp, "wait_for_host", lambda *a, **k: back)
    recs = [lp.host_record(Result(x, ok=True, stdout=fixture("discover_web01.txt")))
            for x in labels]
    args = argparse.Namespace(security=False, reboot=reboot, force=force,
                              reboot_timeout=1, install_timeout=3600,
                              results=str(tmp_path / "r.json"))
    res = lp.do_apply(lp.build_plan(recs, security_only), hosts,
                      lp.SSHConfig(cmd_timeout=300), args)
    return res, seen


OK_REBOOT = Result("h", ok=True, stdout=(
    "===BOOTID===\nold\n===PRECHECK===\nopenssl.x86_64\n===INSTALL===\n"
    "install_rc=0\n===TXN===\n5\n===REBOOT-SCHEDULED===\n===END===\n"))


def test_apply_stops_when_a_host_does_not_return(monkeypatch, tmp_path):
    res, seen = _apply(monkeypatch, tmp_path, ["a", "b", "c"],
                       [_host(x) for x in "abc"], OK_REBOOT, reboot=True,
                       back=False)
    assert len(seen) == 1
    assert [r["status"] for r in res] == ["reboot_timeout", "not_attempted",
                                          "not_attempted"]


def test_apply_stops_reboot_run_on_install_timeout(monkeypatch, tmp_path):
    res, seen = _apply(monkeypatch, tmp_path, ["a", "b"],
                       [_host("a"), _host("b")],
                       Result("a", error="timed out after 3600s"), reboot=True)
    assert [r["status"] for r in res] == ["unknown_timeout", "not_attempted"]
    assert seen[0][2] == 3600


def test_apply_never_connects_outside_the_host_list(monkeypatch, tmp_path):
    res, seen = _apply(monkeypatch, tmp_path, ["a", "b"], [_host("b")], OK_REBOOT)
    assert [h["target"] for h, _, _ in seen] == ["b"]
    assert res[0]["status"] == "not_in_hosts"


def test_apply_matches_host_written_with_user_and_port(monkeypatch, tmp_path):
    host = {"target": "web01", "user": "admin", "port": "2222"}
    _, seen = _apply(monkeypatch, tmp_path, ["admin@web01:2222"], [host], OK_REBOOT)
    assert seen[0][0] == host


def test_security_only_plan_stays_security_only(monkeypatch, tmp_path):
    _, seen = _apply(monkeypatch, tmp_path, ["a"], [_host("a")], OK_REBOOT,
                     security_only=True)
    assert "--security" in seen[0][1] and "vim-minimal" not in seen[0][1]


LISTING = """openssl.x86_64            3.0       repo
python3.11.x86_64         3.11.7    repo
a-very-long-package-name-that-does-not-fit.noarch
                          1.0       repo
Obsoleting Packages
newthing.noarch           2.0       repo
    oldthing.noarch       1.0       @repo
"""


def test_discover_reads_the_whole_listing_and_no_obsoletes(tmp_path):
    _fake_host(tmp_path)
    (tmp_path / "pending").write_text(LISTING)
    rec = lp.host_record(_run_locally(lp.DISCOVER_SCRIPT, tmp_path))
    assert {u["name"] for u in rec["updates"]} == {
        "openssl", "python3.11", "a-very-long-package-name-that-does-not-fit"}


def test_install_takes_only_what_is_still_pending(tmp_path):
    _fake_host(tmp_path)
    (tmp_path / "pending").write_text(LISTING)
    planned = [{"name": n} for n in ("openssl", "python3", "oldthing")]
    res = _run_locally(lp.build_install_script([p["name"] for p in planned], False, False),
                       tmp_path)
    assert (tmp_path / "asked").read_text() == "-y update openssl\n"
    out = lp.parse_apply_result(res, planned)
    assert out["applied"] == ["openssl"] and out["txn"] == 48
    assert out["skipped_current"] == ["python3", "oldthing"]


def test_nothing_pending_means_no_install_and_no_transaction(tmp_path):
    _fake_host(tmp_path)
    res = _run_locally(lp.build_install_script(["gone"], False, True), tmp_path)
    out = lp.parse_apply_result(res, [{"name": "gone"}])
    assert out["status"] == "already_current" and out["txn"] is None
    assert not (tmp_path / "asked").exists() and not out["rebooted"]


def test_failed_install_has_no_transaction_of_its_own(tmp_path):
    _fake_host(tmp_path, install_rc=1, new_txn=False)
    res = _run_locally(lp.build_install_script(["openssl"], False, False), tmp_path)
    out = lp.parse_apply_result(res, [{"name": "openssl"}])
    assert out["txn"] is None
    assert out["applied"] == [] and out["not_applied"] == ["openssl"]


def test_the_most_severe_advisory_wins_and_all_are_kept(tmp_path):
    rows = ["RHSA-1|Critical/Sec.|kernel.x86_64", "RHSA-2|Moderate/Sec.|kernel.x86_64"]
    want = [("RHSA-1", "Critical"), ("RHSA-2", "Moderate")]
    assert lp.parse_security(rows)["kernel"] == want
    assert lp.parse_security(rows[::-1])["kernel"] == want


def test_output_that_was_cut_off_is_not_a_result():
    body = fixture("discover_web01.txt").split("===HISTORY")[0]
    assert lp.host_record(Result("h", ok=True, stdout=body))["reachable"] is False
    body = "===PRECHECK===\nopenssl.x86_64\n===INSTALL===\ninstall_rc=0\n"
    out = lp.parse_apply_result(Result("h", ok=True, stdout=body), [{"name": "openssl"}])
    assert out["status"] == "failed" and "cut off" in out["error"]


def test_report_names_hosts_as_in_the_list_and_shows_unknown_state(tmp_path):
    from openpyxl import load_workbook
    body = (fixture("discover_web01.txt").replace("reboot_required=1", "reboot_required=unknown")
            .replace("hostname=web01.hostname.loc", "hostname=\x1b[31m"))
    plan = lp.build_plan([lp.host_record(Result("db01", ok=True, stdout=body))])
    lp.write_report(str(tmp_path / "r.xlsx"), plan)
    row = [c.value for c in load_workbook(str(tmp_path / "r.xlsx"))["Summary"][2]]
    assert row[0] == "db01" and row[5] == "unknown"
    assert plan["summary"]["hosts_reboot_unknown"] == 1


def test_the_prompt_names_the_real_target_and_an_interruption_is_recorded(monkeypatch,
                                                                          tmp_path):
    asked = []

    def stop(prompt):
        asked.append(prompt)
        if len(asked) == 2:
            raise KeyboardInterrupt
        return "y"
    monkeypatch.setattr("builtins.input", stop)
    with pytest.raises(KeyboardInterrupt):
        _apply(monkeypatch, tmp_path, ["db01", "db02"], [_host("db01"), _host("db02")],
               OK_REBOOT, force=False)
    assert "to db01 (calls itself web01.hostname.loc)" in asked[0]
    doc = json.loads((tmp_path / "r.json").read_text())
    assert [(h["host"], h["status"]) for h in doc["hosts"]] == [("h", "applied")]


# --- command line -----------------------------------------------------------

def test_exit_codes_and_private_files(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "hosts").write_text("a\n")
    good = Result("a", ok=True, stdout=fixture("discover_web01.txt"))
    dead = Result("a", ok=False, error="No route\x1b[2J")
    monkeypatch.setattr(lp, "run_fleet", lambda *a, **k: [good])
    assert lp.main(["discover", "-H", "hosts"]) == 0
    for name in ("patch_plan.json", "patch_report.xlsx"):
        assert stat.S_IMODE(os.stat(name).st_mode) == 0o600
    monkeypatch.setattr(lp, "run_one", lambda *a: dead)
    capsys.readouterr()
    assert lp.main(["apply", "-H", "hosts", "--plan", "patch_plan.json", "-y"]) == 3
    assert lp.main(["rollback", "--host", "a", "--txn", "48", "-y"]) == 3
    err = capsys.readouterr().err
    assert "FAILED: No route" in err and "\x1b" not in err
    monkeypatch.setattr(lp, "run_fleet", lambda *a, **k: [dead])
    assert lp.main(["discover", "-H", "hosts"]) == 3
    assert lp.main(["discover", "-H", "missing"]) == 2
    assert lp.main(["report", "--plan", "missing"]) == 2
    (tmp_path / "odd.json").write_text(json.dumps({"schema": lp.PLAN_SCHEMA}))
    assert lp.main(["report", "--plan", "odd.json"]) == 2
    with pytest.raises(SystemExit):
        lp.main(["rollback", "--host", "a", "--txn=--assumeno", "-y"])


# --- shared helpers ---------------------------------------------------------

def test_host_list_ipv6_and_refused_names(tmp_path):
    import ssh_exec
    p = tmp_path / "h"
    p.write_text("[fd00::1]:2222\nroot@fd00::2\nweb:22 # note\n-oProxyCommand=x\n")
    hosts = ssh_exec.parse_hosts(str(p))
    assert [(h["target"], h["user"], h["port"]) for h in hosts[:3]] == [
        ("fd00::1", None, "2222"), ("fd00::2", "root", None), ("web", None, "22")]
    assert ssh_exec.host_label(hosts[0]) == "[fd00::1]:2222"
    res = ssh_exec.run_one(hosts[3], "true", ssh_exec.SSHConfig(user="u"))
    assert not res.ok and "refused" in res.error


def test_caller_ssh_options_come_first():
    import ssh_exec
    cmd = ssh_exec._base_cmd({"target": "h"}, ssh_exec.SSHConfig(
        ssh_opts=["ConnectTimeout=30"]))
    assert cmd[1:3] == ["-o", "ConnectTimeout=30"]


def test_verify_sees_formulas_with_attributes(tmp_path):
    import zipfile
    import xlsx_safe
    p = tmp_path / "f.xlsx"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("xl/worksheets/sheet1.xml", '<c><f t="array" ref="A1">1</f></c>')
    assert xlsx_safe.verify(str(p)) == {"xl/worksheets/sheet1.xml": 1}
