#!/usr/bin/env python3
# test-solokeep96-units.py - free guard: Solo's Keep uninstall leaves its two firewall rules; Delete removes them.
#
# 03 Dec 26 - SOLO 96, as Linux Solo (its deletesdsolo.sh keeps 4249 and 4251's rules with kept data; the owner, 21 Nov 2026, mail
# 2026-11-21T2150: "if they have saved accounts and data that that includes leaving the port as it is as they are probably going to
# reinstall").  Pinned from the text of solo-machine.ps1 (the Remove action) and sd-solo.iss (the Keep dialog and the -KeepHostKey it
# passes for Keep):
#   F1  Remove with -KeepHostKey runs api-firewall.ps1 -Show, never -Remove; Remove without it (Delete) runs -Remove
#   F2  Remove with -KeepHostKey runs solo-ssh-firewall.ps1 -Show, never -Remove; Delete runs -Remove
#   F3  the uninstaller passes -KeepHostKey exactly when the answer is not Delete
#   F4  the Keep dialog says the firewall rules for 4249 and 4251 are left
# Free: reads two files.  --selftest breaks a copy of the text in memory and each break must turn a named row red; the live files are
# not written (their SHA-256 is printed before and after).
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ISS = os.path.join(HERE, "sd-solo.iss")
MACHINE = os.path.join(HERE, "solo-machine.ps1")


def read(p):
    with open(p, encoding="utf-8", errors="replace", newline="") as f:
        return f.read().replace("\r\n", "\n")


def between(t, a, b):
    i = t.find(a)
    if i < 0:
        return ""
    j = t.find(b, i + len(a))
    return t[i:j] if j > i else t[i:]


API_BLOCK_A = "        Note '--- API firewall rule'"
API_BLOCK_B = "    else {\n        # 01 Oct 26 - AN UPGRADE MOVES THE RULE'S PORT AND NOTHING ELSE."
SSH_BLOCK_A = "    if ($Action -eq 'Remove') {\n        Remove-SshTask"
SSH_BLOCK_B = "    else {\n        # 06 Oct 26 - SOLO 36"


def rows_for(iss, machine):
    rows = []

    def ck(i, what, ok, detail=""):
        rows.append((i, what, bool(ok), detail))

    api = between(machine, API_BLOCK_A, API_BLOCK_B)
    ssh = between(machine, SSH_BLOCK_A, SSH_BLOCK_B)
    unin = between(iss, "procedure CurUninstallStepChanged", "\nend;")
    ask = between(iss, "procedure AskDataChoice", "\nend;")
    print("  read: API block %d chars, ssh block %d chars, uninstall step %d chars, Keep dialog %d chars" % (len(api), len(ssh), len(unin), len(ask)))
    ck("N0", "all four places this guard reads were found (a guard that read nothing would pass)",
       len(api) > 200 and len(ssh) > 100 and len(unin) > 200 and len(ask) > 200)

    keep_api = "elseif ($Action -eq 'Remove' -and $KeepHostKey) {"
    i_keep = api.find(keep_api)
    i_show = api.find("Invoke-Shipped 'api-firewall.ps1' @('-Show')")
    i_rm = api.find("else { $c = Invoke-Shipped 'api-firewall.ps1' @('-Remove') }")
    ck("F1", "Remove with Keep runs api-firewall.ps1 -Show, and only the remaining case (Delete) runs -Remove",
       0 < i_keep < i_show < i_rm and api.count("@('-Remove')") == 1, "keep %d show %d remove %d" % (i_keep, i_show, i_rm))

    i_k = ssh.find("if ($KeepHostKey) {")
    i_s = ssh.find("Invoke-Shipped 'solo-ssh-firewall.ps1' @('-Show')")
    i_e = ssh.find("else {", i_s if i_s > 0 else 0)
    i_r = ssh.find("Invoke-Shipped 'solo-ssh-firewall.ps1' @('-Remove')")
    ck("F2", "Remove with Keep runs solo-ssh-firewall.ps1 -Show, and only the else (Delete) runs -Remove",
       0 < i_k < i_s < i_e < i_r and ssh.count("@('-Remove')") == 1, "keep %d show %d else %d remove %d" % (i_k, i_s, i_e, i_r))

    ck("F3", "the uninstaller passes -KeepHostKey only when the answer is not Delete",
       "if not DataChoseDelete then\n      Extra := ' -KeepHostKey';" in unin and "RunMachineStep('Remove', Extra)" in unin)

    ck("F4", "the Keep dialog says the firewall rules for ports 4249 and 4251 are left",
       "'Keep also leaves the firewall rules for ports 4249 and 4251.'" in ask)
    return rows


MUTANTS = [
    ("Keep removes the API rule again", "machine", "            $c = Invoke-Shipped 'api-firewall.ps1' @('-Show')",
     "            $c = Invoke-Shipped 'api-firewall.ps1' @('-Remove')", "F1"),
    ("the Keep branch for the API rule is gone", "machine", "        elseif ($Action -eq 'Remove' -and $KeepHostKey) {", "        elseif ($false) {", "F1"),
    ("Keep removes the ssh rule again", "machine", "            $c = Invoke-Shipped 'solo-ssh-firewall.ps1' @('-Show')",
     "            $c = Invoke-Shipped 'solo-ssh-firewall.ps1' @('-Remove')", "F2"),
    ("Delete keeps the ssh rule", "machine", "            $c = Invoke-Shipped 'solo-ssh-firewall.ps1' @('-Remove')\n",
     "            $c = 0\n", "F2"),
    ("the uninstaller always says Keep", "iss", "if not DataChoseDelete then\n      Extra := ' -KeepHostKey';", "Extra := ' -KeepHostKey';", "F3"),
    ("the dialog no longer says the rules stay", "iss", "      'Keep also leaves the firewall rules for ports 4249 and 4251.' + #13#10#13#10 +\n", "", "F4"),
]


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def selftest():
    iss, machine = read(ISS), read(MACHINE)
    before = (sha(ISS), sha(MACHINE))
    print("live files, SHA-256 before: sd-solo.iss %s  solo-machine.ps1 %s" % (before[0][:12], before[1][:12]))
    bad = [r[0] for r in rows_for(iss, machine) if not r[2]]
    ok = not bad
    print("  [%s] control: the unbroken text passes every row%s" % ("PASS" if ok else "FAIL", "" if ok else " - red: %s" % bad))
    for name, which, old, new, row in MUTANTS:
        src = iss if which == "iss" else machine
        n = src.count(old)
        if n != 1:
            print("  [FAIL] mutant '%s': its anchor occurs %d times (needs exactly 1)" % (name, n))
            ok = False
            continue
        mi, mm = (iss.replace(old, new), machine) if which == "iss" else (iss, machine.replace(old, new))
        red = [r[0] for r in rows_for(mi, mm) if not r[2]]
        hit = row in red
        print("  [%s] mutant '%s' turns %s red%s" % ("PASS" if hit else "FAIL", name, row, "" if hit else " (red rows: %s)" % red))
        ok = ok and hit
    after = (sha(ISS), sha(MACHINE))
    print("live files, SHA-256 after:  sd-solo.iss %s  solo-machine.ps1 %s" % (after[0][:12], after[1][:12]))
    print("  [%s] the live files are unchanged" % ("PASS" if before == after else "FAIL"))
    print("test-solokeep96-units --selftest: %s (%d mutants)" % ("PASSED" if ok and before == after else "FAILED", len(MUTANTS)))
    return 0 if ok and before == after else 1


def main():
    if "--selftest" in sys.argv:
        return selftest()
    for p in (ISS, MACHINE):
        if not os.path.isfile(p):
            print("test-solokeep96-units: NO TREE - %s is not here" % p)
            return 2
    print("inputs: %s, %s" % (ISS, MACHINE))
    rows = rows_for(read(ISS), read(MACHINE))
    bad = 0
    for i, what, ok, detail in rows:
        print("  [%s] %s %s%s" % ("PASS" if ok else "FAIL", i, what, "" if ok or not detail else "  <- " + detail))
        bad += 0 if ok else 1
    if len(rows) < 5:
        print("test-solokeep96-units: FAILED - only %d rows (the null case)" % len(rows))
        return 1
    print("test-solokeep96-units: %d rows, %d failed" % (len(rows), bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
