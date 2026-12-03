#!/usr/bin/env python3
"""test-newhostkey-units.py - RELEASE_1.1 432: "start clean" after Keep gives Solo a NEW ssh host key, as Linux Solo's does.

  python sdb_ai/sd64/gplbld/test-newhostkey-units.py
  python sdb_ai/sd64/gplbld/test-newhostkey-units.py --selftest

The 3 Dec deviation re-check (SD Core RELEASE_1.1 423, record row 27) found that Windows Solo reused the old host key after a reinstall
that answered "start clean": the uninstaller's Keep leaves the pair in %ProgramData%\\SDCoreSolo\\ssh, and nothing removed it.

  H1  sd-solo.iss passes -NewHostKey to the machine step's Install only when kept data was found and "start clean" was chosen
  H2  solo-machine.ps1 takes -NewHostKey, and on Install with it removes the pair from the machine folder - whether or not ssh is
      chosen this time - before the ssh step, failing out loud if a file is still there; solo-sshd.ps1 -Install then makes a new one
      (it makes a key whenever the pair is missing)

NOT MEASURED HERE: a reinstall on a VM after Keep with "start clean", and ssh-keyscan showing a new key.  Exit 0 held, 1 failed, 2 no tree.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ISS = os.path.join(HERE, "sd-solo.iss")
MACH = os.path.join(HERE, "solo-machine.ps1")
SSHD = os.path.join(HERE, "solo-sshd.ps1")


def read(p):
    with open(p, encoding="latin-1", newline="") as f:
        return f.read()


def rows(iss, mach, sshd):
    out = []
    inst = iss.find("    Code := RunMachineStep('Install', Extra);")
    flag = iss.find("    if KeptWasFound and (ReloadPage.SelectedValueIndex = 1) then\n      Extra := Extra + ' -NewHostKey';")
    out.append(("H1", "sd-solo.iss: -NewHostKey on the Install step only when kept data was found and \"start clean\" chosen",
                0 < flag < inst and iss.count("-NewHostKey") == 1))
    blk = mach[mach.find("    if ($Action -eq 'Install' -and $NewHostKey) {"):]
    blk = blk[:blk.find("    if ($Action -eq 'Remove') {")]
    ssh_step = mach.find("Note ('--- ssh: SD Core Solo''s own sshd, port ' + $SshPort)")
    out.append(("H2", "solo-machine.ps1: -NewHostKey removes the kept pair on Install before the ssh step, and fails out loud if it stays; "
                "solo-sshd.ps1 -Install makes a pair whenever one is missing",
                "[switch]$NewHostKey" in mach and bool(blk) and mach.find("    if ($Action -eq 'Install' -and $NewHostKey) {") > ssh_step > 0
                and "Remove-Item -LiteralPath $oldKey, ($oldKey + '.pub') -Force" in blk and "Fail ('start clean: the old ssh host key in '" in blk
                and "if (-not (Test-Path -LiteralPath $hostKey) -or -not (Test-Path -LiteralPath ($hostKey + '.pub'))) {" in sshd))
    return out


MUTANTS = [
    ("iss", "the flag is passed on every install", "    if KeptWasFound and (ReloadPage.SelectedValueIndex = 1) then\n      Extra := Extra + ' -NewHostKey';",
     "    if True then\n      Extra := Extra + ' -NewHostKey';"),
    ("iss", "the flag is never passed", "      Extra := Extra + ' -NewHostKey';", "      Extra := Extra + '';"),
    ("mach", "the old key is not removed", "        Remove-Item -LiteralPath $oldKey, ($oldKey + '.pub') -Force -ErrorAction SilentlyContinue\n", ""),
    ("mach", "a key that stays is not reported", "Fail ('start clean: the old ssh host key in '", "Note ('start clean: the old ssh host key in '"),
]


def main():
    for p in (ISS, MACH, SSHD):
        if not os.path.isfile(p):
            print("test-newhostkey-units: NO TREE - %s missing" % p)
            return 2
    t = {"iss": read(ISS), "mach": read(MACH), "sshd": read(SSHD)}
    print("reading %s, %s, %s" % (ISS, MACH, SSHD))
    res = rows(t["iss"], t["mach"], t["sshd"])
    if "--selftest" in sys.argv[1:]:
        if not all(r[2] for r in res):
            print("selftest: the real files fail, so mutants prove nothing")
            return 1
        missed = 0
        for f, label, old, new in MUTANTS:
            if t[f].count(old) != 1:
                print("  [CANNOT] %s: the text occurs %d times" % (label, t[f].count(old)))
                missed += 1
                continue
            t2 = dict(t)
            t2[f] = t[f].replace(old, new, 1)
            red = [r[0] for r in rows(t2["iss"], t2["mach"], t2["sshd"]) if not r[2]]
            print("  [%s] %s -> %s" % ("caught" if red else "MISSED", label, red))
            missed += 0 if red else 1
        print("selftest: %d mutants, %d missed or not applied" % (len(MUTANTS), missed))
        return 1 if missed else 0
    for rid, desc, ok in res:
        print("  [%s] %s %s" % ("PASS" if ok else "FAIL", rid, desc))
    bad = [r for r in res if not r[2]]
    print("test-newhostkey-units: %d rows, %d failed" % (len(res), len(bad)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
