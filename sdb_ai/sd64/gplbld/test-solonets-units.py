#!/usr/bin/env python3
"""test-solonets-units.py - Solo says when an open door lets other computers in on some network types only (RELEASE_1.1 448)

03 Dec 26 - New.  SD Core for Windows reports "OFF on some networks" (440, 447); Solo's remote.api / remote.ssh said "open" whatever
types the rule covered.  Linux Solo's verbs read no zones, so the form is SD Core for Windows' in Solo's words (network types are
Windows Firewall's: an OS difference from Linux Solo).

  N1  solo-doors.ps1 Get-Profiles maps the rule's Profiles bitmask (1 Domain, 2 Private, 4 Public; all three is 'every'), '' unread
  N2  "api networks:" / "ssh networks:" lines only for an open door, and the "mode:" lines (the Keep note's) are unchanged
  N3  remotedoor reads "<door> networks:" and says 12732 for an open door on some types, 15968 for every type or an unread one
  N4  12732 names the types and says the rest is this computer only

Reads source only.  NOT MEASURED HERE: remote.api on a Solo install with Public taken off the rule (probe448.ps1 ran Get-Profiles
against real rules: 7 and 2147483647 every, 3 Domain or Private, 2 Private, 4 Public, 1 Domain).
  python test-solonets-units.py [--selftest]
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SD64 = os.path.normpath(os.path.join(HERE, os.pardir))
FILES = {
    "doors": os.path.join(HERE, "solo-doors.ps1"),
    "verb": os.path.join(SD64, "sdsys", "gpl.bp", "remotedoor"),
    "msg": os.path.join(SD64, "sdsys", "messages", "12732"),
}
EXPECTED = 4


def load():
    out = {}
    for k, p in FILES.items():
        if not os.path.isfile(p):
            print("test-solonets-units: NO TREE - missing " + p)
            sys.exit(2)
        with open(p, encoding="utf-8", errors="replace") as f:
            out[k] = f.read().replace("\r\n", "\n")
    print("inputs: " + ", ".join(FILES.values()))
    return out


def checks(s):
    rows = []

    def ck(name, ok):
        rows.append((name, bool(ok)))

    d = s["doors"]
    gp = d[d.find("function Get-Profiles("):]
    gp = gp[:gp.find("\n}\n") + 3]
    ck("N1 Get-Profiles: 1 Domain, 2 Private, 4 Public, all three 'every', '' when unread",
       "if (($p -band 7) -eq 7) { return 'every' }" in gp and "if ($p -band 1) { $n += 'Domain' }" in gp
       and "if ($p -band 2) { $n += 'Private' }" in gp and "if ($p -band 4) { $n += 'Public' }" in gp
       and "return ($n -join ' or ')" in gp and "} catch { return '' }" in gp)
    ck("N2 the networks lines come only with an open door; the mode lines are unchanged",
       "if ($mode -eq 'open') { Write-Output ('api networks: ' + (Get-Profiles 'SD Core Solo API (SDClient)')) }" in d
       and "if ($scope -eq 'open' -and $listen -notlike 'local*') { Write-Output ('ssh networks: ' + (Get-Profiles 'SD Core Solo ssh (port 4251)')) }" in d
       and "Write-Output ('api mode: ' + $mode)" in d
       and "Write-Output ('ssh mode: ' + $(if ($scope -eq 'open' -and $listen -notlike 'local*') { 'open' } else { 'local' }))" in d)
    v = s["verb"]
    i_some = v.find("      case mode = 'open' and nets # '' and nets # 'every'")
    i_all = v.find("      case mode = 'open'\n")
    ck("N3 remotedoor: an open door on some types says 12732, before the plain open (15968)",
       "if key = door : ' networks' then nets = val" in v and "nets = ''" in v
       and 0 < i_some < i_all and "display sysmsg(12732, dname, nets, port)" in v)
    ck("N4 12732 names the types and says the rest is this computer only",
       s["msg"].startswith("%1 is open only while Windows calls the network %2: on other types of network only this computer can connect (port %3)"))
    return rows


MUTANTS = [
    ("Public is never named", "doors", "                if ($p -band 4) { $n += 'Public' }\n", ""),
    ("every type is not recognised", "doors", "if (($p -band 7) -eq 7) { return 'every' }", "if ($false) { return 'every' }"),
    ("the api networks line is gone", "doors", "        if ($mode -eq 'open') { Write-Output ('api networks: ' + (Get-Profiles 'SD Core Solo API (SDClient)')) }   # 03 Dec 26 - RELEASE_1.1 448\n", ""),
    ("the verb ignores the networks", "verb", "      if key = door : ' networks' then nets = val", "      null"),
    ("some types read as every type", "verb", "      case mode = 'open' and nets # '' and nets # 'every'", "      case 0"),
    ("12732 hides the other types", "msg", ": on other types of network only this computer can connect", ""),
]


def main():
    s = load()
    rows = checks(s)
    if "--selftest" in sys.argv:
        bad = [n for n, ok in rows if not ok]
        if bad:
            print("test-solonets-units: CANNOT SELFTEST - the live files already fail %s" % bad)
            return 2
        missed = 0
        for label, name, old, new in MUTANTS:
            if s[name].count(old) != 1:
                print("  [FAIL] %s: the text to mutate matches %d times in %s, not once" % (label, s[name].count(old), name))
                missed += 1
                continue
            m = dict(s)
            m[name] = s[name].replace(old, new)
            caught = [n for n, ok in checks(m) if not ok]
            print("  [%s] %s%s" % ("pass" if caught else "FAIL", label, ("  <- " + caught[0]) if caught else "  NOT CAUGHT"))
            if not caught:
                missed += 1
        print("test-solonets-units --selftest: %d of %d mutants caught" % (len(MUTANTS) - missed, len(MUTANTS)))
        return 1 if missed else 0
    for n, ok in rows:
        print("  [%s] %s" % ("PASS" if ok else "FAIL", n))
    if len(rows) != EXPECTED:
        print("CANNOT RUN: expected %d checks, made %d" % (EXPECTED, len(rows)))
        return 2
    failed = sum(1 for n, ok in rows if not ok)
    print("test-solonets-units: %d checks, %d failed" % (len(rows), failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
