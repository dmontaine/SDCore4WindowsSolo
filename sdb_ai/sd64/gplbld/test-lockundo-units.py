#!/usr/bin/env python3
"""test-lockundo-units.py - a bulk update's undo file is the Solo user's and SYSTEM's alone (RELEASE_1.1 455)

03 Dec 26 - New, Solo's form of SD Core for Windows' guard (Core 14936837).  The owner, 3 Dec 2026: on Core "the windows files
should be readable by sdsys and system, so the undo files on solo should be readable by the user and system."  Solo has no SDSYS;
its one account's &bulk.undo& stood in the user's profile, whose default ACL lets every Windows administrator read it.

  tk_lockundo    the data directory and name.dic: inheritance removed, the session's own Windows user (by SID) and SYSTEM (F),
                 Administrators' grant removed, owner the user; ok only when READ BACK (every item exactly those two SIDs and that
                 owner, the parts not inheriting), two "UNDO LOCKED:" lines, exit 0
  tool_bulk      check.undo calls it after $tk_ownfile on every use, so a failure applies nothing

Reads source only.  NOT MEASURED HERE: the ACL on an install (probe455.py ran the shipped PowerShell on a scratch folder).
  python test-lockundo-units.py [--selftest]
"""
import os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
GPLBP = os.path.join(os.path.normpath(os.path.join(HERE, os.pardir)), "sdsys", "gpl.bp")
FILES = {
    "lock": os.path.join(GPLBP, "tk_lockundo"),
    "tool_bulk": os.path.join(GPLBP, "tool_bulk"),
}
EXPECTED = 4


def load():
    out = {}
    for k, p in FILES.items():
        if not os.path.isfile(p):
            print("test-lockundo-units: NO TREE - missing " + p)
            sys.exit(2)
        with open(p, encoding="latin-1") as f:
            out[k] = f.read()
    print("inputs: " + ", ".join(FILES.values()))
    return out


def code(text):
    return "\n".join(l for l in text.split("\n") if not l.lstrip().startswith("*"))


def checks(s):
    rows = []

    def ck(name, ok):
        rows.append((name, bool(ok)))

    lk = code(s["lock"])
    ck("L1 tk_lockundo is $internal and catalogued $tk_lockundo",
       "$internal\nsubroutine tk_lockundo(fv, name, ok, why)\n$catalog $tk_lockundo" in lk)
    ck("L2 the data directory AND name.dic, inheritance removed, the session's user and SYSTEM by SID, owner the user, Administrators out",
       "foreach ($p in @('\" : lwp : \"', '\" : lwp : \".dic'))" in lk
       and "$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value" in lk
       and "($sid -eq 'S-1-5-18')" in lk
       and "/inheritance:r /grant:r '*S-1-5-18:(OI)(CI)(F)' ('*' + $sid + ':(OI)(CI)(F)') 2>&1" in lk
       and "/remove:g '*S-1-5-32-544' /T /C" in lk
       and "/setowner ('*' + $sid) /T /C" in lk
       and "S-1-5-32-544:(OI)" not in lk and "sdusers" not in lk)
    ck("L3 ok only when READ BACK: every item grants exactly SYSTEM and the user, is owned by the user, the parts do not inherit; two 'UNDO LOCKED:', exit 0",
       "if lerr = 0 and ldone = 2 and lbad = 0 then" in lk
       and "$want = (@('S-1-5-18', $sid) | Sort-Object) -join ','" in lk
       and "if ($s -ne $want) {" in lk and "elseif ($own -ne $sid) {" in lk
       and "(-not $a.AreAccessRulesProtected)" in lk
       and "Get-ChildItem -LiteralPath $p -Recurse -Force" in lk
       and "$e = 1; Write-Output ('UNDO NOT LOCKED: ' + $p + ' is missing')" in lk
       and re.search(r"^\s*ok = 0\s*$", lk, re.M) is not None)
    ck("C1 tool_bulk's check.undo calls it after $tk_ownfile, so every use is locked",
       "   call $tk_ownfile(uf, UNDOF, uck, ucw)\n   if uck then call $tk_lockundo(uf, UNDOF, uck, ucw)" in s["tool_bulk"])
    return rows


MUTANTS = [
    ("the dictionary is left open", "lock", "', '\" : lwp : \".dic'))", "'))"),
    ("Administrators granted again", "lock", "'*S-1-5-18:(OI)(CI)(F)' ('*'", "'*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' ('*'"),
    ("Administrators' grant left in place", "lock", "/remove:g '*S-1-5-32-544' /T /C", "/T /C"),
    ("the owner is not set", "lock", "/setowner ('*' + $sid) /T /C", "/T /C"),
    ("SYSTEM stands in for the user", "lock", " -or ($sid -eq 'S-1-5-18')", ""),
    ("any grant passes the read-back", "lock", "if ($s -ne $want) {", "if ($false) {"),
    ("any owner passes the read-back", "lock", "elseif ($own -ne $sid) {", "elseif ($false) {"),
    ("inheritance is kept", "lock", "$p /inheritance:r /grant:r", "$p /grant:r"),
    ("one lock is enough", "lock", "ldone = 2 and", "ldone >= 1 and"),
    ("the exit code is not read", "lock", "if lerr = 0 and ldone", "if ldone"),
    ("bulk skips it", "tool_bulk", "   if uck then call $tk_lockundo(uf, UNDOF, uck, ucw)", "   null"),
]


def main():
    s = load()
    rows = checks(s)
    if "--selftest" in sys.argv:
        bad = [n for n, ok in rows if not ok]
        if bad:
            print("test-lockundo-units: CANNOT SELFTEST - the live files already fail %s" % bad)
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
        print("test-lockundo-units --selftest: %d of %d mutants caught" % (len(MUTANTS) - missed, len(MUTANTS)))
        return 1 if missed else 0
    for n, ok in rows:
        print("  [%s] %s" % ("PASS" if ok else "FAIL", n))
    if len(rows) != EXPECTED:
        print("CANNOT RUN: expected %d checks, made %d" % (EXPECTED, len(rows)))
        return 2
    failed = sum(1 for n, ok in rows if not ok)
    print("test-lockundo-units: %d checks, %d failed" % (len(rows), failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
