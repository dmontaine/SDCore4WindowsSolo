#!/usr/bin/env python3
"""test-nettypes-units.py - Solo's "remote" ssh and API reach this computer on EVERY type of network (RELEASE_1.1 437, as Core)

03 Dec 26 - New, as SD Core's test-nettypes-units.py.  The owner, 3 Dec 2026: "ssh and the api need to be accessible remotely (ie:
remote workers, traveling administrators, etc. ... the behavior needs to be the same between linux and windows."  Solo's own rules
were made with Windows' default profile (every type), but "open" never widened a rule an administrator had scoped to fewer.

  solo-ssh-firewall.ps1, api-firewall.ps1   open = enabled, RemoteAddress Any AND every profile; -Open sets -Profile Any on a new
                                            rule and widens an existing one; -Show names a rule open on fewer types; -ScopeFile (the
                                            installer's read) keeps "open to any address", so it never shuts what was open

  both scripts, solo-machine.ps1,          (RELEASE_1.1 447, as Core and Linux's "ufw: narrowed") -Open -KeepAddresses keeps a rule
  sd-solo.iss                               narrowed by address on those addresses; only the reload of a KEPT door passes it

Reads source only.  NOT MEASURED HERE: a connection from another computer on a Public network.
  python test-nettypes-units.py [--selftest [--from=N]]     --from=N runs the mutants from the Nth (1-based) on: 7 = 447's
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
FILES = {
    "ssh": os.path.join(HERE, "solo-ssh-firewall.ps1"),
    "api": os.path.join(HERE, "api-firewall.ps1"),
    "mach": os.path.join(HERE, "solo-machine.ps1"),
    "iss": os.path.join(HERE, "sd-solo.iss"),
}
EXPECTED = 11
KEEP_IF = "if ($KeepAddresses -and ($null -ne $rule) -and (Test-RuleSomeAddrs $rule)) {"
KEEP_OK = "$readOk = (Test-RuleSomeAddrs $applied) -and ((@($addrs | Sort-Object) -join ',') -eq (@($keptAddrs | Sort-Object) -join ','))"
KEEP_SET = "-Enabled True -RemoteAddress $openAddr -Profile $profList"
ISS_API = "if KeptDoorsUsed and (not ApiAnswered) and ApiNetworkWanted then\n      Extra := Extra + ' -KeepApiAddresses';"
ISS_SSH = "if KeptDoorsUsed and (not SshAnswered) and SshOpenWanted then\n        Extra := Extra + ' -KeepSshAddresses';"
MACH_API = "if ($KeepApiAddresses) { $apiOpenArgs += @('-KeepAddresses') }"
MACH_SSH = "if (($SshScope -eq 'open') -and $KeepSshAddresses) { $sshFwArgs += @('-KeepAddresses') }"
ALLPROF = "return (($p -eq 'Any') -or (($p -match 'Domain') -and ($p -match 'Private') -and ($p -match 'Public')))"
OPEN = "return (([string]$rule.Enabled -eq 'True') -and ($addrs -contains 'Any') -and (Test-RuleAllProfiles $rule))"
# 03 Dec 26 - RELEASE_1.1 447, as Core: any address but this computer's own is open (a rule narrowed by address is not shut)
ADDR = "return (@(@(($rule | Get-NetFirewallAddressFilter).RemoteAddress) | Where-Object { ($_ -notlike '127.*') -and ($_ -ne '::1') }).Count -gt 0)"
SCOPE = "elseif (Test-RuleAddrOpen $rule)                          { $verdict = 'open' }"


def load():
    out = {}
    for k, p in FILES.items():
        if not os.path.isfile(p):
            print("test-nettypes-units: NO TREE - missing " + p)
            sys.exit(2)
        with open(p, encoding="utf-8", errors="replace") as f:
            out[k] = f.read()
    return out


def code(text):
    return "\n".join(l for l in text.split("\n") if not l.lstrip().startswith("#"))


def checks(s):
    rows = []

    def ck(name, ok):
        rows.append((name, bool(ok)))

    for k in ("ssh", "api"):
        t = code(s[k])
        ck("N1 %s: open is enabled, any address AND every network type" % k, ALLPROF in t and OPEN in t)
        ck("N2 %s: a new rule is -Profile Any, and -Open widens an existing one to -Profile Any" % k,
           "-Action Allow -Enabled True -RemoteAddress $remote -Profile Any" in t
           and "elseif ($Open) {" in t and "-Enabled True -RemoteAddress $remote -Profile Any\n" in t)
        ck("N3 %s: -ScopeFile keeps 'open to any address' (the installer never shuts what was open)" % k, ADDR in t and SCOPE in t)
        ck("N4 %s: -Show names a rule open on fewer network types" % k, "state is OFF on some networks" in t)
        # 03 Dec 26 - RELEASE_1.1 447: the reload of a kept door keeps an address narrowing, set and read back as exactly it
        ck("N5 %s: -Open -KeepAddresses keeps a rule narrowed by address on those addresses (also with -Profiles), read back as them" % k,
           KEEP_IF in t and "$remote = $keptAddrs" in t and "$openAddr = $keptAddrs" in t and KEEP_SET in t and KEEP_OK in t
           and "if ($KeepAddresses -and -not $Open) {" in t)
    mach, iss = code(s["mach"]), s["iss"]
    ck("N6 only the reload of a KEPT door keeps addresses: sd-solo.iss passes -KeepApiAddresses / -KeepSshAddresses under "
       "KeptDoorsUsed and no control-file answer, and solo-machine hands them to -Open",
       ISS_API in iss and ISS_SSH in iss and MACH_API in mach and MACH_SSH in mach
       and iss.count("-KeepApiAddresses") == 1 and iss.count("-KeepSshAddresses") == 1)
    return rows


MUTANTS = [
    ("ssh open is address only again", "ssh", OPEN, "return (($addrs -contains 'Any') -and (Test-RuleAllProfiles $rule))"),
    ("api open is address only again", "api", OPEN, "return (($addrs -contains 'Any') -and (Test-RuleAllProfiles $rule))"),
    ("a new ssh rule takes Windows' default", "ssh", "-Action Allow -Enabled True -RemoteAddress $remote -Profile Any", "-Action Allow -Enabled True -RemoteAddress $remote"),
    ("the installer's API read wants every type", "api", SCOPE, "elseif (Test-RuleOpen $rule)                              { $verdict = 'open' }"),
    ("a rule narrowed by address reads shut again", "ssh", ADDR, "return (@(($rule | Get-NetFirewallAddressFilter).RemoteAddress) -contains 'Any')"),
    ("Private alone counts as every type", "api", "-and ($p -match 'Public')))", "))"),
    # 7-12: 03 Dec 26, RELEASE_1.1 447 (--from=7)
    ("api: kept addresses widened to every address", "api", "$remote = $keptAddrs", "$remote = 'Any'"),
    ("ssh: a narrowed-types reload widens the addresses", "ssh", KEEP_SET, "-Enabled True -RemoteAddress Any -Profile $profList"),
    ("ssh: a kept narrowing read back as open to every address", "ssh", KEEP_OK,
     "$readOk = (Test-RuleOpen $applied) -and ((@($addrs | Sort-Object) -join ',') -eq (@($keptAddrs | Sort-Object) -join ','))"),
    ("the installer always asks to keep the API's addresses", "iss", ISS_API,
     "if KeptDoorsUsed or ApiNetworkWanted then\n      Extra := Extra + ' -KeepApiAddresses';"),
    ("solo-machine drops -KeepSshAddresses", "mach", MACH_SSH, "if ($false) { }"),
    ("api: -KeepAddresses taken without -Open", "api", "if ($KeepAddresses -and -not $Open) {", "if ($false) {"),
]


def main():
    s = load()
    rows = checks(s)
    if "--selftest" in sys.argv:
        bad = [n for n, ok in rows if not ok]
        if bad:
            print("test-nettypes-units: CANNOT SELFTEST - the live files already fail %s" % bad)
            return 2
        missed = 0
        start = 1
        for a in sys.argv[1:]:
            if a.startswith("--from="):
                start = int(a.split("=", 1)[1])
        run = MUTANTS[start - 1:]
        if not run:
            print("test-nettypes-units: --from=%d leaves no mutant (there are %d)" % (start, len(MUTANTS)))
            return 2
        print("test-nettypes-units --selftest: mutants %d-%d of %d" % (start, len(MUTANTS), len(MUTANTS)))
        for label, name, old, new in run:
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
        print("test-nettypes-units --selftest: %d of %d mutants caught" % (len(run) - missed, len(run)))
        return 1 if missed else 0
    for n, ok in rows:
        print("  [%s] %s" % ("PASS" if ok else "FAIL", n))
    if len(rows) != EXPECTED:
        print("CANNOT RUN: expected %d checks, made %d" % (EXPECTED, len(rows)))
        return 2
    failed = sum(1 for n, ok in rows if not ok)
    print("test-nettypes-units: %d checks, %d failed" % (len(rows), failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
