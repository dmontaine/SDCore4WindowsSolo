#!/usr/bin/env python3
"""test-soloreach-units.py - who can reach Solo's ssh and API, as Windows Firewall decides it (RELEASE_1.1 438, 442, 445, as Core)

03 Dec 26 - New.  The owner, 3 Dec 2026: SD opens every network type; the administrator may narrow it; SD keeps that choice through
upgrade, reinstall, reload and repair; only turning the door on again reopens every network.

  438  solo-ssh-firewall.ps1, api-firewall.ps1 Write-FirewallProfiles: the active store's three profiles, printed; "does not filter"
       only when the listener is on an address other than loopback (or nothing listens and the rule is open to any address: Solo's
       LOCAL listens on loopback), "blocks all incoming connections"; called from -Show and after -Open/-Restrict
  442  Write-State prints Profile; solo-ssh-firewall names enabled inbound Block rules for sshd.exe or TCP 4251 (not SD's own
       lock-out rules), after -Show ON and -Open, and never removes one
  445  -Open -Profiles (checked, exit 2 otherwise) and -ProfileFile in both; solo-machine.ps1 Remove notes an open door's types in
       doors.saved and Install passes -ApiProfiles/-SshProfiles to -Open -Profiles; sd-solo.iss reads api.profiles=/ssh.profiles=
       (six narrowed lists only) and passes them on a reload; an upgrade never runs -Open; -Retarget's adoption keeps the types

Reads source only.  NOT MEASURED HERE: any of it on a real firewall (an install with a narrowed rule, Keep, reinstall, -Show).
  python test-soloreach-units.py [--selftest]
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
FILES = {
    "ssh": os.path.join(HERE, "solo-ssh-firewall.ps1"),
    "api": os.path.join(HERE, "api-firewall.ps1"),
    "mach": os.path.join(HERE, "solo-machine.ps1"),
    "iss": os.path.join(HERE, "sd-solo.iss"),
}
EXPECTED = 18
GATE = "(($reach -eq 'every') -or (($reach -eq 'none') -and (Test-RuleAddrOpen $rule)))"
READBACK = "if ($narrow) { $readOk = (Test-RuleAddrOpen $applied) -and ((Get-RuleProfileWord $applied) -eq $profWant) }"
ISS_API = "if KeptDoorsUsed and (not ApiAnswered) and ApiNetworkWanted and (KeptApiProfiles <> '') then"
ISS_SSH = "if KeptDoorsUsed and (not SshAnswered) and SshOpenWanted and (KeptSshProfiles <> '') then"
ISS_SIX = ("(V = 'Domain') or (V = 'Private') or (V = 'Public') or (V = 'Domain,Private') or (V = 'Domain,Public') or "
           "(V = 'Private,Public')")


def load():
    out = {}
    for k, p in FILES.items():
        if not os.path.isfile(p):
            print("test-soloreach-units: NO TREE - missing " + p)
            sys.exit(2)
        with open(p, encoding="utf-8", errors="replace") as f:
            out[k] = f.read().replace("\r\n", "\n")
    return out


def code(text):
    return "\n".join(l for l in text.split("\n") if not l.lstrip().startswith("#"))


def between(text, a, b):
    i = text.find(a)
    if i < 0:
        return ""
    j = text.find(b, i + len(a))
    return text[i:j] if j >= 0 else ""


def checks(s):
    rows = []

    def ck(name, ok):
        rows.append((name, bool(ok)))

    for k in ("ssh", "api"):
        t = code(s[k])
        ck("R1 %s 438: the active store's profiles are read and both cases are said in Core's words" % k,
           "Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop" in t
           and "networks Windows Firewall does not filter, " in t
           and "networks Windows Firewall blocks all incoming connections, " in t
           and "Windows Firewall, {0} networks: Enabled {1}  DefaultInboundAction {2}  AllowInboundRules {3}" in t)
        ck("R2 %s 438: 'does not filter' only when the listener is not loopback-only (open mode)" % k,
           ("if (($unfiltered.Count -gt 0) -and " + GATE + ") {") in t
           and "if (@($l | Where-Object { @('127.0.0.1', '::1') -notcontains $_ }).Count -gt 0) { return 'every' }" in t)
        ck("R3 %s 438: reported from -Show and after -Open/-Restrict" % k,
           "Write-FirewallProfiles $rule   # 03 Dec 26 - RELEASE_1.1 438" in t
           and "Write-FirewallProfiles $applied   # 03 Dec 26 - RELEASE_1.1 438" in t)
        ck("R4 %s 442: Write-State prints the rule's Profile" % k,
           "LocalPort {0}  RemoteAddress {1}  Profile {2}' -f" in t and "$filter.LocalPort, ($addr -join ', '), $rule.Profile)" in t)
        ck("R6 %s 445: -Profiles is checked and refused (exit 2) without -Open or with another word; -ProfileFile writes the types" % k,
           "if (-not $Open) {" in t and "-Profiles goes with -Open only'\n            exit 2" in t
           and "$profWant = Get-ProfileWord $Profiles\n        if ($profWant -eq '') {" in t
           and "[System.IO.File]::WriteAllText($ProfileFile, $word, [System.Text.Encoding]::ASCII)" in t)
        ck("R7 %s 445: a narrowed -Open makes or sets the rule on those types only and reads them back" % k,
           # 03 Dec 26 - RELEASE_1.1 447: the set of an existing rule takes $openAddr ('Any' unless a kept rule was narrowed by
           # address; test-nettypes N5 holds that); a new rule is still made at Any
           t.count("-Enabled True -RemoteAddress Any -Profile $profList") == 1
           and t.count("-Enabled True -RemoteAddress $openAddr -Profile $profList") == 1
           and "$openAddr = 'Any'" in t and READBACK in t
           and "$narrow = ($Open -and ($profWant -ne 'Any'))" in t)

    t = code(s["ssh"])
    ck("R5 ssh 442: Block rules for sshd.exe or TCP 4251 are named after -Show ON and -Open, SD's lock-out rules skipped, none removed",
       "if ([string]$r.Name -like ($guardRulePrefix + '*')) { continue }" in t
       and "foreach ($s in $sshds) { if ($prog -ieq $s) { $hit = $true } }" in t
       and "(@($pf.LocalPort) -contains [string]$Port)) { $hit = $true }" in t
       and "Write-SshBlockWarning   # 03 Dec 26 - RELEASE_1.1 442: unless" in t
       and "Write-SshBlockWarning   # 03 Dec 26 - RELEASE_1.1 442: reported" in t
       and all("-Name $ruleName" in l for l in t.split("\n")
               if l.strip().startswith(("Remove-NetFirewallRule", "Set-NetFirewallRule", "Disable-NetFirewallRule"))))

    a = code(s["api"])
    ck("R12 api 445: -Retarget's adoption keeps the old rule's network types and checks them",
       "-Action Allow -Enabled $enabled -RemoteAddress $scope -Profile $legacy.Profile" in a
       and "-or ((Get-RuleProfileWord $made) -ne $profBefore)) {" in a)

    m = code(s["mach"])
    keep = between(m, "if ($Action -eq 'Remove' -and $KeepHostKey) {", "Note '--- scheduled jobs (their tasks")
    ck("R8 mach 445: Remove with Keep notes only an OPEN door's types, read by -ProfileFile, only a word -Profiles takes",
       "if ($pd.word -cne 'open') { continue }" in keep
       and "$null = Invoke-Shipped $pd.script @('-ProfileFile', $pfTmp)" in keep
       and "-cmatch '^(Any|Domain|Private|Public|Domain,Private|Domain,Public|Private,Public)$'" in keep
       and "'ssh=' + $doorSsh + \"`r`n\") + $profNote, [Text.Encoding]::ASCII)" in keep)
    ck("R9 mach 445: Install gives -ApiProfiles / -SshProfiles to -Open -Profiles",
       "if ($ApiProfiles -ne '') { $apiOpenArgs += @('-Profiles', $ApiProfiles) }" in m
       and "Invoke-Shipped 'api-firewall.ps1' $apiOpenArgs }" in m
       and "if (($SshScope -eq 'open') -and ($SshProfiles -ne '')) { $sshFwArgs += @('-Profiles', $SshProfiles) }" in m
       and "$c = Invoke-Shipped 'solo-ssh-firewall.ps1' $sshFwArgs" in m)
    upg = between(m, "Note '--- API firewall rule port'", "Note '--- API listener bind'")
    ck("R11 mach 445: an upgrade never runs -Open (API: -Retarget only; ssh: the rule left as it is)",
       upg != "" and "-Open" not in upg and "@('-Retarget')" in upg
       and "if ($Action -ne 'Upgrade') {\n        Note ''\n        Note '--- API firewall rule'" in m
       and "if ($Action -eq 'Install' -and $SshScope -ne 'leave') {" in m
       and "' (left as it is)')" in m)

    i = s["iss"]
    ck("R10 iss 445: the reload reads only the six narrowed lists, for an open door, and passes them unless a control file answered",
       ISS_SIX in i
       and "KeptApiProfiles := KeptDoorProfiles(SoloRoot + '\\doors.saved', 'api');" in i
       and "KeptSshProfiles := KeptDoorProfiles(SoloRoot + '\\doors.saved', 'ssh');" in i
       and "if KeptApi = 'open' then" in i and "if KeptSsh = 'open' then" in i
       and (ISS_API + "\n      Extra := Extra + ' -ApiProfiles ' + KeptApiProfiles;") in i
       and (ISS_SSH + "\n        Extra := Extra + ' -SshProfiles ' + KeptSshProfiles;") in i)
    return rows


MUTANTS = [
    # (label, file, old, new, row id that must go red)
    ("ssh reads the default store", "ssh", "-PolicyStore ActiveStore ", "", "R1 ssh"),
    ("api reads the default store", "api", "-PolicyStore ActiveStore ", "", "R1 api"),
    ("ssh says 'does not filter' for a loopback listener", "ssh", GATE, "($true)", "R2 ssh"),
    ("api says 'does not filter' for a loopback listener", "api", GATE, "($true)", "R2 api"),
    ("ssh -Open no longer reports the profiles", "ssh", "    Write-FirewallProfiles $applied", "    # Write-FirewallProfiles $applied", "R3 ssh"),
    ("api -Show no longer reports the profiles", "api", "        Write-FirewallProfiles $rule", "        # Write-FirewallProfiles $rule", "R3 api"),
    ("ssh Write-State drops Profile", "ssh", "LocalPort {0}  RemoteAddress {1}  Profile {2}' -f", "LocalPort {0}  RemoteAddress {1}' -f", "R4 ssh"),
    ("api Write-State drops Profile", "api", "LocalPort {0}  RemoteAddress {1}  Profile {2}' -f", "LocalPort {0}  RemoteAddress {1}' -f", "R4 api"),
    ("ssh names SD's own lock-out rules", "ssh", "if ([string]$r.Name -like ($guardRulePrefix + '*')) { continue }", "", "R5 ssh"),
    ("ssh -Profiles accepted with -Restrict", "ssh", "if (-not $Open) {", "if ($false) {", "R6 ssh"),
    ("api -Profiles not checked", "api", "$profWant = Get-ProfileWord $Profiles", "$profWant = $Profiles", "R6 api"),
    ("ssh narrowed read-back ignores the types", "ssh", READBACK, "if ($narrow) { $readOk = (Test-RuleAddrOpen $applied) }", "R7 ssh"),
    ("api narrowed read-back ignores the types", "api", READBACK, "if ($narrow) { $readOk = (Test-RuleAddrOpen $applied) }", "R7 api"),
    ("a local door's types are noted too", "mach", "if ($pd.word -cne 'open') { continue }", "", "R8 mach"),
    ("Install drops -ApiProfiles", "mach", "Invoke-Shipped 'api-firewall.ps1' $apiOpenArgs }", "Invoke-Shipped 'api-firewall.ps1' @('-Open') }", "R9 mach"),
    ("the reload's types beat the control file", "iss", ISS_API, "if ApiNetworkWanted and (KeptApiProfiles <> '') then", "R10 iss"),
    ("an upgrade opens ssh", "mach", "if ($Action -eq 'Install' -and $SshScope -ne 'leave') {", "if ($SshScope -ne 'leave') {", "R11 mach"),
    ("adoption makes the new rule on every type", "api", " -RemoteAddress $scope -Profile $legacy.Profile", " -RemoteAddress $scope", "R12 api"),
]


def main():
    s = load()
    rows = checks(s)
    if "--selftest" in sys.argv:
        bad = [n for n, ok in rows if not ok]
        if bad:
            print("test-soloreach-units: CANNOT SELFTEST - the live files already fail %s" % bad)
            return 2
        missed = 0
        for label, name, old, new, want in MUTANTS:
            n = s[name].count(old)
            if n != 1:
                print("  [FAIL] %s: the text to mutate matches %d times in %s, not once" % (label, n, name))
                missed += 1
                continue
            m = dict(s)
            m[name] = s[name].replace(old, new)
            caught = [r for r, ok in checks(m) if not ok]
            hit = [r for r in caught if r.startswith(want + " ")]
            print("  [%s] %s%s" % ("pass" if hit else "FAIL", label, ("  <- " + hit[0]) if hit else ("  NOT CAUGHT by " + want)))
            if not hit:
                missed += 1
        print("test-soloreach-units --selftest: %d of %d mutants caught" % (len(MUTANTS) - missed, len(MUTANTS)))
        return 1 if missed else 0
    for n, ok in rows:
        print("  [%s] %s" % ("PASS" if ok else "FAIL", n))
    if len(rows) != EXPECTED:
        print("CANNOT RUN: expected %d checks, made %d" % (EXPECTED, len(rows)))
        return 2
    failed = sum(1 for n, ok in rows if not ok)
    print("test-soloreach-units: %d checks, %d failed" % (len(rows), failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
