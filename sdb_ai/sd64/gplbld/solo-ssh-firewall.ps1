# solo-ssh-firewall.ps1 - decide whether other computers may reach SD Core Solo's own ssh
# port.  SOLO 28 (the multi-user port's RELEASE_1.1 118), modelled on api-firewall.ps1.
#
#   powershell -ExecutionPolicy Bypass -File solo-ssh-firewall.ps1 -Open              any address
#   powershell -ExecutionPolicy Bypass -File solo-ssh-firewall.ps1 -Restrict          this machine only
#   powershell -ExecutionPolicy Bypass -File solo-ssh-firewall.ps1 -Remove            take the rule away
#   powershell -ExecutionPolicy Bypass -File solo-ssh-firewall.ps1 -Show              report, change nothing
#   powershell -ExecutionPolicy Bypass -File solo-ssh-firewall.ps1 -ScopeFile <path>  write one word and stop
#
# Exit 0 applied, 1 failed, 2 refused.  ELEVATED for -Open, -Restrict and -Remove: creating a
# firewall rule is a machine-wide change, and it is the one step of Solo's ssh that still needs
# an administrator (the sshd itself does not - solo-sshd.ps1).  -Show and -ScopeFile are
# read-only and take no elevation gate.
#
# THE PORT IS 4251 AND THERE IS NO -Port.  The owner ruled it (2 Oct 2026, via the Linux agent,
# mail T3410): Solo's ssh has its OWN port, fixed and not adjustable, next to the API pair
# 4247/4249; the full product keeps the system sshd on 22.  This script does NOT touch Microsoft's
# OpenSSH-Server-In-TCP rule for 22 - that is the full product's (ssh-firewall.ps1 there) and an
# earlier Solo build's "ssh firewall scope" choice is gone with the system-sshd route.
#
# THE RULE IS OURS, AND THE NAME SAYS SO: SD-Solo-SSH-In-TCP.  Nothing else creates a rule for
# 4251, so this script owns it - it makes it and -Remove takes it away at uninstall.  RemoteAddress,
# not Enabled=False, for -Restrict: both leave a local client working because Windows does not
# filter loopback, but a DISABLED rule reads as something that got switched off.
#
# ***NO '::1'.  WINDOWS REFUSES ANY IPv6 LOOPBACK LITERAL IN -RemoteAddress*** and then leaves the
# rule at RemoteAddress=Any (api-firewall.ps1 has the whole story, 30 Aug 2026).  Loopback is not
# filtered by Windows Firewall at all, so 127.0.0.1 alone loses nothing.
#
# THE VERDICT IS GATED ON A READ-BACK, NOT ON HAVING MADE THE CALL (PRE_RELEASE_FIXES 81): the
# rule is re-read and compared with what was asked for, because a CIM error came back
# NON-TERMINATING once and the script went on to report success over an open port.
#
# 18 Nov 26 SD Core Solo - SOLO 78 (audit P-4455, as Linux Solo): THIS RULE IS THE SECOND WALL.  The first is sshd's own listen
# address (solo-sshd.ps1 -Listen: 127.0.0.1 for local, 0.0.0.0 for open), so -Restrict no longer stands alone and a "LOCAL"
# below is the rule's state only; solo-sshd.ps1 -Show reports the address (LISTEN=, LISTENERS=).
#
# NOT MEASURED: that Windows Firewall admits a REMOTE client to 4251 through this rule (only
# loopback was exercised); that is a cycle-time witness from a second computer.
#
# 03 Dec 26 - RELEASE_1.1 438, 442, 445, as Core (the owner, 3 Dec 2026: SD opens every network type; the administrator may narrow
# it; SD keeps that choice through upgrade, reinstall, reload and repair; only turning the door on again reopens every network):
#   438  -Show, -Open and -Restrict read Windows Firewall's three network profiles (Get-NetFirewallProfile, the active store) and
#        print them, then say where Windows Firewall does not filter (off, or inbound Allow by default) and where it blocks all
#        incoming connections (AllowInboundRules False).  Solo's sshd listens on 127.0.0.1 and ::1 when ssh is LOCAL (solo-sshd.ps1
#        ListenAddress), and a firewall that does not filter opens nothing on a loopback listener, so the "does not filter" line is
#        printed only in OPEN mode: 4251 held on another address, or nothing listening and the rule open to any address.  Report only.
#   442  Write-State prints the rule's Profile; enabled inbound Block rules naming Solo's sshd.exe or TCP 4251 are named, never
#        removed (as api-firewall.ps1's RELEASE_1.1 317 warning).  SD's own lock-out rules (SD-Solo-SSH-Guard-<address>,
#        solo-sshguard.ps1) block one address each and are not named.
#   445  -Open -Profiles <Domain,Private,Public|Any> keeps the rule to those network types (a reload of a narrowed door,
#        solo-machine.ps1 -SshProfiles); -Open alone is every type, as before.  -ProfileFile <path> writes the rule's network
#        types (Any, or e.g. Domain,Private) or 'none', read-only, for the uninstaller's doors.saved.
#   447  -Open -KeepAddresses (as api-firewall.ps1; Linux's "ufw: narrowed"): only the reload of a KEPT door passes it.  A rule
#        the administrator narrowed to some addresses keeps exactly those; -Open alone is every address, as before.

param(
    [switch]$Open,
    [switch]$Restrict,
    [switch]$Remove,
    [switch]$Show,
    [string]$ScopeFile = '',
    [string]$Profiles = '',      # 03 Dec 26 - RELEASE_1.1 445: with -Open only
    [string]$ProfileFile = '',   # 03 Dec 26 - RELEASE_1.1 445: read-only, like -ScopeFile
    [switch]$KeepAddresses       # 03 Dec 26 - RELEASE_1.1 447: with -Open only; the reload of a kept door
)

$ErrorActionPreference = 'Stop'

# SOLO_SSH_PORT.  Not a parameter, on purpose - see the header.  solo-sshd.ps1 carries the same
# number and test-solosshd-units.ps1 checks the two agree.
$Port = 4251

$ruleName    = 'SD-Solo-SSH-In-TCP'
$displayName = 'SD Core Solo ssh (port 4251)'

function Get-SshPortRule {
    return (Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue)
}

# THE PORT THE RULE NAMES, as text ('' when there is no rule).
function Get-RulePort($rule) {
    if ($null -eq $rule) { return '' }
    return [string](($rule | Get-NetFirewallPortFilter).LocalPort)
}

function Test-RulePortOk($rule) {
    return ((Get-RulePort $rule) -eq [string]$Port)
}

# ONE PLACE DECIDES OPEN OR SHUT: -ScopeFile, -Show and the read-back verdict below all come
# here, so the three cannot disagree.  A LIST, NOT A SCALAR - RemoteAddress can hold several
# entries - and a missing rule is not open.
# 03 Dec 26 - RELEASE_1.1 437, as Core (owner, 3 Dec 2026: "ssh and the api need to be accessible remotely ... the behavior needs to
# be the same between linux and windows").  OPEN IS EVERY NETWORK TYPE TOO: any address on fewer profiles than Domain, Private and
# Public is not open (Linux's "local and remote" opens the port with no network-type limit).
function Test-RuleAllProfiles($rule) {
    if ($null -eq $rule) { return $false }
    $p = [string]$rule.Profile
    return (($p -eq 'Any') -or (($p -match 'Domain') -and ($p -match 'Private') -and ($p -match 'Public')))
}

function Test-RuleOpen($rule) {
    if ($null -eq $rule) { return $false }
    $addrs = ($rule | Get-NetFirewallAddressFilter).RemoteAddress
    return (([string]$rule.Enabled -eq 'True') -and ($addrs -contains 'Any') -and (Test-RuleAllProfiles $rule))
}

# 03 Dec 26 - RELEASE_1.1 437 (Fable's network audit, D2), as Core: -ScopeFile answers the installer, which must never shut what is
# open, so it keeps "open to any address".  -Show and the -Open read-back use Test-RuleOpen.  A disabled rule is open to nobody.
function Test-RuleAddrOpen($rule) {
    if ($null -eq $rule) { return $false }
    if ([string]$rule.Enabled -ne 'True') { return $false }
    # 03 Dec 26 - RELEASE_1.1 447, as Core: ANY address other than this computer's own is open to someone (was "Any" only).
    return (@(@(($rule | Get-NetFirewallAddressFilter).RemoteAddress) | Where-Object { ($_ -notlike '127.*') -and ($_ -ne '::1') }).Count -gt 0)
}

# 03 Dec 26 - RELEASE_1.1 447: open to some addresses only.
function Test-RuleSomeAddrs($rule) {
    return ((Test-RuleAddrOpen $rule) -and -not (@(($rule | Get-NetFirewallAddressFilter).RemoteAddress) -contains 'Any'))
}

# 03 Dec 26 - RELEASE_1.1 445: a list of network types as one word - 'Any' (or all three), else the named ones in the order Domain,
# Private, Public, joined by commas - or '' when the text holds anything else.  Checks -Profiles and reads a rule's Profile
# ("Domain, Private"), so what -ProfileFile writes is what -Profiles takes.  api-firewall.ps1 has the same function.
function Get-ProfileWord([string]$text) {
    $t = @($text.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
    if ($t.Count -eq 0) { return '' }
    if (($t.Count -eq 1) -and ($t[0] -ieq 'Any')) { return 'Any' }
    $set = @()
    foreach ($x in $t) {
        $n = @(@('Domain', 'Private', 'Public') | Where-Object { $_ -ieq $x })
        if ($n.Count -ne 1) { return '' }
        $set += $n[0]
    }
    $word = @(@('Domain', 'Private', 'Public') | Where-Object { $set -contains $_ })
    if ($word.Count -eq 3) { return 'Any' }
    return ($word -join ',')
}

function Get-RuleProfileWord($rule) {
    if ($null -eq $rule) { return 'none' }
    $w = Get-ProfileWord ([string]$rule.Profile)
    if ($w -eq '') { return ('unreadable ' + [string]$rule.Profile) }
    return $w
}

# 03 Dec 26 - RELEASE_1.1 438: where Solo's sshd listens - 'every' (an address other than loopback: OPEN, ListenAddress 0.0.0.0),
# 'loopback' (127.0.0.1 and ::1 only: LOCAL) or 'none' (nothing listens now: ssh off, or the task not started).
function Get-ListenReach {
    $l = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.LocalAddress })
    if ($l.Count -eq 0) { return 'none' }
    if (@($l | Where-Object { @('127.0.0.1', '::1') -notcontains $_ }).Count -gt 0) { return 'every' }
    return 'loopback'
}

function Format-ProfileNames($names) {
    $n = @($names)
    if ($n.Count -le 1) { return ($n -join '') }
    return ((($n[0..($n.Count - 2)]) -join ', ') + ' and ' + $n[-1])
}

# 03 Dec 26 - RELEASE_1.1 438, the shape of Core's api-firewall.ps1 Write-FirewallProfiles: what Windows Firewall itself does on each
# network type, which decides before SD's rule is read.  The EFFECTIVE values (-PolicyStore ActiveStore: the default store answers
# NotConfigured for a setting nobody set, and a Group Policy value is only in the active one).  Prints its inputs (each profile, the
# listener), then only the two cases that change the answer.  Never changes a profile.  "Does not filter" only in OPEN mode (sshd on
# an address other than loopback; or nothing listening and the rule open to any address): a LOCAL sshd listens on 127.0.0.1 and ::1,
# and an ssh that is off has no listener, and Windows Firewall being off opens neither.
function Write-FirewallProfiles($rule) {
    try {
        $profs = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
    }
    catch {
        Write-Output ('solo-ssh-firewall: could not read whether Windows Firewall is on (' + $_.Exception.Message + ')')
        return
    }
    $unfiltered = @()
    $shut       = @()
    foreach ($p in $profs) {
        Write-Output ('  Windows Firewall, {0} networks: Enabled {1}  DefaultInboundAction {2}  AllowInboundRules {3}' -f
                      $p.Name, $p.Enabled, $p.DefaultInboundAction, $p.AllowInboundRules)
        if (([string]$p.Enabled -eq 'False') -or ([string]$p.DefaultInboundAction -eq 'Allow')) { $unfiltered += [string]$p.Name }
        elseif ([string]$p.AllowInboundRules -eq 'False')                                      { $shut       += [string]$p.Name }
    }
    $reach = Get-ListenReach
    $lis = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.LocalAddress } |
             Sort-Object -Unique)
    if ($lis.Count -eq 0) { Write-Output ('  ssh listener: none on port ' + $Port + ' now') }
    else                  { Write-Output ('  ssh listener: ' + ($lis -join ', ') + ' port ' + $Port) }
    if (($unfiltered.Count -gt 0) -and (($reach -eq 'every') -or (($reach -eq 'none') -and (Test-RuleAddrOpen $rule)))) {
        Write-Output ('solo-ssh-firewall: on ' + (Format-ProfileNames $unfiltered) + ' networks Windows Firewall does not filter, ' +
                      'so other computers can reach ssh port ' + $Port + " whatever SD's rule says")
    }
    if ($shut.Count -gt 0) {
        Write-Output ('solo-ssh-firewall: on ' + (Format-ProfileNames $shut) + ' networks Windows Firewall blocks all incoming connections, ' +
                      "so SD's rule lets nobody in there")
    }
}

# 03 Dec 26 - RELEASE_1.1 442, as api-firewall.ps1's Get-ApiBlockRules (RELEASE_1.1 317; owner: "warn only").  AN INBOUND BLOCK RULE
# WINS OVER OUR ALLOW RULE.  Reported: enabled inbound Block rules for the sshd.exe Solo's SSH task runs (Microsoft's OpenSSH, in
# Program Files or System32 - solo-machine.ps1 Find-Sshd), and ones that name TCP port 4251.  SD's own lock-out rules are left out.
# The query asks for the enabled inbound Block rules only (listing every filter is refused unelevated).
$guardRulePrefix = 'SD-Solo-SSH-Guard-'      # solo-sshguard.ps1 $RulePrefix, solo-machine.ps1 $SshGuardRulePrefix
function Get-SshBlockRules {
    $found = @()
    try {
        $sshds = @([System.IO.Path]::GetFullPath((Join-Path $env:ProgramFiles 'OpenSSH\sshd.exe')),
                   [System.IO.Path]::GetFullPath((Join-Path $env:SystemRoot 'System32\OpenSSH\sshd.exe')))
        foreach ($r in @(Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True -ErrorAction Stop)) {
            if ([string]$r.Name -like ($guardRulePrefix + '*')) { continue }
            $hit = $false
            foreach ($af in @($r | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue)) {
                if ($af.Program -and $af.Program -ne 'Any') {
                    $prog = [Environment]::ExpandEnvironmentVariables($af.Program)
                    foreach ($s in $sshds) { if ($prog -ieq $s) { $hit = $true } }
                }
            }
            foreach ($pf in @($r | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue)) {
                if (($pf.Protocol -eq 'TCP' -or $pf.Protocol -eq 'Any') -and (@($pf.LocalPort) -contains [string]$Port)) { $hit = $true }
            }
            if ($hit) { $found += $r }
        }
    }
    catch {
        # No Block rule at all THROWS "No matching MSFT_NetFirewallRule objects found ..." (measured for api-firewall.ps1, 19 Nov 26):
        # that is the answer "none".  Any other failure is RETURNED as an object and printed by the caller (ps-function-output-trap).
        if ($_.Exception.Message -match 'No (matching )?MSFT_NetFirewallRule objects found') { return }
        return [pscustomobject]@{ Error = $_.Exception.Message }
    }
    return $found
}

function Write-SshBlockWarning {
    foreach ($b in @(Get-SshBlockRules)) {
        if ($b.PSObject.Properties['Error']) { Write-Output ('solo-ssh-firewall: could not read the other firewall rules (' + $b.Error + ')'); continue }
        Write-Output ('solo-ssh-firewall: WARNING - the Windows firewall rule "' + $b.DisplayName + '" (' + $b.Name +
                      ') BLOCKS Solo''s ssh, so other computers cannot connect until it is disabled or removed')
    }
}

function Write-State($rule) {
    if ($null -eq $rule) {
        Write-Output '  rule: not present'
        return
    }
    $filter = $rule | Get-NetFirewallPortFilter
    $addr   = ($rule | Get-NetFirewallAddressFilter).RemoteAddress
    Write-Output ('  rule: {0}  Enabled {1}  Direction {2}  Action {3}' -f
                  $rule.Name, $rule.Enabled, $rule.Direction, $rule.Action)
    # 03 Dec 26 - RELEASE_1.1 442: and the network types it applies on.
    Write-Output ('        LocalPort {0}  RemoteAddress {1}  Profile {2}' -f
                  $filter.LocalPort, ($addr -join ', '), $rule.Profile)
}

try {
    # ANSWERED FIRST and before the elevation gate: it changes nothing, and a caller that gets no
    # answer is worse than one that gets "none".  THREE ANSWERS, because the rule is ours and
    # may be ABSENT.  A rule that names another port admits nothing on this one, so it is 'none'.
    if ($ScopeFile -ne '') {
        $rule = Get-SshPortRule
        if (($null -eq $rule) -or (-not (Test-RulePortOk $rule))) { $verdict = 'none' }
        elseif (Test-RuleAddrOpen $rule)                          { $verdict = 'open' }
        else                                                      { $verdict = 'restricted' }
        [System.IO.File]::WriteAllText($ScopeFile, $verdict, [System.Text.Encoding]::ASCII)
        Write-Output ('solo-ssh-firewall: current scope is ' + $verdict)
        exit 0
    }

    # 03 Dec 26 - RELEASE_1.1 445: the rule's network types, for the uninstaller's doors.saved; read-only and before the elevation
    # gate, as -ScopeFile.  A rule on another port admits nothing here, so it is 'none' too.
    if ($ProfileFile -ne '') {
        $rule = Get-SshPortRule
        if (($null -eq $rule) -or (-not (Test-RulePortOk $rule))) { $word = 'none' } else { $word = Get-RuleProfileWord $rule }
        [System.IO.File]::WriteAllText($ProfileFile, $word, [System.Text.Encoding]::ASCII)
        Write-Output ('solo-ssh-firewall: the rule''s network types are ' + $word + ' (written to ' + $ProfileFile + ')')
        exit 0
    }

    if ($Show) {
        $rule = Get-SshPortRule
        Write-State $rule
        if ($null -eq $rule) {
            Write-Output ('solo-ssh-firewall: state is OFF at the firewall - no rule, so only this computer may reach ssh port ' + $Port)
        } elseif (-not (Test-RulePortOk $rule)) {
            Write-Output ('solo-ssh-firewall: state is OFF at the firewall - the rule is for port ' +
                          (Get-RulePort $rule) + ' and Solo''s ssh is on port ' + $Port +
                          ', so only this computer may reach it')
        } elseif (Test-RuleOpen $rule) {
            Write-Output ('solo-ssh-firewall: state is ON - other computers may reach ssh port ' + $Port + ', on every type of network')
            Write-SshBlockWarning   # 03 Dec 26 - RELEASE_1.1 442: unless a Block rule says otherwise, and then it is named
        } elseif (Test-RuleSomeAddrs $rule) {
            # 03 Dec 26 - RELEASE_1.1 447, as Core: narrowed by address (Linux's "ON for some addresses only").
            Write-Output ('solo-ssh-firewall: state is ON for some addresses only - other computers at ' +
                          (@(($rule | Get-NetFirewallAddressFilter).RemoteAddress) -join ',') + ' may reach ssh port ' + $Port +
                          '; turning remote ssh on opens it to every address, on every type of network')
            Write-SshBlockWarning
        } elseif (Test-RuleAddrOpen $rule) {
            # 03 Dec 26 - RELEASE_1.1 437: any address, but not every network type.
            Write-Output ('solo-ssh-firewall: state is OFF on some networks - other computers may reach ssh port ' + $Port +
                          ' only while Windows calls the network ' + [string]$rule.Profile + '; turning remote ssh on opens it on every type of network')
            Write-SshBlockWarning
        } else {
            Write-Output ('solo-ssh-firewall: state is LOCAL - only this computer may reach ssh port ' + $Port)
        }
        Write-FirewallProfiles $rule   # 03 Dec 26 - RELEASE_1.1 438
        exit 0
    }

    $modes = @($Open, $Restrict, $Remove) | Where-Object { $_ }
    if ($modes.Count -ne 1) {
        Write-Output 'solo-ssh-firewall: give exactly one of -Open, -Restrict, -Remove or -Show'
        exit 1
    }

    # 03 Dec 26 - RELEASE_1.1 445: -Profiles goes with -Open and names Domain, Private, Public (any of them, comma-separated) or Any.
    $profWant = 'Any'
    if ($Profiles -ne '') {
        if (-not $Open) {
            Write-Output 'solo-ssh-firewall: -Profiles goes with -Open only'
            exit 2
        }
        $profWant = Get-ProfileWord $Profiles
        if ($profWant -eq '') {
            Write-Output ('solo-ssh-firewall: -Profiles "' + $Profiles + '" is refused - give Domain, Private and/or Public, comma-separated, or Any')
            exit 2
        }
        Write-Output ('solo-ssh-firewall: -Profiles asks for ' + $profWant)
    }
    $narrow = ($Open -and ($profWant -ne 'Any'))
    if ($KeepAddresses -and -not $Open) {
        Write-Output 'solo-ssh-firewall: -KeepAddresses goes with -Open only'
        exit 2
    }

    $pr = New-Object Security.Principal.WindowsPrincipal(
              [Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Output 'solo-ssh-firewall: this needs an ELEVATED PowerShell - a firewall rule is machine-wide.'
        exit 2
    }

    if ($Remove) {
        $rule = Get-SshPortRule
        if ($null -eq $rule) {
            Write-Output 'solo-ssh-firewall: no rule to remove'
            exit 0
        }
        Remove-NetFirewallRule -Name $ruleName
        if ($null -ne (Get-SshPortRule)) {
            Write-Output "solo-ssh-firewall: FAILED - $ruleName is still there after Remove-NetFirewallRule"
            exit 1
        }
        Write-Output "solo-ssh-firewall: removed $ruleName"
        exit 0
    }

    $remote = if ($Open) { 'Any' } else { '127.0.0.1' }

    # IDEMPOTENT, because the installer runs it on every install including a reinstall: an
    # existing rule is UPDATED, not removed and remade (remaking loses any grouping or profile
    # scoping an administrator applied by hand, and leaves a window with no rule).
    $rule = Get-SshPortRule
    # 03 Dec 26 - RELEASE_1.1 447: the reload of a kept door keeps an administrator's address narrowing (Linux "ufw: narrowed").
    $keptAddrs = @()
    $openAddr = 'Any'
    if ($KeepAddresses -and ($null -ne $rule) -and (Test-RuleSomeAddrs $rule)) {
        $keptAddrs = @(($rule | Get-NetFirewallAddressFilter).RemoteAddress)
        $openAddr = $keptAddrs
        $remote = $keptAddrs
        Write-Output ('solo-ssh-firewall: -KeepAddresses: the rule is narrowed to ' + ($keptAddrs -join ',') +
                      ' and keeps those addresses (no rule for every address is put back)')
    } elseif ($KeepAddresses) {
        Write-Output 'solo-ssh-firewall: -KeepAddresses: the rule is not narrowed by address, so open is every address, as -Open'
    }
    if ($narrow) {
        # 03 Dec 26 - RELEASE_1.1 445: the administrator's narrowed network types, given back by a reload (solo-machine.ps1
        # -SshProfiles from doors.saved).  Made or set at those types in one call, so the rule is never open wider on the way.
        $profList = @($profWant.Split(','))
        if ($null -eq $rule) {
            $null = New-NetFirewallRule -Name $ruleName -DisplayName $displayName `
                        -Description ('Inbound TCP for SD Core Solo''s own ssh server (solo-sshd.ps1), which the ' +
                                      'SD Core Solo SSH startup task runs as the Solo owner.') `
                        -Direction Inbound -Protocol TCP -LocalPort $Port `
                        -Action Allow -Enabled True -RemoteAddress Any -Profile $profList
            Write-Output "solo-ssh-firewall: created $ruleName for port $Port, on $profWant networks only"
        } else {
            Set-NetFirewallRule -Name $ruleName -LocalPort $Port -Protocol TCP `
                                -Enabled True -RemoteAddress $openAddr -Profile $profList
            Write-Output "solo-ssh-firewall: updated $ruleName for port $Port, on $profWant networks only"
        }
    }
    elseif ($null -eq $rule) {
        $null = New-NetFirewallRule -Name $ruleName -DisplayName $displayName `
                    -Description ('Inbound TCP for SD Core Solo''s own ssh server (solo-sshd.ps1), which the ' +
                                  'SD Core Solo SSH startup task runs as the Solo owner.') `
                    -Direction Inbound -Protocol TCP -LocalPort $Port `
                    -Action Allow -Enabled True -RemoteAddress $remote -Profile Any
        Write-Output "solo-ssh-firewall: created $ruleName for port $Port"
    }
    elseif ($Open) {
        # 03 Dec 26 - RELEASE_1.1 437: open is every type of network too, so a rule scoped to fewer profiles is widened.
        Set-NetFirewallRule -Name $ruleName -LocalPort $Port -Protocol TCP `
                            -Enabled True -RemoteAddress $remote -Profile Any
        Write-Output "solo-ssh-firewall: updated $ruleName for port $Port, every type of network"
    }
    else {
        Set-NetFirewallRule -Name $ruleName -LocalPort $Port -Protocol TCP `
                            -Enabled True -RemoteAddress $remote
        Write-Output "solo-ssh-firewall: updated $ruleName for port $Port"
    }

    # THE READ-BACK GATE (see the header).  The state compared is the state on the machine, not
    # the state the script intended to set.
    $applied = Get-SshPortRule
    $addrs   = @($applied | Get-NetFirewallAddressFilter).RemoteAddress
    $isOpen  = Test-RuleOpen $applied
    # 03 Dec 26 - RELEASE_1.1 445: a narrowed -Open reads back as any address, enabled, on exactly the types asked for.
    # 03 Dec 26 - RELEASE_1.1 447: a kept address narrowing reads back as exactly those addresses, on the types asked for.
    if ($keptAddrs.Count -gt 0) {
        $readOk = (Test-RuleSomeAddrs $applied) -and ((@($addrs | Sort-Object) -join ',') -eq (@($keptAddrs | Sort-Object) -join ',')) -and
                  ((Get-RuleProfileWord $applied) -eq $profWant)
    }
    elseif ($narrow) { $readOk = (Test-RuleAddrOpen $applied) -and ((Get-RuleProfileWord $applied) -eq $profWant) }
    else         { $readOk = ($isOpen -eq [bool]$Open) }

    if (($null -eq $applied) -or (-not (Test-RulePortOk $applied)) -or (-not $readOk)) {
        Write-Output ('solo-ssh-firewall: FAILED - the rule does not read back as asked.  Asked for port ' + $Port +
                      ', ' + $(if ($Open) { ($openAddr -join ',') + ' on ' + $profWant } else { $remote }) + '; the rule reads port ' + (Get-RulePort $applied) +
                      ', ' + ($addrs -join ',') + ' on ' + (Get-RuleProfileWord $applied))
        Write-State $applied
        exit 1
    }

    if ($Open) {
        Write-Output "solo-ssh-firewall: other computers MAY reach Solo's ssh on port $Port"
        if ($keptAddrs.Count -gt 0) { Write-Output ('solo-ssh-firewall: only from ' + ($keptAddrs -join ',') + ', as the administrator had it') }
        Write-SshBlockWarning   # 03 Dec 26 - RELEASE_1.1 442: reported, never removed
        if ($narrow) { Write-Output ('solo-ssh-firewall: only while Windows calls the network ' + $profWant + ', as the administrator had it') }
    } else {
        Write-Output "solo-ssh-firewall: Solo's ssh is reachable FROM THIS MACHINE ONLY"
    }

    Write-State $applied
    Write-FirewallProfiles $applied   # 03 Dec 26 - RELEASE_1.1 438: reported after -Open and -Restrict, never changed
    exit 0
}
catch {
    Write-Output ('solo-ssh-firewall: FAILED - ' + $_.Exception.Message)
    Write-Output $_.ScriptStackTrace
    exit 1
}
