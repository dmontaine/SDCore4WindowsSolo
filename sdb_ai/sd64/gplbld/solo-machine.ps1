# solo-machine.ps1 - SD Core Solo's ONE elevated step.  SOLO 8 (with SOLO 3 and 7).
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File solo-machine.ps1
#       -Action Install|Upgrade|Remove -ForUser <DOMAIN\user> -AppDir <dir>
#       -Result <file> [-Api] [-ApiNetwork] [-SshScope open|restrict|leave]
#       [-SshIntoSd] [-NewHostKey]     (03 Dec 26, RELEASE_1.1 432: Install after "start clean" - a new ssh host key)
#
# Started by sd-solo.iss through ONE UAC prompt (ShellExec 'runas'), never by
# hand.  Exit 0 every step passed, 1 a step failed, 2 refused (not elevated, or
# an input missing).  The report goes to -Result, which the installer shows.
#
# THE USER IS PASSED IN, NOT READ HERE (probe-solo-elevated.ps1, SOLO 1): this
# process is whoever approved the prompt, which in the over-the-shoulder case
# is a different administrator.  Every action is for -ForUser.
#
#   Install  the startup task (registered and started), the API firewall rule,
#            Solo's own ssh server (a second startup task, its firewall rule) and
#            the removal of any old system-sshd block an earlier build wrote.
#   Upgrade  the startup tasks only, plus the removal of that old block - an
#            upgrade does not revisit the choices (the API and ssh firewall
#            rules are left as they are; the API one only has its port moved).
#   Remove   both tasks, the sshd it started, both firewall rules, and any old
#            system-sshd block.  Microsoft's own OpenSSH rule for port 22 is
#            never touched: it is the full product's.  With Keep (-KeepHostKey)
#            the two firewall rules stay as they are (SOLO 96).
#   All three, 18 Nov 26 (P-0288): the Application event log source sd-audit is
#            registered on Install and Upgrade and removed on Remove (best effort).
#
# THE STARTUP TASK (SOLO 3, SOLO 1's measurement): an S4U task for the user, at
# startup, running "sd.exe -start" - so SD runs while nobody is signed in
# (ruling 2).  It holds the full administrator token for an administrator user
# whatever -RunLevel says (measured 25 Sep 2026); sd.exe drops it itself
# (ruling 16, win32token.c).  No time limit: whether Task Scheduler leaves the
# daemon running after "sd -start" returns is NOT YET MEASURED, and a limit
# would be one more thing that could stop it.  This script reports it.
#
# SOLO'S SSH IS ITS OWN SSHD, ON ITS OWN PORT (SOLO 28, the owner's ruling of 2 Oct 2026, put
# to him by the Linux agent - mail T3410).  "Separate port for sd-solo": fixed 4251, not
# adjustable; routing by PORT, not login name; the full product keeps the system sshd on 22.
# What this script does for it:
#   - has solo-sshd.ps1 -Install make the ADMIN-ONLY machine folder, %ProgramData%\SDCoreSolo\ssh
#     (sshd_config, host key; permissions read back - a SYSTEM process must not trust a file a
#     user can write), then registers a SECOND startup task, "SD Core Solo SSH": SYSTEM, at
#     startup, no time limit, restarted on failure, running sshd.exe ITSELF against that config -
#     never a script of the user's - so ssh is reachable from boot with nobody signed in (owner,
#     25 Sep 2026).  WHY SYSTEM: the owner ruled (2 Oct 2026) that ssh takes the Windows ACCOUNT
#     NAME AND PASSWORD, never a key to set up first, and a per-user sshd verifies that password
#     but cannot start the session (CreateProcessAsUserW 1314 - measured, solo-sshd.ps1's header).
#   - checks it: the task ran, 4251 listens, the sshd that answers was made from the machine
#     config and runs as SYSTEM, and ssh-keyscan's host key is the .pub in the machine folder.
#   - the firewall rule SD-Solo-SSH-In-TCP for 4251 (solo-ssh-firewall.ps1): -SshScope open (other
#     computers) or restrict (this machine only).  "leave" makes none.  Since SOLO 78 the same choice is sshd's listen
#     address (0.0.0.0 or 127.0.0.1), and the rule is the second wall.
#   - REMOVES the old route: the "Match User" block an earlier build wrote into the SYSTEM
#     sshd_config (between the markers below), on Install, Upgrade and Remove.  It never sets or
#     changes the system sshd's startup type; an earlier build set it to Automatic and that is
#     left as it is, because the full product may be using it.
# -SshIntoSd means "set up Solo's own ssh server" (the name is kept so the installer's call is
# unchanged).  06 Oct 26 - SOLO 36: it is a CHOICE now (the owner reversed SOLO 28's "not a
# choice"), so an Install without -SshIntoSd sets up nothing for ssh; and an UPGRADE sets Solo's
# sshd up again only where it is already set up (its task is registered, or the old route's block
# was just taken out) - it never turns ssh on for a computer whose user chose otherwise.  The
# -Managed switch is gone: it only opened the ssh port on upgrading a managed computer.
# NOT MEASURED: a Windows PASSWORD login through the SYSTEM sshd (the owner types his own; the
# cycle's verify-solo leg uses a key, which stays possible as an extra), and that Windows
# Firewall admits a remote client through the rule (WITNESSED 2 Oct 2026 for the first build).
#
# 12 Nov 26 - SOLO 62, THE DOORS (the owner: REMOTE.API and REMOTE.SSH from any session that passed SD's admin gate, remote ones
# included, through a helper; "by design solo is less secure than core").  Install and Upgrade also register a THIRD task,
# "SD Core Solo Doors": SYSTEM, no trigger, runs solo-doors.ps1 -Serve with -AppDir and -ForUser fixed here, and its security
# descriptor lets -ForUser start it (read and execute) and nothing more.  They make %ProgramData%\SDCoreSolo\doors, where the
# helper writes its answer: SYSTEM and Administrators full control, -ForUser read only.  Remove takes both away.
#   (12 Nov 26, the owner's "Installer keeps the MSI": when ssh is set up from SD on a computer with no ssh server, the OpenSSH
#   MSI the installer kept in <Solo folder>\ssh-server is installed first, by Install-SshMsi.)
#   -Action Doors -Door api|ssh -Mode off|local|open   is what that helper runs, once it has checked a request, so each change
# is made by the same steps an install makes (one copy of each): the API's listener switch and rule; ssh's task (Register-SshTask
# when it was never set up - the owner's "set it up from the page") and rule.  The API listener only moves when SD next starts;
# nothing here restarts SD.
#
# 16 Nov 26 Windows port - from Linux Solo 2d3db81 (S.247), SCHEDULED JOBS (the owner's decisions of 16 Nov 2026).  A job is a task
# "\SD Core Solo Jobs\sd-solo-job-<name>": the Solo user (-ForUser, by SID), LogonType S4U ("do not store password") so that it runs while
# the user is signed out, the least privilege, and ONE action, fixed here: <Solo folder>\usr\bin\sd-solo.exe run.job <name>.  The
# trigger is one of SD Core's five schedule shapes (SD Core's sd-jobs.ps1 Get-JobSchedule, copied); no missed run is made up
# (StartWhenAvailable false, Linux's Persistent=false) and a run still going is not doubled (IgnoreNew).  The command a job runs is never
# here: it is in the user's $jobs, which RUN.JOB reads.  THE FOLDER is SYSTEM and Administrators only, as SD Core's \SD is, for SD Core's
# measured reason (sd-taskfolder.ps1: the root gives Authenticated Users write, so anyone could make the folder first or plant a task
# in it); it is "SD Core Solo Jobs" and not "SD Core Solo" because the startup task has that name in the root, and a task and a folder
# are a file and a directory in the same System32\Tasks folder (not measured; the layout).  Each task also lets -ForUser READ it, so
# SET.JOB's list can show the next and the last run; nothing lets the user change one.
#   -Action Job -JobOp set|delete|run -JobName <name> [-JobSchedule <schedule>]   is what the doors helper runs for a checked job
# request (solo-doors.ps1): set registers the task (only when $jobs\<name> already holds that schedule: SET.JOB writes the definition
# first), delete stops and removes it, run starts it now.  The verdict line names the result: "JOB RESULT   : set|deleted|absent|started".
#   Install and Upgrade give every definition in $jobs its task (a reload's kept $jobs, which solo-setup.ps1 copied back before this step;
#   one that fails is said and the rest go on, as Linux's JOBS-RESTORE); Remove takes every job task and the folder away FIRST, so that
#   no job starts while SD is being taken down.  $jobs is the user's data: the uninstaller's Keep keeps it (sd-solo.iss KeepDataPass).
# NOT MEASURED when written: that SYSTEM (the doors helper) can register an S4U task for the Solo user; that the user can read a task in a
# folder it cannot write; a job's task firing with the user signed out.  A sitting owes them.
#
# 20 Nov 26 SD Core Solo - SOLO 74, SUPERSEDING THE PARAGRAPH ABOVE (sit8, 20 Nov 2026): SYSTEM CANNOT register the user's S4U task.
# SET.JOB ADD failed on the VM; probe-solojob ran this script's job step as the user (PASS) and as SYSTEM ("Access is denied"), as row
# 280 had measured on 13 Nov.  The owner's choice ("option 1"): ONE task, the job clock "\SD Core Solo Jobs\sd-solo-jobs-clock", the
# Solo user, S4U, least privilege, one action <Solo folder>\usr\bin\sd-solo.exe run.jobs.due every minute, registered here on Install and
# Upgrade (Set-JobClock: an older install's per-job tasks are removed first) and removed on Remove.  SD decides what is due (RUN.JOBS.DUE,
# !SOLO_JOB_TIMES), so a job never needs a task of its own and -Action Job is gone.  The clock lets -ForUser read and start it.
# It registers only when the elevated process IS -ForUser (the user approved the prompt); otherwise the finish page says the jobs do not run.
#
# 17 Nov 26 SD Core Solo - four-version audit D1, from Linux Solo's solo-sshguard.py (LSOLO 29): THE ssh LOCK-OUT.  Wherever Solo's
# ssh is set up (Register-SshTask: install, upgrade, the doors helper), a SYSTEM task "SD Core Solo SSH Guard" runs the admin-only
# copy of solo-sshguard.ps1; three wrong passwords from one address in ten minutes block that address on 4251 for ten minutes
# (a Windows Firewall rule per address).  Remove-SshTask takes the task and every lock-out rule away first.
#
# 18 Nov 26 SD Core Solo - SOLO 78 (four-version audit P-4455; Linux Solo's solo-service.sh ListenStream 127.0.0.1:4251 / 0.0.0.0:4251):
# ssh's LOCAL IS THE LISTEN ADDRESS, as the API's is (APILOCAL).  Register-SshTask takes local or open and has solo-sshd.ps1 -Install
# write "ListenAddress 127.0.0.1" or "ListenAddress 0.0.0.0", then checks the addresses that hold 4251 (Get-SshListenVerdict); the
# firewall rule stays as the second wall.  Install: -SshScope open is open, restrict local.  Upgrade: the config's own line, and for
# a config from before this (no line, every address) open only when the rule is open, else local (Resolve-SshUpgradeListen; nothing
# the user opened is shut).  Doors: a move between local and open, or a config with no line, sets the server up again with the new
# address (sshd reads its config only at start); the same mode only re-enables the task.
# 18 Nov 26 - SOLO 78, the same day: both modes also listen on ::1 (Windows' ssh client tries ::1 for "localhost" and does not fall
# back; measured, solo-sshd.ps1's header).  The verdict wants exactly {127.0.0.1, ::1} or {0.0.0.0, ::1}; a config without ::1
# (local-v4only / open-v4only) is its mode on an upgrade and differs from it at the doors, so both write it again.
#
# 03 Dec 26 - RELEASE_1.1 445, as Core (the owner, 3 Dec 2026: SD opens every network type; the administrator may narrow it; SD keeps
# that choice through upgrade, reinstall, reload and repair; only turning the door on again reopens every network).  Remove with Keep
# notes each OPEN door's network types in doors.saved (api.profiles= / ssh.profiles=, read with the firewall scripts' -ProfileFile);
# a reload passes them back as -ApiProfiles / -SshProfiles, and Install gives them to -Open -Profiles, so a narrowed door comes back
# narrowed.  A note with no such line (an older uninstall) is every type.  An UPGRADE never runs -Open or -Restrict (the API rule only
# has its port moved, -Retarget; the ssh rule is "left as it is"), so it cannot widen a narrowed rule.  The doors (-Action Doors) are
# the administrator turning a door on, so -Open there is every type, as before.
#
# 03 Dec 26 - SOLO 96, as Linux Solo (its uninstaller keeps its rules at Keep; the owner, 21 Nov 2026, mail 2026-11-21T2150: "if they
# have saved accounts and data that that includes leaving the port as it is as they are probably going to reinstall").  Remove with
# Keep (-KeepHostKey) leaves the API rule and the ssh rule exactly as they are; with nothing listening on 4249 or 4251 after the
# uninstall, a rule admits nothing.  The reinstall that reloads sets them from doors.saved, updating a rule in place (both scripts are
# idempotent).  Remove with Delete takes both rules away, as before.  The ssh guard's lock-out rules still go with its task.

param(
    [ValidateSet('Install', 'Upgrade', 'Remove', 'Doors')] [string]$Action = 'Install',
    [ValidateSet('', 'api', 'ssh')] [string]$Door = '',
    [ValidateSet('', 'off', 'local', 'open')] [string]$Mode = '',
    [string]$ForUser = '',
    [string]$AppDir = '',
    [string]$Result = '',
    [switch]$Api,
    [switch]$ApiNetwork,
    [ValidateSet('open', 'restrict', 'leave')] [string]$SshScope = 'leave',
    [switch]$SshIntoSd,
    # Ruling 17: Microsoft's OpenSSH MSI from the release folder, installed
    # first so the ssh steps below have a server to work on.  Install only.
    [string]$SshMsi = '',
    # 16 Nov 26 - SOLO 72 (Linux Solo 6d53db4, S.234 N9): Remove only.  The uninstaller's Keep was chosen, so Solo's ssh host
    # key pair stays in the admin-only machine folder for a reinstall (solo-sshd.ps1 -Uninstall -KeepHostKey).
    [switch]$KeepHostKey,
    # 03 Dec 26 - RELEASE_1.1 432: Install only.  The installer's reload question was answered "start clean", so a kept host key
    # pair is removed and a new one made, as on Linux Solo.
    [switch]$NewHostKey,
    # 03 Dec 26 - RELEASE_1.1 445: Install only, from a reload of kept data whose doors.saved noted an open door narrowed by the
    # administrator (api.profiles= / ssh.profiles=): the network types the open rule keeps (api-firewall.ps1 / solo-ssh-firewall.ps1
    # -Open -Profiles).  Empty: every type, as an install always made it.
    [string]$ApiProfiles = '',
    [string]$SshProfiles = '',
    # 03 Dec 26 - RELEASE_1.1 447, as Linux's "ufw: narrowed": Install only, from a reload of kept doors (sd-solo.iss KeptDoorsUsed,
    # the control file not answering that door): an open rule the administrator narrowed to some addresses keeps them
    # (api-firewall.ps1 / solo-ssh-firewall.ps1 -Open -KeepAddresses).  Absent: every address, as an install always made it.
    [switch]$KeepApiAddresses,
    [switch]$KeepSshAddresses
)

$ErrorActionPreference = 'Stop'

# 12 Nov 26 - SOLO 62: Register-DoorsTask calls Get-Acl and Set-Acl (Microsoft.PowerShell.Security), so the module path is set to
# Windows PowerShell's own folders before any cmdlet, as solo-sshd.ps1 does and for its reason (RELEASE_1.1 111: a PowerShell 7
# parent passes its module folders on, and the Security module then fails to load).  SET, not removed.
$env:PSModulePath = "$env:ProgramFiles\WindowsPowerShell\Modules;$env:SystemRoot\system32\WindowsPowerShell\v1.0\Modules"

# THE INSTALLER CAN ONLY START THE 32-BIT POWERSHELL (sd-solo.iss PowerShellExe
# records the measurement), which sees System32 as SysWOW64.  So a 32-bit copy
# of this script re-launches itself in the 64-bit PowerShell - Sysnative is
# visible to a 32-bit process - with the same arguments, and passes its exit
# code back.  The elevated token is inherited.  If that is impossible, the
# refusal below says so rather than measuring through the redirection.
if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) {
    $ps64 = Join-Path $env:SystemRoot 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path -LiteralPath $ps64) {
        $relaunch = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
        foreach ($k in $PSBoundParameters.Keys) {
            $v = $PSBoundParameters[$k]
            if ($v -is [System.Management.Automation.SwitchParameter]) { if ($v.IsPresent) { $relaunch += ('-' + $k) } }
            else { $relaunch += @(('-' + $k), [string]$v) }
        }
        & $ps64 @relaunch
        exit $LASTEXITCODE
    }
}

$TaskName = 'SD Core Solo'
$SshTaskName = 'SD Core Solo SSH'
$DoorsTaskName = 'SD Core Solo Doors'                                     # SOLO 62
$DoorsDir = Join-Path $env:ProgramData 'SDCoreSolo\doors'                # SOLO 62: the helper's answer and log
$SshPort = 4251        # SOLO_SSH_PORT - solo-sshd.ps1 and solo-ssh-firewall.ps1 carry the same number
# The markers of the block an EARLIER build wrote into the system sshd_config.  They are only ever
# used to take it OUT now (Remove-OldSshBlock), on Install, Upgrade and Remove.
$script:oldBlockRemoved = $false   # SOLO 36: set by Remove-OldSshBlock when it took the old route's block out
$script:taskKind = ''              # SOLO 38: 'startup' (S4U, at boot) or 'sign-in' (Interactive: Windows refused S4U for this user)
$Begin = '# BEGIN SD Core Solo - added by its installer, removed by its uninstaller'
$End   = '# END SD Core Solo'
$Ps    = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

$lines = New-Object System.Collections.ArrayList
# 06 Oct 26 (SOLO 31) - THE INSTALLER'S DIALOG NAMES ONLY WHAT FAILED.  It used to say "startup task, firewall
# and ssh" whenever this script exited 1, even when the task, the rule and the sshd all passed and one check
# failed.  Each "--- " heading below names a section; Fail records the short name of the section it happened
# in, and the report ends with one line, "FAILED STEPS : a, b", which sd-solo.iss reads.  A failure before
# any heading, or under a heading this table does not know, is called "setup" - never left out.
$script:section = 'setup'
$script:failedSteps = New-Object System.Collections.ArrayList
function Get-SectionLabel([string]$heading) {
    if ($heading -like '--- startup task*')           { return 'startup task' }
    if ($heading -like '--- API firewall*')           { return 'API firewall rule' }
    if ($heading -like '--- API listener*')           { return 'API listener' }
    if ($heading -like '--- OpenSSH server*')         { return 'ssh server install' }
    if ($heading -like '--- the old ssh route*')      { return 'ssh' }
    if ($heading -like '--- ssh:*')                   { return 'ssh' }
    if ($heading -like '--- doors*')                  { return 'doors' }
    if ($heading -like '--- audit event log*')        { return 'audit event log source' }
    if ($heading -like '--- scheduled jobs*')         { return 'scheduled jobs' }
    return 'setup'
}
function Note([string]$s) {
    if ($s.StartsWith('--- ')) { $script:section = Get-SectionLabel $s }
    [void]$lines.Add($s)
}
$fails = New-Object System.Collections.ArrayList
function Fail([string]$s) {
    Note ('  FAIL  ' + $s); [void]$fails.Add($s)
    if (-not $script:failedSteps.Contains($script:section)) { [void]$script:failedSteps.Add($script:section) }
}
function Save-Report {
    if ($Result) {
        try { [IO.File]::WriteAllLines($Result, [string[]]$lines.ToArray(), (New-Object Text.UTF8Encoding($false))) }
        catch { }
    }
}

# Runs one of the shipped scripts in its own process and records its output.
function Invoke-Shipped([string]$Script, [string[]]$ScriptArgs) {
    $path = Join-Path $AppDir $Script
    Note ('$ ' + $Script + ' ' + ($ScriptArgs -join ' '))
    if (-not (Test-Path -LiteralPath $path)) { Note '  not found'; return 99 }
    $out = & $Ps -NoProfile -ExecutionPolicy Bypass -File $path @ScriptArgs 2>&1
    $code = $LASTEXITCODE
    foreach ($o in @($out)) { Note ('  | ' + $o) }
    Note ('  exit ' + $code)
    return $code
}

$sdexe = Join-Path $AppDir 'usr\bin\sd-solo.exe'
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
$elev = (New-Object Security.Principal.WindowsPrincipal($me)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Note ('=== solo-machine ' + $Action + ' ' + (Get-Date -Format s))
Note ('this process : ' + $me.Name + '   elevated: ' + $elev + '   64-bit: ' + [Environment]::Is64BitProcess)
Note ('for user     : ' + $ForUser + $(if ($me.Name -ieq $ForUser) { '   (approved by the user)' } else { '   (approved by ' + $me.Name + ')' }))
Note ('app dir      : ' + $AppDir)
Note ('sd-solo.exe  : ' + $sdexe + '   exists: ' + (Test-Path -LiteralPath $sdexe))
Note ('choices      : api=' + [bool]$Api + ' apinetwork=' + [bool]$ApiNetwork + ' sshscope=' + $SshScope + ' sshintosd=' + [bool]$SshIntoSd + ' sshmsi=' + [bool]$SshMsi)
Note ('ssh msi      : ' + $(if ($SshMsi) { $SshMsi + '   exists: ' + (Test-Path -LiteralPath $SshMsi) } else { 'none - not installing an ssh server' }))

$refuse = @()
if (-not $elev) { $refuse += 'not elevated' }
# A 32-bit PowerShell sees C:\Windows\System32 as SysWOW64, so sshd.exe is
# "not found" and sshd -t is skipped - the owner's first install, 25 Sep 2026.
if (-not [Environment]::Is64BitProcess) { $refuse += 'a 32-bit PowerShell - System32 is redirected; start the 64-bit one' }
if (-not $ForUser) { $refuse += 'no -ForUser' }
if (-not $AppDir) { $refuse += 'no -AppDir' }
if ($Action -ne 'Remove' -and -not (Test-Path -LiteralPath $sdexe)) { $refuse += 'no sd-solo.exe to start' }
if ($refuse.Count -gt 0) {
    foreach ($r in $refuse) { Note ('REFUSED      : ' + $r) }
    Note 'VERDICT      : REFUSED - nothing was changed'
    Save-Report
    exit 2
}

# ---- the sshd_config block -------------------------------------------------
# 28 Nov 26 - RELEASE_1.1 399.  Program Files first, as solo-sshd.ps1's Find-Sshd: with both the Windows
# capability and the OpenSSH MSI here, the MSI's copy is the one SD ships and keeps.
function Find-Sshd {
    foreach ($p in @((Join-Path $env:ProgramFiles 'OpenSSH\sshd.exe'),
                     (Join-Path $env:SystemRoot 'System32\OpenSSH\sshd.exe'))) {
        if (Test-Path -LiteralPath $p) { return $p }
    }
    return ''
}

function Remove-OurBlock([string[]]$in) {
    $keep = New-Object System.Collections.ArrayList
    $inside = $false
    foreach ($l in $in) {
        if ($l -eq $Begin) { $inside = $true; continue }
        if ($inside -and $l -eq $End) { $inside = $false; continue }
        if (-not $inside) { [void]$keep.Add($l) }
    }
    return , [string[]]$keep.ToArray()
}

# SOLO 28 - WHAT THIS IS NOW: THE REMOVAL OF THE OLD ROUTE, AND NOTHING ELSE.  Until 2 Oct 2026 this
# function (Set-SshBlock) WROTE a "Match User" block into the system sshd_config - before the first
# Match line in managed mode, so the master's key in ~\.ssh\authorized_keys could win over the stock
# "Match Group administrators" (probe-sshd-keyfile.ps1, 30 Sep) - recorded the system sshd's host-key
# fingerprint where the user could read it, and set the system sshd to start at boot.  Solo's ssh is
# its own sshd on its own port now (solo-sshd.ps1), so what is left is taking the old block OUT of a
# machine an earlier build touched.  On a new install there is none and it says so.
#
# IT NEVER CHANGES THE SYSTEM sshd's STARTUP TYPE.  An earlier build set it to Automatic and that is
# left as found: the full product may be using that sshd.  It restarts the system sshd only when it
# really removed a block and the service is running (an open ssh session of the full product's is
# dropped by a restart - the same cost the old code paid on every install).
function Remove-OldSshBlock {
    $cfg = Join-Path $env:ProgramData 'ssh\sshd_config'
    $sshd = Find-Sshd
    Note ('sshd.exe     : ' + $(if ($sshd) { $sshd } else { 'none found' }))
    Note ('sshd_config  : ' + $cfg + '   exists: ' + (Test-Path -LiteralPath $cfg))
    if (-not (Test-Path -LiteralPath $cfg)) {
        Note '  no sshd_config, no old block to remove'
        return
    }
    $original = [IO.File]::ReadAllLines($cfg)
    $new = Remove-OurBlock $original
    if ($new.Count -eq $original.Count) {
        Note '  no SD Core Solo block in the system sshd_config - nothing to remove'
        return
    }
    $backup = $cfg + '.sdcoresolo-backup'
    if (-not (Test-Path -LiteralPath $backup)) { Copy-Item -LiteralPath $cfg -Destination $backup }
    [IO.File]::WriteAllLines($cfg, $new, (New-Object Text.UTF8Encoding($false)))
    if ($sshd) {
        $p = Start-Process -FilePath $sshd -ArgumentList '-t' -NoNewWindow -Wait -PassThru `
                 -RedirectStandardError (Join-Path $env:TEMP 'sd-solo-sshd-t.err') `
                 -RedirectStandardOutput (Join-Path $env:TEMP 'sd-solo-sshd-t.out')
        if ($p.ExitCode -ne 0) {
            [IO.File]::WriteAllLines($cfg, $original, (New-Object Text.UTF8Encoding($false)))
            Get-Content (Join-Path $env:TEMP 'sd-solo-sshd-t.err') -ErrorAction SilentlyContinue |
                ForEach-Object { Note ('  | ' + $_) }
            Fail 'sshd -t rejected the new sshd_config; the original was put back'
            return
        }
        Note '  sshd -t accepted it'
    }
    $svc = Get-Service sshd -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running') { Restart-Service sshd; Note '  the system sshd was restarted so it re-reads its configuration' }
    $after = [IO.File]::ReadAllLines($cfg)
    if (-not ($after -contains $Begin)) { $script:oldBlockRemoved = $true; Note ('  PASS  the old SD Core Solo block is gone from the system sshd_config (backup ' + $backup + ')') }
    else { Fail 'the old SD Core Solo block is still in the system sshd_config' }
}

# ---- the OpenSSH MSI (ruling 17) ------------------------------------------------
# msiexec /qn is Windows Installer's own quiet switch; ADDLOCAL=Server is from
# Microsoft's Win32-OpenSSH MSI page.  SOLO 28: all Solo needs from it is sshd.exe and
# ssh-keygen.exe - its own sshd runs from them (solo-sshd.ps1).  It does NOT need the system sshd
# SERVICE, a rule for port 22 or a system sshd_config, so this no longer starts the service to wait
# for a config, and no longer makes Microsoft's rule when the MSI did not.  21 Nov 26 - SOLO 84: what
# the MSI opened on port 22 (its service, its rule) is now CLOSED right after it ran (Close-MsiPort22);
# a server that was here before Solo is never run over or changed.
function Install-SshMsi([string]$Msi) {
    if (-not (Test-Path -LiteralPath $Msi)) { Fail ('the OpenSSH MSI is not at ' + $Msi); return }
    $existing = Find-Sshd
    if ($existing) { Note ('  an ssh server is already here (' + $existing + '); the MSI was not run'); return }
    # 21 Nov 26 - SOLO 84 (the owner: "if 22 is already open at the time of the install we do not manage it"): port 22's state BEFORE
    # the MSI - something listening on it, or an enabled inbound rule for it.  Open before: Solo leaves it entirely to whoever opened it.
    $was22 = @(Get-NetTCPConnection -State Listen -LocalPort 22 -ErrorAction SilentlyContinue).Count -gt 0
    if (-not $was22) {
        $was22 = @(Get-NetFirewallRule -Direction Inbound -Enabled True -ErrorAction SilentlyContinue | Where-Object {
            @($_ | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue | Where-Object { [string]$_.LocalPort -eq '22' }).Count -gt 0 }).Count -gt 0
    }
    Note ('  port 22    : ' + $(if ($was22) { 'ALREADY OPEN before the MSI (listening or an enabled rule) - Solo will not manage it' } else { 'closed before the MSI' }))
    Note ('  msi sha256 : ' + (Get-FileHash -LiteralPath $Msi -Algorithm SHA256).Hash + '   ' + (Get-Item -LiteralPath $Msi).Length + ' bytes')
    $log = Join-Path $env:TEMP 'sd-solo-openssh-msi.log'
    $msiexec = Join-Path $env:SystemRoot 'System32\msiexec.exe'
    $margs = @('/i', ('"' + $Msi + '"'), '/qn', 'ADDLOCAL=Server', '/l*v', ('"' + $log + '"'))
    Note ('$ msiexec ' + ($margs -join ' '))
    $p = Start-Process -FilePath $msiexec -ArgumentList $margs -Wait -PassThru
    Note ('  exit ' + $p.ExitCode + '   (0 done, 3010 done and a restart wanted; log ' + $log + ')')
    if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { Fail ('the OpenSSH MSI exited ' + $p.ExitCode); return }
    $sshd = Find-Sshd
    $svc = Get-Service sshd -ErrorAction SilentlyContinue
    Note ('  after      : sshd.exe ' + $(if ($sshd) { $sshd } else { 'NOT FOUND' }) + '   service ' + $(if ($svc) { [string]$svc.Status + ', ' + $svc.StartType } else { 'NONE' }))
    if (-not $sshd) { Fail 'the OpenSSH MSI reported success but left no sshd.exe'; return }
    $keygen = Join-Path (Split-Path $sshd) 'ssh-keygen.exe'
    Note ('  ssh-keygen : ' + $keygen + '   exists: ' + (Test-Path -LiteralPath $keygen))
    if (-not (Test-Path -LiteralPath $keygen)) { Fail 'the OpenSSH MSI left no ssh-keygen.exe beside sshd.exe, which Solo needs to make its host key'; return }
    $rule = @(Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue) +
            @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like 'OpenSSH SSH Server*' -and $_.Direction -eq 'Inbound' })
    if ($rule.Count -gt 0) { Note ('  firewall   : the MSI made ' + $rule[0].Name + ' for port 22 - Solo does not use port 22, so it is turned off below') }
    else { Note '  firewall   : the MSI made no rule for port 22, and none was made - Solo does not use port 22' }
    Note '  PASS  OpenSSH server programs installed'
    if ($was22) { Note '  port 22 was open before this install: left as it is (Solo does not manage a port it did not open)' }
    else { Close-MsiPort22 }
}

# 21 Nov 26 - SOLO 84.  The owner, 21 Nov 2026: "Since we use non-standard ports in solo, we can assume that if they are open we have done
# it.  Port 22 should not be opened by a solo install as we dont use it."  Microsoft's MSI starts the system sshd SERVICE on port 22 and
# opens its rule (sit9: Running/Automatic, rule enabled); Solo's own sshd runs sshd.exe from its own task on 4251 and needs neither.  So,
# called ONLY right after Solo's installer ran the MSI itself (a server that was already here returns earlier and is never touched): the
# system sshd is stopped and set Disabled, and the MSI's port-22 rule disabled, then read back.  The programs stay installed.
function Close-MsiPort22 {
    $svc = Get-Service sshd -ErrorAction SilentlyContinue
    if ($svc) {
        if ($svc.Status -ne 'Stopped') { Stop-Service sshd -Force -ErrorAction SilentlyContinue }
        Set-Service sshd -StartupType Disabled -ErrorAction SilentlyContinue
    }
    $rules = @(Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue) +
             @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like 'OpenSSH SSH Server*' -and $_.Direction -eq 'Inbound' -and $_.Name -ne 'OpenSSH-Server-In-TCP' })
    foreach ($r in $rules) { Disable-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue }
    $svc = Get-Service sshd -ErrorAction SilentlyContinue
    $on = @(foreach ($r in $rules) { Get-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue | Where-Object { [string]$_.Enabled -eq 'True' } })
    $listen = @(Get-NetTCPConnection -State Listen -LocalPort 22 -ErrorAction SilentlyContinue)
    Note ('  system sshd: ' + $(if ($svc) { [string]$svc.Status + ', ' + $svc.StartType } else { 'NONE' }) + '   port-22 rules: ' + $rules.Count + ' found, ' + $on.Count + ' still enabled   listening on 22: ' + $listen.Count)
    if (($svc -and ($svc.Status -ne 'Stopped' -or [string]$svc.StartType -ne 'Disabled')) -or $on.Count -gt 0 -or $listen.Count -gt 0) {
        Fail 'port 22, which the OpenSSH MSI opened, is not closed (the system sshd stopped and Disabled, its rule off)'
        return
    }
    Note '  PASS  port 22 is closed: the system sshd the MSI started is stopped and Disabled, its port-22 rule is off (Solo uses 4251)'
}

# ---- the startup task ---------------------------------------------------------
function Register-SoloTask {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Note '  the previous task was removed first'
    }
    $action   = New-ScheduledTaskAction -Execute $sdexe -Argument '-start' -WorkingDirectory (Split-Path $sdexe)
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
    # 06 Oct 26 - SOLO 38.  WINDOWS REFUSES THE S4U TASK ("Access is denied") FOR A STANDARD ACCOUNT, whoever
    # registers it: measured in a guest, a standard user's own unelevated registration, an administrator's, and
    # a SYSTEM task's were all refused, for a startup and a log-on trigger alike; an ADMINISTRATOR user's own
    # S4U task is accepted (the case this build was made for).  What a standard user can have, with no
    # elevation, is an Interactive task that runs when that user signs in.  So: S4U at startup first, exactly as
    # before, and where Windows refuses it the sign-in task - SD then starts when the user signs in, not at
    # boot - said plainly in the report.  A refusal of BOTH is a failure, as it always was.
    $script:taskKind = 'startup'
    try {
        Register-ScheduledTask -TaskName $TaskName -Action $action -Settings $settings `
            -Principal (New-ScheduledTaskPrincipal -UserId $ForUser -LogonType S4U -RunLevel Limited) `
            -Trigger (New-ScheduledTaskTrigger -AtStartup) -ErrorAction Stop | Out-Null
    }
    catch {
        Note ('  Windows refused a startup task that runs while nobody is signed in, for ' + $ForUser + ': ' + $_.Exception.Message.Trim())
        Note ('  registering a task that starts SD when ' + $ForUser + ' signs in instead')
        # THE SIGN-IN TASK MUST NOT RUN sd-solo.exe ITSELF, AND MUST NOT SHOW A WINDOW.  Measured on a guest, 6 Oct 2026:
        #  1. An Interactive task shows the console of its program.  "sd -start" returns and leaves sdwind, which
        #     stays attached to that console, so a window sat on the desktop with "SD (64 Bit) has been started" and
        #     a cursor, no ":" prompt - and CLOSING IT STOPPED SD (sdwind present before the close, gone after).
        #  2. A hidden PowerShell that starts SD with Start-Process -WindowStyle Hidden starts it with a console that
        #     has no window, and nothing stays resident - but powershell.exe itself FLASHED a Windows Terminal window
        #     for about 0.6 s (the default terminal host opens it before -WindowStyle Hidden applies; ten frames of
        #     a capture at 0.17 s show it).
        #  3. Giving PowerShell its own console host - conhost.exe --headless <powershell> ... - removes the flash:
        #     121 frames across the start show no window, sdwind was up 1.4 to 1.7 s after the trigger, still up
        #     12 s later, and no powershell.exe or sd-solo.exe was left.  (--headless is Windows 10 1809 or later;
        #     where it fails sdwind does not appear and the check below fails the step, loudly.)
        #  4. SIGNING OUT KILLS sdwind AND LEAVES ITS SHARED SEGMENT, and the next "sd -start" then refuses ("SD did
        #     not shut down cleanly ... Run sd-solo -stop to clear it").  The first version of this task, after one
        #     sign-out and sign-in, fired (last run 19:46:18, result 0x0) and started nothing - the hidden launcher
        #     reports success whatever sd-solo said.  So the task runs solo-start.ps1 (shipped beside the programs),
        #     which starts SD, clears that leftover with -stop when the start failed and no sdwind is running, starts
        #     once more, and logs what it did to solo-start.log.  Its path is in double quotes in -File, so a user
        #     name with a space or an apostrophe is safe.
        $startScript = Join-Path $AppDir 'solo-start.ps1'
        if (-not (Test-Path -LiteralPath $startScript)) { throw ('solo-start.ps1 is not in ' + $AppDir + ' - the sign-in task would have nothing to run') }
        $conhost = Join-Path $env:SystemRoot 'System32\conhost.exe'
        $action = New-ScheduledTaskAction -Execute $conhost -WorkingDirectory (Split-Path $sdexe) `
            -Argument ('--headless "' + $Ps + '" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $startScript + '"')
        Register-ScheduledTask -TaskName $TaskName -Action $action -Settings $settings `
            -Principal (New-ScheduledTaskPrincipal -UserId $ForUser -LogonType Interactive -RunLevel Limited) `
            -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $ForUser) -ErrorAction Stop | Out-Null
        $script:taskKind = 'sign-in'
    }
    $t = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if (-not $t) { Fail 'the startup task was not registered'; return }
    Note ('  task registered: "' + $TaskName + '" as ' + $t.Principal.UserId + ', ' + $t.Principal.LogonType + ', ' + $(if ($script:taskKind -eq 'startup') { 'at startup' } else { 'at sign-in (no startup task: Windows refused it for this account)' }) + ', runs ' + $t.Actions[0].Execute + ' ' + $t.Actions[0].Arguments)

    # 30 Sep 26 - THE TASK CAN BE STARTED AND NEVER RUN.  A cycle at 18:52 registered
    # the task, Start-ScheduledTask returned without error, and the task then sat at
    # "Ready", last run 11/30/1999, last result 0x41303 ("has not yet run") - for
    # minutes, and again on a second Start-ScheduledTask and on schtasks /run - so
    # the old check below, which only waited while the state was Running, read the
    # 0x41303 at once and failed the install.  (Run directly, "sd -start" worked.)
    # So: start it, and wait for EVIDENCE that it ran (a last-run time after the
    # start, or the Running state); ask again once at 10 s; and say so.
    $startedAt = Get-Date
    Start-ScheduledTask -TaskName $TaskName
    $ran = $false
    $ranDeadline = (Get-Date).AddSeconds(30)
    $asked2 = $false
    while (-not $ran -and (Get-Date) -lt $ranDeadline) {
        Start-Sleep -Milliseconds 500
        $ti = Get-ScheduledTaskInfo -TaskName $TaskName
        if ($ti.LastRunTime -gt $startedAt.AddSeconds(-2) -or (Get-ScheduledTask -TaskName $TaskName).State -eq 'Running') { $ran = $true }
        elseif (-not $asked2 -and ((Get-Date) - $startedAt).TotalSeconds -gt 10) {
            Note '  the task has not run after 10 s - starting it again'
            Start-ScheduledTask -TaskName $TaskName
            $asked2 = $true
        }
    }
    Note ('  task ran: ' + $ran + $(if ($asked2) { ' (after a second start)' } else { '' }))
    $deadline = (Get-Date).AddSeconds(30)
    do { Start-Sleep -Milliseconds 500; $state = (Get-ScheduledTask -TaskName $TaskName).State }
    while ($state -eq 'Running' -and (Get-Date) -lt $deadline)
    Start-Sleep -Seconds 1
    $info = Get-ScheduledTaskInfo -TaskName $TaskName
    Note ('  task state ' + $state + ', last result 0x' + ('{0:X}' -f $info.LastTaskResult) + ', last run ' + $info.LastRunTime)
    # THE SERVER IS sdwind.exe (SDWIND_NAME, sddefs.h), NOT sd.exe.  The first
    # owner's install (25 Sep 2026) looked for sd.exe here and reported FAIL
    # over a server that was running - sdwind.exe, session 0, started by the
    # task.  Every sd*.exe from this install is listed, so a wrong name shows.
    $bin = Split-Path $sdexe
    $procs = @(Get-CimInstance Win32_Process -Filter "Name LIKE 'sd%'" |
               Where-Object { $_.ExecutablePath -and ((Split-Path $_.ExecutablePath) -ieq $bin) })
    Note ('  processes from ' + $bin + ': ' + $procs.Count)
    $mine = @()
    foreach ($p in $procs) {
        $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner
        $who = $o.Domain + '\' + $o.User
        Note ('  ' + $p.Name + ' pid ' + $p.ProcessId + ' session ' + $p.SessionId + ' owner ' + $who)
        if ($p.Name -ieq 'sdwind.exe' -and $who -ieq $ForUser) { $mine += $p }
    }
    if ($info.LastTaskResult -ne 0) { Fail ('the task''s "sd -start" exited 0x' + ('{0:X}' -f $info.LastTaskResult)) }
    elseif ($mine.Count -eq 0) { Fail 'the task ran and exited 0, but no sdwind.exe from this install is running as the user afterwards' }
    else {
        Note ('  PASS  the SD server (sdwind.exe) is running as ' + $ForUser + ', session ' + $mine[0].SessionId)
        if ($script:taskKind -eq 'sign-in') { Note ('  startup     : SD starts when ' + $ForUser + ' signs in; it does not start before that') }
    }
}

function Remove-SoloTask {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) { Fail 'the startup task is still registered' }
    else { Note '  PASS  no startup task' }
}

# ---- Solo's own ssh server: the second startup task -----------------------------------------
# SOLO 28.  Solo's sshd is run as SYSTEM, so that the owner's Windows ACCOUNT NAME AND PASSWORD can sign in: a
# per-user sshd VERIFIES the password and then fails to start the session (CreateProcessAsUserW error 1314 -
# measured, solo-sshd.ps1's header).  What this step can do, because it is elevated, is have solo-sshd.ps1
# -Install make the ADMIN-ONLY machine folder (%ProgramData%\SDCoreSolo\ssh: config, host key, permissions READ
# BACK), register a task that runs sshd.exe ITSELF against that config as SYSTEM - never a script of the user's,
# which a SYSTEM task must not run - and CHECK THE RESULT instead of trusting the registration, as
# Register-SoloTask does for SD itself.  The evidence, each on its own line:
#   - the task ran (a last-run time after the start, or the Running state; asked again once at 10 s);
#   - 4251 is LISTENING;
#   - an sshd.exe whose command line names the machine sshd_config is running, and its OWNER is SYSTEM
#     (the system sshd service is also sshd.exe: never matched by name alone);
#   - ssh-keyscan against 127.0.0.1:4251 returns the ed25519 key that is in the machine folder's .pub - so
#     the thing answering is Solo's sshd and not whatever else holds the port.
# WITNESSED on the first (per-user, S4U) build: a key login and the start at boot.  NOT MEASURED for this SYSTEM
# build: a Windows PASSWORD login through it - the owner types his own password; nobody else may.
function Find-Keyscan {
    foreach ($p in @((Join-Path $env:SystemRoot 'System32\OpenSSH\ssh-keyscan.exe'),
                     (Join-Path $env:ProgramFiles 'OpenSSH\ssh-keyscan.exe'))) {
        if (Test-Path -LiteralPath $p) { return $p }
    }
    return ''
}

# The admin-only folder solo-sshd.ps1 -Install makes.  From the OS, not from an environment variable.
$MachineSshDir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'SDCoreSolo\ssh'

# The login name sshd is to allow: lower case, no domain for a local account, user@domain for a domain one.
# Worked out from -ForUser, because this elevated process may belong to a different administrator.
function Get-SshLoginName {
    $u = $ForUser.Split('\')
    $name = $u[$u.Count - 1]
    if ($u.Count -gt 1 -and $u[0] -ine $env:COMPUTERNAME) { $name = $name + '@' + $u[0] }
    return $name.ToLower()
}

# Solo's sshd processes: started from the machine config, or from the per-user config the first build of
# SOLO 28 used (<app>\ssh\sshd_config) - by command line, never by name alone.
function Get-SoloSshd {
    $needles = @((Join-Path $MachineSshDir 'sshd_config').ToLower(), (Join-Path $AppDir 'ssh\sshd_config').ToLower())
    return @(Get-CimInstance Win32_Process -Filter "Name='sshd.exe'" -ErrorAction SilentlyContinue |
             Where-Object { $c = $_.CommandLine; $c -and (@($needles | Where-Object { $c.ToLower().Contains($_) }).Count -gt 0) })
}

function Test-SshPortListening {
    return (@(Get-NetTCPConnection -State Listen -LocalPort $SshPort -ErrorAction SilentlyContinue).Count -gt 0)
}

# 18 Nov 26 - SOLO 78.  The addresses that hold 4251, against the listen address asked for: '' when they agree, else why not.
# local: exactly 127.0.0.1 and ::1; open: exactly 0.0.0.0 and ::1 (18 Nov 26: ::1 in both, because Windows' ssh client tries
# ::1 for "localhost" and does not fall back - solo-sshd.ps1's header has the measurement).  Pure, so the guard can run it.
function Get-SshListenVerdict([string]$listen, [string[]]$addrs) {
    $a = @($addrs | Where-Object { $_ } | Sort-Object -Unique)
    if ($a.Count -eq 0) { return ('nothing listens on ' + $SshPort) }
    $want = @()
    if ($listen -eq 'local') { $want = @('127.0.0.1', '::1') }
    elseif ($listen -eq 'open') { $want = @('0.0.0.0', '::1') }
    else { return ('no listen address was given (' + $listen + ')') }
    $missing = @($want | Where-Object { $a -notcontains $_ })
    $extra = @($a | Where-Object { $want -notcontains $_ })
    if ($missing.Count -eq 0 -and $extra.Count -eq 0) { return '' }
    return ($listen.ToUpper() + ' was asked for (' + ($want -join ' and ') + '), but sshd listens on ' + ($a -join ', ') +
            $(if ($missing.Count) { '; missing ' + ($missing -join ', ') } else { '' }) + $(if ($extra.Count) { '; also ' + ($extra -join ', ') } else { '' }))
}

function Get-SshListenAddrs {
    return @(Get-NetTCPConnection -State Listen -LocalPort $SshPort -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.LocalAddress } | Sort-Object -Unique)
}

# 18 Nov 26 - SOLO 78.  What the installed config says (solo-sshd.ps1 -Show's LISTEN=, one copy of the reader): local, open,
# every (no ListenAddress line: a build from before SOLO 78), none (no config) or other ...; '' when it could not be read.
function Get-InstalledSshListen {
    $mark = $lines.Count
    $null = Invoke-Shipped 'solo-sshd.ps1' @('-Show')
    foreach ($l in @($lines | Select-Object -Skip $mark)) { if ($l -match '^\s*\|\s*LISTEN=(.+?)\s*$') { return $Matches[1] } }
    return ''
}

# 18 Nov 26 - SOLO 78.  An UPGRADE keeps what is installed: a config that names its address keeps it; one from before SOLO 78
# (every address, LOCAL walled by the firewall) is open only when the rule is open, else local.  Nothing the user opened is shut.
# Pure, so the guard can run it.  local-v4only / open-v4only (the first SOLO 78 build, no ::1 line) count as their mode, and
# Register-SshTask then writes the config again with ::1.
function Resolve-SshUpgradeListen([string]$configListen, [string]$ruleScope) {
    $m = $configListen -replace '-v4only$', ''
    if ($m -eq 'local' -or $m -eq 'open') { return $m }
    if ($ruleScope -eq 'open') { return 'open' }
    if ($ruleScope -eq 'restricted' -or $ruleScope -eq 'none') { return 'local' }
    return 'open'     # the rule could not be read: an every-address server is not shut by an upgrade
}

function Register-SshTask([string]$listen) {
    if (@('local', 'open') -notcontains $listen) { Fail ('Register-SshTask was given no listen address (' + $listen + ')'); return }
    Note ('  listen address asked for: ' + $listen + $(if ($listen -eq 'local') { ' (127.0.0.1 and ::1)' } else { ' (0.0.0.0 and ::1)' }))
    $script = Join-Path $AppDir 'solo-sshd.ps1'
    if (-not (Test-Path -LiteralPath $script)) { Fail ('solo-sshd.ps1 is not at ' + $script); return }
    $sshd = Find-Sshd
    if (-not $sshd) { Fail 'there is no sshd.exe to run Solo''s own ssh server'; return }
    $login = Get-SshLoginName
    if (-not $login) { Fail 'no login name could be worked out for the ssh server'; return }
    Note ('  sshd.exe: ' + $sshd + '   login name sshd will allow: ' + $login)
    if (Get-ScheduledTask -TaskName $SshTaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $SshTaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $SshTaskName -Confirm:$false
        Note '  the previous ssh task was removed first'
    }
    # An sshd left by the previous build or run (this one's, or the first per-user build's) still holds the
    # port; stopping the task need not take its child.  Solo's only, found by command line.
    $null = Invoke-Shipped 'solo-sshd.ps1' @('-Stop')

    # The admin-only folder: config, host key, permissions - and the permissions READ BACK, which -Install
    # refuses to pass unless nobody but SYSTEM and Administrators can write there.
    $c = Invoke-Shipped 'solo-sshd.ps1' @('-Install', '-OsUser', $login, '-AppDir', $AppDir, '-Listen', $listen)
    if ($c -ne 0) { Fail ('solo-sshd.ps1 -Install exited ' + $c + ' - the ssh task was not registered'); return }

    # 17 Nov 26 - D1: the lock-out guard runs BEFORE the sshd it watches starts.
    Register-SshGuardTask

    # The task runs sshd.exe ITSELF, as SYSTEM, against the admin-only config.  Never a script of the user's.
    # 17 Nov 26 - SOLO 77: NO -E.  Win32-OpenSSH holds a -E log open without FILE_SHARE_READ, so the lock-out guard
    # could never read it (measured: a sharing violation on every pass); sshd logs to the OpenSSH/Operational event
    # channel instead, which the guard reads.
    $cfgPath = Join-Path $MachineSshDir 'sshd_config'
    $arg = '-D -f "' + $cfgPath + '"'
    Register-ScheduledTask -TaskName $SshTaskName `
        -Action (New-ScheduledTaskAction -Execute $sshd -Argument $arg -WorkingDirectory (Split-Path -Parent $sshd)) `
        -Principal (New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest) `
        -Trigger (New-ScheduledTaskTrigger -AtStartup) `
        -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                       -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
                       -MultipleInstances IgnoreNew) | Out-Null
    $t = Get-ScheduledTask -TaskName $SshTaskName -ErrorAction SilentlyContinue
    if (-not $t) { Fail 'the ssh startup task was not registered'; return }
    Note ('  task registered: "' + $SshTaskName + '" as ' + $t.Principal.UserId + ', ' + $t.Principal.LogonType + ', at startup, runs ' + $t.Actions[0].Execute + ' ' + $t.Actions[0].Arguments)

    $startedAt = Get-Date
    Start-ScheduledTask -TaskName $SshTaskName
    $ran = $false
    $asked2 = $false
    $deadline = (Get-Date).AddSeconds(30)
    while (-not $ran -and (Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 500
        $ti = Get-ScheduledTaskInfo -TaskName $SshTaskName
        if ($ti.LastRunTime -gt $startedAt.AddSeconds(-2) -or (Get-ScheduledTask -TaskName $SshTaskName).State -eq 'Running') { $ran = $true }
        elseif (-not $asked2 -and ((Get-Date) - $startedAt).TotalSeconds -gt 10) {
            Note '  the ssh task has not run after 10 s - starting it again'
            Start-ScheduledTask -TaskName $SshTaskName
            $asked2 = $true
        }
    }
    Note ('  ssh task ran: ' + $ran + $(if ($asked2) { ' (after a second start)' } else { '' }))
    $listening = $false
    $deadline = (Get-Date).AddSeconds(30)
    while (-not $listening -and (Get-Date) -lt $deadline) {
        if (Test-SshPortListening) { $listening = $true } else { Start-Sleep -Milliseconds 500 }
    }
    $info = Get-ScheduledTaskInfo -TaskName $SshTaskName
    Note ('  ssh task state ' + (Get-ScheduledTask -TaskName $SshTaskName).State + ', last result 0x' + ('{0:X}' -f $info.LastTaskResult) + ', port ' + $SshPort + ' listening: ' + $listening)
    if (-not $listening) {
        $evs = @(Get-WinEvent -LogName 'OpenSSH/Operational' -MaxEvents 8 -ErrorAction SilentlyContinue | Where-Object { $_.TimeCreated -ge $startedAt.AddSeconds(-2) })
        foreach ($ev in $evs) { Note ('  | OpenSSH/Operational pid ' + $ev.ProcessId + ': ' + $ev.Properties[1].Value) }
        if ($evs.Count -eq 0) { Note '  no OpenSSH/Operational record since the task was started - sshd did not start from the task' }
        Fail ('nothing is listening on port ' + $SshPort + ' after the ssh task was started')
        return
    }
    $mine = @()
    foreach ($p in (Get-SoloSshd)) {
        $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner
        $who = $o.Domain + '\' + $o.User
        Note ('  sshd.exe pid ' + $p.ProcessId + ' session ' + $p.SessionId + ' owner ' + $who)
        if ($who -ieq 'NT AUTHORITY\SYSTEM') { $mine += $p }
    }
    if ($mine.Count -eq 0) { Fail ('port ' + $SshPort + ' listens, but no sshd.exe made from ' + $cfgPath + ' is running as SYSTEM'); return }
    Note ('  PASS  Solo''s own sshd is running as SYSTEM (session ' + $mine[0].SessionId + ') and listening on ' + $SshPort)
    # 18 Nov 26 - SOLO 78: the addresses it listens on are the ones asked for.
    $addrs = Get-SshListenAddrs
    Note ('  listening on: ' + ($addrs -join ', '))
    $why = Get-SshListenVerdict $listen $addrs
    if ($why -ne '') { Fail $why; return }
    Note ('  PASS  sshd listens on ' + $(if ($listen -eq 'local') { '127.0.0.1 and ::1 only (LOCAL)' } else { '0.0.0.0 and ::1 (OPEN)' }))

    # 17 Nov 26 - SOLO 77: THE GUARD MUST HAVE READ THIS sshd's OWN START.  A running guard task proved nothing (the
    # first build ran for a day reading nothing); its "Solo's sshd is listening: pid <p>" line, written when it reads
    # the listener's "Server listening on ... port 4251" record from the channel, naming a pid that IS Solo's sshd,
    # proves it reads Solo's sshd's records live.
    $listenPids = @(Get-NetTCPConnection -State Listen -LocalPort $SshPort -ErrorAction SilentlyContinue | ForEach-Object { [int]$_.OwningProcess } | Sort-Object -Unique)
    $seenPid = ''
    $deadline = (Get-Date).AddSeconds(20)
    while ($seenPid -eq '' -and (Get-Date) -lt $deadline) {
        foreach ($l in @(Get-SshGuardLogSince $startedAt)) {
            $m = [regex]::Match($l, 'sd-solo-sshguard: Solo''s sshd is listening: pid (\d+) ')
            if ($m.Success -and ($listenPids -contains [int]$m.Groups[1].Value)) { $seenPid = $m.Groups[1].Value }
        }
        if ($seenPid -eq '') { Start-Sleep -Milliseconds 500 }
    }
    if ($seenPid -ne '') { Note ('  PASS  the ssh lock-out guard read Solo''s sshd start from OpenSSH/Operational (listener pid ' + $seenPid + ')') }
    else {
        foreach ($l in @(Get-SshGuardLogSince $startedAt | Select-Object -Last 6)) { Note ('  | sshguard.log: ' + $l) }
        Fail ('the ssh lock-out guard did not read Solo''s sshd start within 20 s (listener pid ' + ($listenPids -join ', ') + ') - it cannot see a wrong password')
    }

    # The thing answering is Solo's: its ed25519 host key is the one on disk.
    $keyscan = Find-Keyscan
    $pubFile = Join-Path $MachineSshDir 'ssh_host_ed25519_key.pub'
    if ($keyscan -eq '' -or -not (Test-Path -LiteralPath $pubFile)) {
        Note '  host key not compared (no ssh-keyscan.exe, or no host key file)'
        return
    }
    $ko = Join-Path $env:TEMP 'sd-solo-keyscan.out'
    $ke = Join-Path $env:TEMP 'sd-solo-keyscan.err'
    # 12 Nov 26 - SOLO 62: AN UPGRADE OVER A RUNNING SOLO sshd FAILED HERE, and the line said only 'read ""'.  The
    # same keyscan run by hand a minute later gave the choose_kex refusal below, which passes - so at install time it
    # said something else, most likely because the restarted sshd was not yet answering; the line had dropped what.
    # So it tries up to three times, 3 s apart, until it reads a key or the known refusal, and a failure prints the
    # exit code and stderr of the last try.  NOT MEASURED: what the upgrade's keyscan actually printed.
    $seen = ''; $errText = ''; $kexit = ''
    for ($try = 1; $try -le 3; $try++) {
        $kp = Start-Process -FilePath $keyscan -ArgumentList @('-t', 'ed25519', '-p', "$SshPort", '127.0.0.1') -NoNewWindow -Wait -PassThru `
                    -RedirectStandardOutput $ko -RedirectStandardError $ke
        $kexit = [string]$kp.ExitCode
        foreach ($l in @(Get-Content -LiteralPath $ko -ErrorAction SilentlyContinue)) {
            $f = $l -split '\s+'
            if ($f.Count -ge 3 -and $f[1] -eq 'ssh-ed25519') { $seen = $f[2] }
        }
        $errText = ((Get-Content -LiteralPath $ke -ErrorAction SilentlyContinue) -join ' ')
        if ($seen -ne '' -or $errText -match 'choose_kex|unsupported KEX') { break }
        Note ('  ssh-keyscan try ' + $try + ' read nothing (exit ' + $kexit + ', stderr "' + $errText.Trim() + '")')
        if ($try -lt 3) { Start-Sleep -Seconds 3 }
    }
    $disk = ((Get-Content -LiteralPath $pubFile -Raw).Trim() -split '\s+')
    if ($seen -ne '' -and $disk.Count -ge 2 -and $seen -eq $disk[1]) { Note '  PASS  the host key ssh-keyscan reads on 127.0.0.1:4251 is the one in the machine ssh folder'; return }
    # 05 Oct 26 (SOLO 31) - A KEYSCAN THAT CANNOT NEGOTIATE MEASURED NOTHING, AND NOTHING IS WHAT IT READ.  Found on
    # a fresh Windows 11 clone: the inbox System32 ssh-keyscan (OpenSSH_9.5p2) cannot talk to the 10.0 server this
    # installer installs - "choose_kex: unsupported KEX method sntrup761x25519-sha512@openssh.com", exit 1, no
    # output - so every install on a stock Windows 11 reported "startup task, firewall and ssh did not complete"
    # with the task running, the rule made and the port listening.  That is a check that could not run, so it must
    # not FAIL the install.  What the host key was there to prove - that the thing answering on the port is
    # Solo's sshd - is measured directly instead: the process that owns the listening socket is one of the
    # sshd.exe processes already found above (their command line names Solo's config, owner SYSTEM).  ANY OTHER
    # empty read still fails: only a key-exchange refusal, which the stderr names, takes this path.
    if ($seen -eq '' -and $errText -match 'choose_kex|unsupported KEX') {
        $owners = @(Get-NetTCPConnection -State Listen -LocalPort $SshPort -ErrorAction SilentlyContinue | ForEach-Object { $_.OwningProcess } | Sort-Object -Unique)
        $mineIds = @($mine | ForEach-Object { [int]$_.ProcessId })
        $foreign = @($owners | Where-Object { $mineIds -notcontains [int]$_ })
        Note ('  host key NOT compared: this ssh-keyscan cannot negotiate with this sshd (' + $errText.Trim() + ')')
        if ($owners.Count -gt 0 -and $foreign.Count -eq 0) {
            Note ('  PASS  every process listening on ' + $SshPort + ' is Solo''s sshd (pid ' + ($owners -join ', ') + ')')
            return
        }
        Fail ('port ' + $SshPort + ' is held by pid ' + ($foreign -join ', ') + ', which is not Solo''s sshd (listeners found: ' + $owners.Count + ')')
        return
    }
    Fail ('the host key served on port ' + $SshPort + ' is not Solo''s (' + $keyscan + ' read "' + $seen + '", exit ' + $kexit + ', stderr "' + $errText.Trim() + '")')
}

# ---- 17 Nov 26 - four-version audit D1: the ssh lock-out guard (Linux Solo's solo-sshguard.py, LSOLO 29) ---------------
# A third SYSTEM task, "SD Core Solo SSH Guard", at startup, no time limit, restarted on failure: PowerShell running the copy
# of solo-sshguard.ps1 that solo-sshd.ps1 -Install put in the ADMIN-ONLY machine folder (never the one in the user's Solo
# folder).  It reads the OpenSSH/Operational event channel (SOLO 77: not sshd.log, which it could never open), and a locked address gets a Windows Firewall block rule SD-Solo-SSH-Guard-<address> on 4251
# (group "SD Core Solo ssh lock-out") for ten minutes.  It ships ON wherever Solo's ssh is set up, as Linux Solo's guard is
# part of its ssh unit.  Remove takes the task and every such rule away.  NOT MEASURED: the task running, a real lock.
$SshGuardTaskName = 'SD Core Solo SSH Guard'
$SshGuardRulePrefix = 'SD-Solo-SSH-Guard-'      # solo-sshguard.ps1 $RulePrefix

function Register-SshGuardTask {
    $guard = Join-Path $MachineSshDir 'solo-sshguard.ps1'
    if (-not (Test-Path -LiteralPath $guard)) { Fail ('the ssh lock-out guard is not in the machine folder (' + $guard + ')'); return }
    if (Get-ScheduledTask -TaskName $SshGuardTaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $SshGuardTaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $SshGuardTaskName -Confirm:$false
    }
    $arg = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $guard + '" -Serve'
    Register-ScheduledTask -TaskName $SshGuardTaskName `
        -Action (New-ScheduledTaskAction -Execute $Ps -Argument $arg) `
        -Principal (New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest) `
        -Trigger (New-ScheduledTaskTrigger -AtStartup) `
        -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                       -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
                       -MultipleInstances IgnoreNew) | Out-Null
    $t = Get-ScheduledTask -TaskName $SshGuardTaskName -ErrorAction SilentlyContinue
    if (-not $t) { Fail 'the ssh lock-out task was not registered'; return }
    $startedAt = Get-Date
    Start-ScheduledTask -TaskName $SshGuardTaskName
    $running = $false
    for ($k = 0; $k -lt 20 -and -not $running; $k++) {
        if ((Get-ScheduledTask -TaskName $SshGuardTaskName).State -eq 'Running') { $running = $true } else { Start-Sleep -Milliseconds 500 }
    }
    Note ('  task "' + $SshGuardTaskName + '" as ' + $t.Principal.UserId + ', at startup, runs ' + $t.Actions[0].Execute + ' ' + $t.Actions[0].Arguments)
    if (-not $running) { Fail ('the ssh lock-out task is not running (state ' + (Get-ScheduledTask -TaskName $SshGuardTaskName).State + ')'); return }
    # 17 Nov 26 - SOLO 77: RUNNING IS NOT READING.  The first build's guard ran with a sharing violation on every pass
    # and this line said PASS.  It passes now only on the guard's own "watching ...: ok" line, written after its
    # FIRST successful read of the source, by this start of the task; and Solo's sshd is started only after it, so
    # the guard's bookmark is before that sshd's first record (Register-SshTask then checks it read that start).
    # 17 Nov 26 - SOLO 77: [string] of an EMPTY pipeline is $null, not '' (measured), so "-eq ''" was false on the
    # first pass and this 30 s wait ended at once (20:19 install: the guard started 20:19:21.27, this step failed by
    # 20:19:21.85, the guard read its source at 20:19:22).  Test with IsNullOrEmpty.
    $okLine = ''
    $deadline = (Get-Date).AddSeconds(30)
    while ([string]::IsNullOrEmpty($okLine) -and (Get-Date) -lt $deadline) {
        $okLine = [string](@(Get-SshGuardLogSince $startedAt | Where-Object { $_ -match 'sd-solo-sshguard: watching OpenSSH/Operational: ok, from record \d+' }) | Select-Object -First 1)
        if ([string]::IsNullOrEmpty($okLine)) { Start-Sleep -Milliseconds 500 }
    }
    if ($null -eq $okLine) { $okLine = '' }
    $state = Join-Path $MachineSshDir 'guard.state'
    $offset = [string](@(Get-Content -LiteralPath $state -ErrorAction SilentlyContinue | Where-Object { $_ -match '^offset ' }) | Select-Object -First 1)
    Note ('  guard.state: "' + $offset + '"')
    if ($okLine -ne '' -and $offset -match '^offset \d+\s*$') { Note ('  PASS  the ssh lock-out guard is running and reads OpenSSH/Operational (' + ($okLine -replace '^.*sd-solo-sshguard: ', '') + ')') }
    else {
        foreach ($l in @(Get-SshGuardLogSince $startedAt | Select-Object -Last 6)) { Note ('  | sshguard.log: ' + $l) }
        Fail 'the ssh lock-out guard runs but has not read its source within 30 s (no "watching OpenSSH/Operational: ok" line, or guard.state offset -1)'
    }
}

# The guard's own log lines written at or after $since (its lines start with Get-Date -Format s, which sorts as text).
function Get-SshGuardLogSince([datetime]$since) {
    $p = Join-Path $MachineSshDir 'sshguard.log'
    if (-not (Test-Path -LiteralPath $p)) { return @() }
    $from = $since.AddSeconds(-1).ToString('s')
    return @(Get-Content -LiteralPath $p -ErrorAction SilentlyContinue | Where-Object { $_.Length -ge 19 -and $_.Substring(0, 19) -ge $from })
}

function Remove-SshGuardTask {
    if (Get-ScheduledTask -TaskName $SshGuardTaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $SshGuardTaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $SshGuardTaskName -Confirm:$false
    }
    Get-NetFirewallRule -Name ($SshGuardRulePrefix + '*') -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    $leftRules = @(Get-NetFirewallRule -Name ($SshGuardRulePrefix + '*') -ErrorAction SilentlyContinue)
    if (Get-ScheduledTask -TaskName $SshGuardTaskName -ErrorAction SilentlyContinue) { Fail 'the ssh lock-out task is still registered' }
    elseif ($leftRules.Count -gt 0) { Fail ('ssh lock-out rules are still there: ' + (($leftRules | ForEach-Object { $_.Name }) -join ', ')) }
    else { Note '  PASS  no ssh lock-out task and no lock-out rule' }
}

function Remove-SshTask {
    # 17 Nov 26 - D1: the guard first - it runs from the machine folder that -Uninstall deletes.
    Remove-SshGuardTask
    if (Get-ScheduledTask -TaskName $SshTaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $SshTaskName -ErrorAction SilentlyContinue
    }
    # Stopping the task need not end the sshd it started; -Uninstall ends Solo's, by command line (never the
    # system sshd), and deletes the admin-only machine folder with its host key and config.
    # 16 Nov 26 - SOLO 72: with -KeepHostKey everything there goes but the host key pair.
    $sshdArgs = @('-Uninstall')
    if ($KeepHostKey) { $sshdArgs += '-KeepHostKey' }
    $null = Invoke-Shipped 'solo-sshd.ps1' $sshdArgs
    if (Get-ScheduledTask -TaskName $SshTaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $SshTaskName -Confirm:$false
    }
    $left = Split-Path -Parent $MachineSshDir
    $keptKey = Join-Path $MachineSshDir 'ssh_host_ed25519_key'
    $extra = @()
    if (Test-Path -LiteralPath $left) {
        $extra = @(Get-ChildItem -LiteralPath $left -Recurse -Force -File | Where-Object { -not ($KeepHostKey -and (($_.FullName -eq $keptKey) -or ($_.FullName -eq ($keptKey + '.pub')))) })
    }
    if (Get-ScheduledTask -TaskName $SshTaskName -ErrorAction SilentlyContinue) { Fail 'the ssh startup task is still registered' }
    elseif ((Get-SoloSshd).Count -gt 0) { Fail 'Solo''s sshd is still running after the ssh task was removed' }
    elseif ($extra.Count -gt 0) { Fail ('the machine ssh folder ' + $left + ' still holds ' + (($extra | ForEach-Object { $_.Name }) -join ', ')) }
    elseif ((-not $KeepHostKey) -and (Test-Path -LiteralPath $left)) { Fail ('the machine ssh folder ' + $left + ' is still there') }
    elseif ($KeepHostKey -and (Test-Path -LiteralPath $keptKey)) { Note ('  PASS  no ssh task, no sshd of Solo''s running; the host key pair is kept in ' + $MachineSshDir) }
    else { Note '  PASS  no ssh task, no sshd of Solo''s running and no machine ssh folder' }
}

# ---- SOLO 62: the doors helper's task and folder, and the six changes it asks for ------------------------
function Register-DoorsTask {
    # The folder first: SYSTEM and Administrators full control, the user read only, nothing inherited, so the SYSTEM helper writes
    # its answer where the user cannot plant a link, and the user can read it.
    if (-not (Test-Path -LiteralPath $DoorsDir)) { New-Item -ItemType Directory -Path $DoorsDir -Force | Out-Null }
    $sid = (New-Object Security.Principal.NTAccount($ForUser)).Translate([Security.Principal.SecurityIdentifier]).Value
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inh = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $none = [Security.AccessControl.PropagationFlags]::None
    foreach ($who in @('S-1-5-18', 'S-1-5-32-544')) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($who)), 'FullControl', $inh, $none, 'Allow')))
    }
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)), 'ReadAndExecute', $inh, $none, 'Allow')))
    Set-Acl -LiteralPath $DoorsDir -AclObject $acl
    $back = (Get-Acl -LiteralPath $DoorsDir).Access | Where-Object { $_.FileSystemRights -match 'Write|Modify|FullControl' } |
            ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
    $odd = @($back | Where-Object { @('S-1-5-18', 'S-1-5-32-544') -notcontains $_ })
    if ($odd.Count -gt 0) { Fail ('the doors folder can be written by ' + ($odd -join ', ')); return }
    Note ('  PASS  ' + $DoorsDir + ': SYSTEM and Administrators write, ' + $ForUser + ' reads')

    if (Get-ScheduledTask -TaskName $DoorsTaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $DoorsTaskName -Confirm:$false
    }
    $script = Join-Path $AppDir 'solo-doors.ps1'
    if (-not (Test-Path -LiteralPath $script)) { Fail ('solo-doors.ps1 is not at ' + $script); return }
    $arg = '-NoProfile -ExecutionPolicy Bypass -File "' + $script + '" -Serve -AppDir "' + $AppDir + '" -ForUser "' + $ForUser + '"'
    Register-ScheduledTask -TaskName $DoorsTaskName `
        -Action (New-ScheduledTaskAction -Execute $Ps -Argument $arg) `
        -Principal (New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest) `
        -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                       -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -MultipleInstances IgnoreNew) | Out-Null
    # Who may start it: the user, read and execute; SYSTEM and Administrators full.  Set through the Task Scheduler's own object,
    # which is the only way to give a task a security descriptor.  NOT MEASURED: that this user can then start it.
    $svc = New-Object -ComObject Schedule.Service
    $svc.Connect()
    $task = $svc.GetFolder('\').GetTask($DoorsTaskName)
    $task.SetSecurityDescriptor(('D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;' + $sid + ')'), 0)
    $t = Get-ScheduledTask -TaskName $DoorsTaskName -ErrorAction SilentlyContinue
    if (-not $t) { Fail 'the doors task was not registered'; return }
    Note ('  PASS  task "' + $DoorsTaskName + '" as ' + $t.Principal.UserId + ', no trigger, runs ' + $t.Actions[0].Execute + ' ' + $t.Actions[0].Arguments)
    Note ('  task security descriptor: ' + $task.GetSecurityDescriptor(4))
}

function Remove-DoorsTask {
    if (Get-ScheduledTask -TaskName $DoorsTaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $DoorsTaskName -Confirm:$false
    }
    if (Test-Path -LiteralPath $DoorsDir) { Remove-Item -LiteralPath $DoorsDir -Recurse -Force -ErrorAction SilentlyContinue }
    if (Get-ScheduledTask -TaskName $DoorsTaskName -ErrorAction SilentlyContinue) { Fail 'the doors task is still registered' }
    elseif (Test-Path -LiteralPath $DoorsDir) { Fail ('the doors folder ' + $DoorsDir + ' is still there') }
    else { Note '  PASS  no doors task and no doors folder' }
}

# ---- 16 Nov 26 - S.247: the scheduled jobs' tasks (see the header) -----------------------------------------------------------
# BEGIN solo_jobs_functions
$JobFolderName = 'SD Core Solo Jobs'
$JobTaskPath = '\' + $JobFolderName + '\'
$JobPrefix = 'sd-solo-job-'          # the per-job tasks before 20 Nov 26 (SOLO 74); an upgrade takes any away
$JobClockName = 'sd-solo-jobs-clock'  # 20 Nov 26 - SOLO 74: the one task now (Register-JobClock); gpl.bp/solojob CLOCK.TASK
$JobFolderSddl = 'O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'      # SD Core's \SD folder (sd-taskfolder.ps1): SYSTEM and Administrators

# 18 Nov 26 - four-version audit (P-0288), as SD Core for Windows' sd.iss [Registry] (aa750298) and Linux Solo's journal copy
# (a71033e): the Application event log source sd-audit.  Its message file is the .NET Framework's EventLogMessages.dll, whose
# every id is "%1" - what New-EventLog registers.  HKLM, so it is this elevated step's (sd-solo.iss runs at PrivilegesRequired=lowest).
# Written on an upgrade as well: it opens nothing and closes nothing an administrator chose.  BEST EFFORT, AS CORE'S: a key that
# cannot be written is a WARNING here and not a failed step - the sessions still write the trail, and an unregistered source
# still logs (Windows files the event under Application with no message text of its own).
$AuditSourceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\sd-audit'
function Register-AuditEventSource {
    try {
        if (-not (Test-Path -LiteralPath $AuditSourceKey)) { $null = New-Item -Path $AuditSourceKey -Force -ErrorAction Stop }
        $null = New-ItemProperty -LiteralPath $AuditSourceKey -Name 'EventMessageFile' -PropertyType ExpandString -Force -ErrorAction Stop `
            -Value '%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll'
        $null = New-ItemProperty -LiteralPath $AuditSourceKey -Name 'TypesSupported' -PropertyType DWord -Value 7 -Force -ErrorAction Stop
        $v = Get-ItemProperty -LiteralPath $AuditSourceKey -ErrorAction Stop
        Note ('  registered: ' + $AuditSourceKey + '  EventMessageFile=' + $v.EventMessageFile + '  TypesSupported=' + $v.TypesSupported)
    }
    catch { Note ('  WARNING: the source could not be registered (' + $_.Exception.Message.Trim() + '); the audit file is written as before') }
}
function Remove-AuditEventSource {
    if (-not (Test-Path -LiteralPath $AuditSourceKey)) { Note '  none registered'; return }
    try { Remove-Item -LiteralPath $AuditSourceKey -Recurse -Force -ErrorAction Stop; Note ('  removed: ' + $AuditSourceKey) }
    catch { Note ('  WARNING: the source could not be removed (' + $_.Exception.Message.Trim() + ')') }
}

function Test-JobName([string]$n) { return ($n -cmatch '^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$') }

# 20 Nov 26 - SOLO 74 (sit8): THE JOB CLOCK.  The one task of SD Core Solo's scheduled jobs: the Solo user (by SID), LogonType S4U so that
# it runs while the user is signed out, the least privilege, ONE fixed action <Solo folder>\usr\bin\sd-solo.exe run.jobs.due, a trigger
# every minute from midnight.  RUN.JOBS.DUE decides from $jobs what is due.  Runs may overlap (Parallel): a long job must not stop the
# next minute's tick; RUN.JOBS.DUE stamps each job under its lock before it runs, so no job is run twice.  No time limit: the jobs are the
# user's.  The task lets -ForUser read it and START it (SET.JOB RUN starts it at once), as the doors task does; nothing lets the user change it.
function Get-JobClockXml([string]$userSid) {
    $e = { param($t) [Security.SecurityElement]::Escape($t) }
    return @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>SD Core Solo job clock: runs sd-solo.exe run.jobs.due every minute, which runs the scheduled jobs that are due (set.job, sdsys\`$jobs); registered by the installer</Description></RegistrationInfo>
  <Triggers><TimeTrigger><Repetition><Interval>PT1M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition><StartBoundary>2026-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>$(& $e $userSid)</UserId><LogonType>S4U</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author"><Exec><Command>$(& $e $sdexe)</Command><Arguments>run.jobs.due</Arguments><WorkingDirectory>$(& $e (Split-Path $sdexe))</WorkingDirectory></Exec></Actions>
</Task>
"@
}

# SD Core's Test-SdAdminOwner (sd-taskfolder.ps1): SYSTEM, Administrators, or a member of Administrators.  Any doubt: false.
function Test-JobFolderOwner([string]$sid) {
    if (@('S-1-5-18', 'S-1-5-32-544') -contains $sid) { return $true }
    try {
        $name = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
        $grp = [ADSI]("WinNT://./$name,group")
        foreach ($m in @($grp.psbase.Invoke('Members'))) {
            $bytes = $m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null)
            if ($null -ne $bytes -and (New-Object Security.Principal.SecurityIdentifier([byte[]]$bytes, 0)).Value -eq $sid) { return $true }
        }
    } catch { return $false }
    return $false
}

# SD Core's Initialize-SdTaskFolder for "\SD Core Solo Jobs": made with its SDDL when missing; one that exists is used only when its
# owner is SYSTEM, Administrators or a member, and is given the SDDL again.  Throws on any doubt.
function Initialize-JobFolder($svc) {
    try { $f = $svc.GetFolder($JobTaskPath.TrimEnd('\')) } catch { return $svc.GetFolder('\').CreateFolder($JobFolderName, $JobFolderSddl) }
    $owner = (New-Object Security.AccessControl.RawSecurityDescriptor($f.GetSecurityDescriptor(0x1))).Owner
    if ($null -eq $owner -or -not (Test-JobFolderOwner $owner.Value)) {
        throw ('the task folder ' + $JobTaskPath + ' is owned by ' + $(if ($null -eq $owner) { 'nobody' } else { $owner.Value }) + ', which is not SYSTEM, Administrators or one of its members, so it is not used')
    }
    $f.SetSecurityDescriptor($JobFolderSddl, 0)
    return $f
}

function Get-ForUserSid { return (New-Object Security.Principal.NTAccount($ForUser)).Translate([Security.Principal.SecurityIdentifier]).Value }

# 20 Nov 26 - SOLO 74: the job clock, registered whole (deleted first, never updated in place) and read back.  Returns '' when it is in
# place, else why not.  May throw.  ONLY THE USER'S OWN ELEVATED PROCESS MAY REGISTER IT: Windows lets an account register an S4U task
# for itself and refuses everyone else, SYSTEM included (measured on the host 13 Nov 2026, row 280, and on the sit8 VM 20 Nov 2026:
# probe-solojob, as the user PASS, as SYSTEM "Access is denied").  So this runs in the installer's elevated step, whose process is the
# Solo user when the user approves the prompt (Solo assumes an administrator account, owner 6 Oct 2026); when another administrator
# approves it, the clock is not registered and the step says so - the jobs then do not run until the user installs again.
function Register-JobClock {
    $sid = Get-ForUserSid
    $svc = New-Object -ComObject Schedule.Service
    $svc.Connect()
    $f = Initialize-JobFolder $svc
    try { $f.DeleteTask($JobClockName, 0) } catch { }
    Register-ScheduledTask -TaskName $JobClockName -TaskPath $JobTaskPath -Xml (Get-JobClockXml $sid) -Force -ErrorAction Stop | Out-Null
    $task = $svc.GetFolder($JobTaskPath.TrimEnd('\')).GetTask($JobClockName)
    # Who may read and start it: the user (SET.JOB RUN starts it at once); SYSTEM and Administrators full.  The user cannot change it.
    $task.SetSecurityDescriptor(('D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;' + $sid + ')'), 0)
    # 20 Nov 26 - SOLO 74 (sit8 follow-up 1): AND READ ON THE FOLDER, for the user alone and not inherited.  Without it the user's own
    # (unelevated) process cannot open "\SD Core Solo Jobs" at all - Task Scheduler hides a folder its caller cannot read and GetFolder
    # answers "cannot find" (measured on the host 20 Nov 2026 with SD Core's \SD, the same SDDL) - so SET.JOB RUN never started the
    # clock and every run waited for the next tick (sit8 audit "clock=next tick").  Linux Solo's set.job run starts at once: parity.
    # Read is all it gives: no task can be made, changed or deleted in the folder by the user, and other users still see nothing.
    $folderSddl = $JobFolderSddl + '(A;;GR;;;' + $sid + ')'
    $f.SetSecurityDescriptor($folderSddl, 0)
    if ($f.GetSecurityDescriptor(4) -notmatch [regex]::Escape(';' + $sid + ')')) { return ('the task folder ' + $JobTaskPath + ' did not take the user''s read entry (' + $f.GetSecurityDescriptor(4) + ')') }
    $t = Get-ScheduledTask -TaskPath $JobTaskPath -TaskName $JobClockName -ErrorAction Stop
    $a = $t.Actions[0]
    if ([string]$t.Principal.LogonType -ne 'S4U' -or $a.Execute -ne $sdexe -or $a.Arguments -cne 'run.jobs.due' -or $t.Principal.UserId -notmatch ('(^|\\)' + [regex]::Escape(($ForUser.Split('\'))[-1]) + '$|^' + [regex]::Escape($sid) + '$')) {
        return ('the job clock read back is not the one written (' + $t.Principal.UserId + ', ' + $t.Principal.LogonType + ', ' + $a.Execute + ' ' + $a.Arguments + ')')
    }
    Note ('  PASS  task ' + $JobTaskPath + $JobClockName + ': ' + $t.Principal.UserId + ', ' + $t.Principal.LogonType + ', every minute, runs ' + $a.Execute + ' ' + $a.Arguments)
    return ''
}

# One job's task stopped (a running one first: an unregistered task leaves its process running, SD Core's RELEASE_1.1 291) and removed.
# Returns 'deleted', 'absent' (there was none), or '' when it is still there.
function Remove-JobTask([string]$n) {
    $t = Get-ScheduledTask -TaskPath $JobTaskPath -TaskName ($JobPrefix + $n) -ErrorAction SilentlyContinue
    if ($null -eq $t) { Note ('  no task ' + $JobTaskPath + $JobPrefix + $n); return 'absent' }
    if ([string]$t.State -eq 'Running') {
        Stop-ScheduledTask -TaskPath $JobTaskPath -TaskName ($JobPrefix + $n) -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 1500
    }
    Unregister-ScheduledTask -TaskPath $JobTaskPath -TaskName ($JobPrefix + $n) -Confirm:$false -ErrorAction Stop
    if (Get-ScheduledTask -TaskPath $JobTaskPath -TaskName ($JobPrefix + $n) -ErrorAction SilentlyContinue) { Fail ('job ' + $n + ': its task is still registered'); return '' }
    Note ('  PASS  task ' + $JobTaskPath + $JobPrefix + $n + ' removed')
    return 'deleted'
}

# The job clock stopped (a running tick first, as Remove-JobTask) and removed (20 Nov 26, SOLO 74).  'deleted', 'absent', or '' when it is still there.
function Remove-JobClock {
    $t = Get-ScheduledTask -TaskPath $JobTaskPath -TaskName $JobClockName -ErrorAction SilentlyContinue
    if ($null -eq $t) { Note ('  no task ' + $JobTaskPath + $JobClockName); return 'absent' }
    if ([string]$t.State -eq 'Running') {
        Stop-ScheduledTask -TaskPath $JobTaskPath -TaskName $JobClockName -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 1500
    }
    Unregister-ScheduledTask -TaskPath $JobTaskPath -TaskName $JobClockName -Confirm:$false -ErrorAction Stop
    if (Get-ScheduledTask -TaskPath $JobTaskPath -TaskName $JobClockName -ErrorAction SilentlyContinue) { Fail 'the job clock is still registered'; return '' }
    Note ('  PASS  task ' + $JobTaskPath + $JobClockName + ' removed')
    return 'deleted'
}

# The uninstaller's: the job clock and every per-job task an older install left, then the folder when nothing is left in it.  $jobs itself
# is the user's data and is not touched.
function Remove-AllJobTasks {
    $all = @(Get-ScheduledTask -TaskPath $JobTaskPath -ErrorAction SilentlyContinue)
    foreach ($t in $all) {
        if ($t.TaskName -eq $JobClockName) { $null = Remove-JobClock }
        elseif ($t.TaskName -like ($JobPrefix + '*')) { $null = Remove-JobTask $t.TaskName.Substring($JobPrefix.Length) }
        else { Note ('  ' + $JobTaskPath + $t.TaskName + ' is not a job task; left as it is') }
    }
    try {
        $svc = New-Object -ComObject Schedule.Service
        $svc.Connect()
        $tf = $svc.GetFolder($JobTaskPath.TrimEnd('\'))
        if ($tf.GetTasks(1).Count -eq 0 -and $tf.GetFolders(0).Count -eq 0) { $svc.GetFolder('\').DeleteFolder($JobFolderName, 0) }
    } catch { }
    if (@(Get-ScheduledTask -TaskPath $JobTaskPath -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -eq $JobClockName -or $_.TaskName -like ($JobPrefix + '*') }).Count -gt 0) { Fail 'a job task is still registered' }
    else { Note ('  PASS  no job task (' + $all.Count + ' found)') }
}

# 20 Nov 26 - SOLO 74: Install and Upgrade.  The per-job tasks an older install made are taken away (they would run a job a second time
# beside the clock, and the doors helper could never have made one), then the job clock is registered.  Not a failed step when it cannot
# be: the install goes on and the line "SCHEDULED JOBS : ..." says it on the finish page (Linux Solo S.274's line; sd-solo.iss shows it).
function Set-JobClock {
    $old = @(Get-ScheduledTask -TaskPath $JobTaskPath -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like ($JobPrefix + '*') })
    foreach ($t in $old) { $null = Remove-JobTask $t.TaskName.Substring($JobPrefix.Length) }
    if ($old.Count -gt 0) { Note ('  ' + $old.Count + ' per-job task(s) of an older install removed: the job clock runs every job now') }
    $dir = Join-Path (Join-Path $AppDir 'sdsys') '$jobs'
    $defs = @(Get-ChildItem -LiteralPath $dir -Force -File -ErrorAction SilentlyContinue | Where-Object { Test-JobName $_.Name }).Count
    try { $why = Register-JobClock } catch { $why = $_.Exception.Message.Trim() }
    if ($why -ne '') {
        Note ('  NOT REGISTERED  the job clock: ' + $why)
        Note ('SCHEDULED JOBS : NOT running - the job clock could not be registered (' + $why + '); install again approving the prompt as ' + $ForUser)
        return
    }
    if ($defs -gt 0) { Note ('SCHEDULED JOBS : ' + $defs + ' job(s) in $jobs; the job clock runs them') }
}
# END solo_jobs_functions

# -Action Doors: one change, asked for by solo-doors.ps1 after it checked the request.  The same scripts and functions as an install.
if ($Action -eq 'Doors') {
    try {
        Note ''
        Note ('--- doors: ' + $Door + ' ' + $Mode)
        if (@('api', 'ssh') -notcontains $Door -or @('off', 'local', 'open') -notcontains $Mode) { Fail 'give -Door api|ssh and -Mode off|local|open' }
        elseif ($Door -eq 'api') {
            $c = Invoke-Shipped 'solo-api-listener.ps1' @('-Show')
            # 17 Nov 26 - from Core 8bd42f1a (RELEASE_1.1 317; audit round 1): local binds 127.0.0.1 (-Local), open every interface
            # (-On), as Linux Solo's LOCAL.  The bind moves only at start-up too, so a move between local and open is a change.
            $wasOn = (@($lines | Where-Object { $_ -match 'state\s*:\s*ON\b' }).Count -gt 0)
            $wasLocal = (@($lines | Where-Object { $_ -match 'state\s*:\s*ON\b.*APILOCAL' }).Count -gt 0)
            $wasMode = if (-not $wasOn) { 'off' } elseif ($wasLocal) { 'local' } else { 'open' }
            if ($Mode -eq 'off') {
                $c = Invoke-Shipped 'api-firewall.ps1' @('-Remove');         if ($c -ne 0) { Fail ('api-firewall.ps1 -Remove exited ' + $c) }
                $c = Invoke-Shipped 'solo-api-listener.ps1' @('-Off');       if ($c -ne 0) { Fail ('solo-api-listener.ps1 -Off exited ' + $c) }
            } else {
                $c = Invoke-Shipped 'api-firewall.ps1' @($(if ($Mode -eq 'open') { '-Open' } else { '-Restrict' }))
                if ($c -ne 0) { Fail ('api-firewall.ps1 exited ' + $c) }
                $lsw = if ($Mode -eq 'open') { '-On' } else { '-Local' }
                $c = Invoke-Shipped 'solo-api-listener.ps1' @($lsw);         if ($c -ne 0) { Fail ('solo-api-listener.ps1 ' + $lsw + ' exited ' + $c) }
            }
            if ($wasMode -ne $Mode) { Note 'NEXT START   : the API listener changes when SD is next started (sd-solo -stop, then sd-solo -start, or the next boot)' }
        }
        else {
            $have = [bool](Get-ScheduledTask -TaskName $SshTaskName -ErrorAction SilentlyContinue)
            if ($Mode -eq 'off') {
                if ($have) {
                    Stop-ScheduledTask -TaskName $SshTaskName -ErrorAction SilentlyContinue
                    $null = Invoke-Shipped 'solo-sshd.ps1' @('-Stop')
                    Disable-ScheduledTask -TaskName $SshTaskName | Out-Null
                    if ((Get-ScheduledTask -TaskName $SshTaskName).State -ne 'Disabled') { Fail 'the ssh task is not disabled' }
                    elseif (Test-SshPortListening) { Fail ('something still listens on port ' + $SshPort) }
                    else { Note ('  PASS  the ssh task is disabled and nothing listens on ' + $SshPort + ' (its folder and host key are kept)') }
                } else { Note '  ssh was not set up: nothing to turn off' }
            } else {
                if (-not $have) {
                    Note '  ssh was not set up: setting it up now, as the installer would (the owner: "set it up from the page")'
                    # 12 Nov 26 (the first VM witness: "there is no sshd.exe"): a Solo installed without ssh may have no OpenSSH
                    # server on the computer at all.  The installer keeps the MSI in <Solo folder>\ssh-server (sd-solo.iss), so it
                    # is installed from there by the install step's own function, exactly as -SshMsi does.
                    if (-not (Find-Sshd)) {
                        $kept = @(Get-ChildItem -LiteralPath (Join-Path $AppDir 'ssh-server') -Filter '*.msi' -ErrorAction SilentlyContinue)
                        if ($kept.Count -eq 0) { Fail ('there is no ssh server on this computer and no OpenSSH MSI in ' + (Join-Path $AppDir 'ssh-server') + ' - run the SD Core Solo installer again') }
                        else { Install-SshMsi $kept[0].FullName }
                    }
                    if ($fails.Count -eq 0) { Register-SshTask $Mode }
                } elseif (($was = Get-InstalledSshListen) -ne $Mode) {
                    # 18 Nov 26 - SOLO 78: local and open are different listen addresses, and sshd reads its config only when it
                    # starts, so the server is set up again with the new one (the same steps as an install, checked the same way).
                    Note ('  the config says LISTEN=' + $(if ($was) { $was } else { '(unreadable)' }) + ', ' + $Mode + ' was asked for: setting the ssh server up again')
                    Enable-ScheduledTask -TaskName $SshTaskName | Out-Null
                    Register-SshTask $Mode
                } else {
                    Enable-ScheduledTask -TaskName $SshTaskName | Out-Null
                    # 17 Nov 26 - D1: the lock-out guard runs whenever ssh does.
                    $g = Get-ScheduledTask -TaskName $SshGuardTaskName -ErrorAction SilentlyContinue
                    if (-not $g) { Register-SshGuardTask } elseif ($g.State -ne 'Running') { Start-ScheduledTask -TaskName $SshGuardTaskName }
                    if (-not (Test-SshPortListening)) { Start-ScheduledTask -TaskName $SshTaskName }
                    $ok = $false
                    for ($k = 0; $k -lt 30 -and -not $ok; $k++) { if (Test-SshPortListening) { $ok = $true } else { Start-Sleep -Seconds 1 } }
                    if ($ok) { Note ('  PASS  the ssh task is enabled and port ' + $SshPort + ' listens') } else { Fail ('nothing listens on port ' + $SshPort + ' after the ssh task was started') }
                    if ($ok) {
                        $addrs = Get-SshListenAddrs
                        $why = Get-SshListenVerdict $Mode $addrs
                        Note ('  listening on: ' + ($addrs -join ', '))
                        if ($why -ne '') { Fail $why } else { Note ('  PASS  sshd listens as ' + $Mode + ' asks') }
                    }
                }
                if ($fails.Count -eq 0) {
                    $c = Invoke-Shipped 'solo-ssh-firewall.ps1' @($(if ($Mode -eq 'open') { '-Open' } else { '-Restrict' }))
                    if ($c -ne 0) { Fail ('solo-ssh-firewall.ps1 exited ' + $c) }
                }
            }
        }
    }
    catch {
        Fail ('ERROR ' + $_.Exception.Message)
        Note $_.ScriptStackTrace
    }
    Note ''
    if ($fails.Count -eq 0) { Note 'VERDICT      : PASS'; $dc = 0 } else { Note ('VERDICT      : FAIL - ' + ($fails -join '; ')); $dc = 1 }
    Save-Report
    exit $dc
}

try {
    # 06 Oct 26 - SOLO 33, THE OWNER'S CHOICE OF OPTION 1: THE ORDER IS THE FIX.  On Install and Upgrade the firewall
    # rule, and on Install the listener switch, come BEFORE the startup task.  Windows shows its "allow this app?"
    # alert the first time a program listens with no rule - measured on 6 Oct 2026 in fresh guests - and the
    # first listening start used to be solo-setup.ps1's unelevated "sd -start" in the user's session.  That start now
    # listens on nothing (sd.conf ships with APIPORT commented out), and the only start that listens is this
    # task's, in session 0, which cannot show an alert, with the rule already made.  A REMOVE keeps its old order.
    # 16 Nov 26 - S.247: the scheduled jobs' tasks go FIRST on a removal, so that no job starts while SD is being taken down.
    # 21 Nov 26 - SOLO 85 (Linux Solo e5a2c3e, S.282 DOORS-NOTE; the owner, 21 Nov: "settings do not change after delete and install if the user
    # chooses keep data").  THE API AND ssh DOORS ARE MACHINE OBJECTS (the firewall rules, the listener, Solo's sshd task), and this removal takes
    # them, so a reinstall that reloaded the kept data asked again, with the boxes at their defaults: an API the administrator had opened came
    # back shut, and an ssh he had switched off came back on.  With the Keep answer (-KeepHostKey is how the uninstaller says so) the doors are read
    # FIRST, here, elevated - an unelevated -Show may not be shown a SYSTEM task - and noted in doors.saved beside the kept data (api= and ssh=,
    # each off, local or open; a door never set up is off).  The reinstall that reloads takes them as its answers and asks nothing about them
    # (sd-solo.iss KeptDoorsUsed).  A door this cannot read is not noted and the reinstall asks, as before.
    if ($Action -eq 'Remove' -and $KeepHostKey) {
        Note ''
        Note '--- the API and ssh doors, noted for a reinstall that reloads the kept data'
        $doorsNote = Join-Path $AppDir 'doors.saved'
        try {
            if (Test-Path -LiteralPath $doorsNote) { Remove-Item -LiteralPath $doorsNote -Force }
            Note ('$ solo-doors.ps1 -Show -AppDir ' + $AppDir)
            $shown = @(& $Ps -NoProfile -ExecutionPolicy Bypass -File (Join-Path $AppDir 'solo-doors.ps1') -Show -AppDir $AppDir 2>&1)
            foreach ($o in $shown) { Note ('  | ' + $o) }
            $doorApi = ''
            $doorSsh = ''
            foreach ($o in $shown) {
                $l = ([string]$o).Trim()
                if ($l -cmatch '^api mode: (off|local|open)$') { $doorApi = $Matches[1] }
                elseif ($l -cmatch '^ssh mode: (off|local|open|notsetup)$') { $doorSsh = $Matches[1] }
            }
            if ($doorSsh -ceq 'notsetup') { $doorSsh = 'off' }
            # 03 Dec 26 - RELEASE_1.1 445: an OPEN door's network types, from its rule, before the rules go below.  Only a word the
            # firewall script can take back is noted; anything else is a warning and the door comes back on every type.
            $profNote = ''
            foreach ($pd in @(@{ door = 'api'; word = $doorApi; script = 'api-firewall.ps1' }, @{ door = 'ssh'; word = $doorSsh; script = 'solo-ssh-firewall.ps1' })) {
                if ($pd.word -cne 'open') { continue }
                $pfTmp = Join-Path $env:TEMP ('sd-solo-' + $pd.door + '-profiles.txt')
                Remove-Item -LiteralPath $pfTmp -Force -ErrorAction SilentlyContinue
                $null = Invoke-Shipped $pd.script @('-ProfileFile', $pfTmp)
                $pw = ''
                try { $pw = ([IO.File]::ReadAllText($pfTmp)).Trim() } catch { $pw = '' }
                Remove-Item -LiteralPath $pfTmp -Force -ErrorAction SilentlyContinue
                if ($pw -cmatch '^(Any|Domain|Private|Public|Domain,Private|Domain,Public|Private,Public)$') { $profNote += ($pd.door + '.profiles=' + $pw + "`r`n") }
                else { Note ('  WARN  the ' + $pd.door + ' rule''s network types were not read ("' + $pw + '"): a reload opens it on every type') }
            }
            if (($doorApi -ne '') -and ($doorSsh -ne '')) {
                [IO.File]::WriteAllText($doorsNote, ('api=' + $doorApi + "`r`n" + 'ssh=' + $doorSsh + "`r`n") + $profNote, [Text.Encoding]::ASCII)
                Note ('  PASS  kept: the API is ' + $doorApi + ' and ssh is ' + $doorSsh + '; a reinstall that reloads your data keeps them so (' + $doorsNote + ')')
                # Read back, not echoed: what the reload will find.
                foreach ($nl in @([IO.File]::ReadAllLines($doorsNote))) { Note ('  doors.saved: ' + $nl) }
            }
            else { Note ('  WARN  not noted (api "' + $doorApi + '", ssh "' + $doorSsh + '"): a reinstall will ask about them') }
        }
        catch { Note ('  WARN  not noted: ' + $_.Exception.Message.Trim() + ': a reinstall will ask about them') }
    }

    if ($Action -eq 'Remove') {
        Note ''
        Note '--- scheduled jobs (their tasks; the definitions in $jobs are the user''s data)'
        try { Remove-AllJobTasks } catch { Fail ('ERROR ' + $_.Exception.Message.Trim()) }
    }

    if ($Action -eq 'Remove') {
        Note ''
        Note '--- startup task'
        Remove-SoloTask
    }

    if ($Action -ne 'Upgrade') {
        Note ''
        Note '--- API firewall rule'
        # 03 Dec 26 - RELEASE_1.1 445: a reload's narrowed network types go with -Open (-ApiProfiles; empty is every type).
        $apiOpenArgs = @('-Open')
        if ($ApiProfiles -ne '') { $apiOpenArgs += @('-Profiles', $ApiProfiles) }
        if ($KeepApiAddresses) { $apiOpenArgs += @('-KeepAddresses') }   # 03 Dec 26 - RELEASE_1.1 447
        if ($Action -eq 'Install' -and $Api -and $ApiNetwork) { $c = Invoke-Shipped 'api-firewall.ps1' $apiOpenArgs }
        elseif ($Action -eq 'Install' -and $Api) { $c = Invoke-Shipped 'api-firewall.ps1' @('-Restrict') }
        elseif ($Action -eq 'Remove' -and $KeepHostKey) {
            # 03 Dec 26 - SOLO 96: Keep leaves the rule as it is (the owner, 21 Nov 2026: "leaving the port as it is").
            Note '  kept: the API firewall rule is left as it is (Keep)'
            $c = Invoke-Shipped 'api-firewall.ps1' @('-Show')
        }
        else { $c = Invoke-Shipped 'api-firewall.ps1' @('-Remove') }
        if ($c -ne 0) { Fail ('api-firewall.ps1 exited ' + $c) }
    }
    else {
        # 01 Oct 26 - AN UPGRADE MOVES THE RULE'S PORT AND NOTHING ELSE.  The API
        # port is fixed at 4249 now (it was 4243); an upgrade keeps sd.conf, whose
        # APIPORT line still reads as ON, so the listener moves by itself while a
        # rule an earlier build made still names 4243.  -Retarget changes that one
        # field and checks the scope did not move; it does nothing where there is
        # no rule, the rule is already right, or it is on another port.  -Open and
        # -Restrict are not run: they would choose a scope no one was asked about.
        Note ''
        Note '--- API firewall rule port'
        $c = Invoke-Shipped 'api-firewall.ps1' @('-Retarget')
        if ($c -ne 0) { Fail ('api-firewall.ps1 -Retarget exited ' + $c) }

        # 17 Nov 26 - from Core 8bd42f1a (RELEASE_1.1 317, its MatchApiListenerToScope; audit round 1): a kept API that is ON for this
        # computer only (the rule is not open to any address) listens on 127.0.0.1 from the first start, as Linux Solo's LOCAL.  An
        # open rule, or an API that is off, is left exactly as the user had it (nothing the user opened is shut).
        Note ''
        Note '--- API listener bind'
        $mark = $lines.Count
        $c = Invoke-Shipped 'solo-api-listener.ps1' @('-Show')
        $shown = @($lines | Select-Object -Skip $mark)
        $onAll = (@($shown | Where-Object { $_ -match 'state\s*:\s*ON\b' -and $_ -notmatch 'APILOCAL' }).Count -gt 0)
        $scope = ''
        try {
            $fw = New-Object -ComObject HNetCfg.FwPolicy2
            foreach ($x in $fw.Rules) {
                if ($x.Name -eq 'SD Core Solo API (SDClient)' -and $x.Direction -eq 1) {
                    $scope = if (@(([string]$x.RemoteAddresses) -split ',') -contains '*') { 'open' } else { 'restricted' }
                    break
                }
            }
        } catch { $scope = '' }
        Note ('  listener on every interface: ' + $onAll + '   rule scope: ' + $(if ($scope -eq '') { '(no rule or unreadable)' } else { $scope }))
        if ($onAll -and $scope -eq 'restricted') {
            $c = Invoke-Shipped 'solo-api-listener.ps1' @('-Local')
            if ($c -ne 0) { Fail ('solo-api-listener.ps1 -Local exited ' + $c) }
        } else { Note '  left as it is' }
    }

    # The listener follows the API box, on an install: ON after the rule above exists, OFF when the box is
    # unticked (which also cleans a kept sd.conf that still carries an APIPORT line).  An upgrade keeps sd.conf.
    if ($Action -eq 'Install') {
        Note ''
        Note '--- API listener switch'
        # 17 Nov 26 (RELEASE_1.1 317 carried): an API for this computer only listens on 127.0.0.1 (-Local); for the network, every interface.
        $c = Invoke-Shipped 'solo-api-listener.ps1' @($(if ($Api -and $ApiNetwork) { '-On' } elseif ($Api) { '-Local' } else { '-Off' }))
        if ($c -ne 0) { Fail ('solo-api-listener.ps1 exited ' + $c) }
    }

    if ($Action -ne 'Remove') {
        Note ''
        Note '--- startup task'
        # 06 Oct 26 - SOLO 38.  A throw here used to land in the catch at the bottom and END the whole step, so the
        # ssh task, its rule and 4251 were never tried although ssh was chosen (measured, a standard user).  The
        # startup task is recorded as a failed step and the rest goes on: nothing below depends on it.
        try { Register-SoloTask }
        catch {
            Fail ('ERROR ' + $_.Exception.Message.Trim())
            Note ('  ' + $_.ScriptStackTrace)
        }
        if ($Action -eq 'Install' -and $Api) {
            Note ''
            Note '--- API listener (running)'
            $listen = @()
            for ($k = 0; $k -lt 15 -and $listen.Count -eq 0; $k++) {
                $listen = @(Get-NetTCPConnection -State Listen -LocalPort 4249 -ErrorAction SilentlyContinue)
                if ($listen.Count -eq 0) { Start-Sleep -Seconds 1 }
            }
            foreach ($l in $listen) {
                $pn = (Get-Process -Id $l.OwningProcess -ErrorAction SilentlyContinue).Name
                Note ('  listener   : ' + $l.LocalAddress + ':4249  pid ' + $l.OwningProcess + '  ' + $pn)
            }
            if ($listen.Count -gt 0) { Note '  PASS  the API is listening on 4249 (SD started after the firewall rule and the listener switch)' }
            else { Fail 'nothing is listening on port 4249 although the API was chosen' }
        }
    }

    if ($Action -eq 'Install' -and $SshMsi) {
        Note ''
        Note '--- OpenSSH server (MSI)'
        Install-SshMsi $SshMsi
    }

    # SOLO 28.  The OLD route first, on every action: an earlier build's "Match User" block in the
    # SYSTEM sshd_config comes OUT (it is a no-op where there is none - every new install).
    Note ''
    Note '--- the old ssh route (a block an earlier build wrote into the system sshd_config)'
    Remove-OldSshBlock

    Note ''
    Note ('--- ssh: SD Core Solo''s own sshd, port ' + $SshPort)
    # 03 Dec 26 - RELEASE_1.1 432 (deviation record row 27, a choice, not OS): a reinstall that answered "start clean" to the kept data
    # gets a NEW ssh host key, as Linux Solo's start clean does.  The pair the uninstaller's Keep left in the machine folder goes now,
    # whether or not ssh is chosen this time, so an old key is never reused later either; solo-sshd.ps1 -Install makes a new one.
    if ($Action -eq 'Install' -and $NewHostKey) {
        $oldKey = Join-Path $MachineSshDir 'ssh_host_ed25519_key'
        $had = (Test-Path -LiteralPath $oldKey) -or (Test-Path -LiteralPath ($oldKey + '.pub'))
        Remove-Item -LiteralPath $oldKey, ($oldKey + '.pub') -Force -ErrorAction SilentlyContinue
        if ((Test-Path -LiteralPath $oldKey) -or (Test-Path -LiteralPath ($oldKey + '.pub'))) { Fail ('start clean: the old ssh host key in ' + $MachineSshDir + ' could not be removed') }
        elseif ($had) { Note ('  start clean: the old ssh host key in ' + $MachineSshDir + ' was removed; a new one is made') }
        else { Note '  start clean: no old ssh host key was there' }
    }
    if ($Action -eq 'Remove') {
        Remove-SshTask
        if ($KeepHostKey) {
            # 03 Dec 26 - SOLO 96: Keep leaves the ssh rule as it is, as the API's above.
            Note '  kept: the ssh firewall rule is left as it is (Keep)'
            $c = Invoke-Shipped 'solo-ssh-firewall.ps1' @('-Show')
            if ($c -ne 0) { Fail ('solo-ssh-firewall.ps1 -Show exited ' + $c) }
        }
        else {
            $c = Invoke-Shipped 'solo-ssh-firewall.ps1' @('-Remove')
            if ($c -ne 0) { Fail ('solo-ssh-firewall.ps1 -Remove exited ' + $c) }
        }
    }
    else {
        # 06 Oct 26 - SOLO 36: Install: only when the installer asked for it (-SshIntoSd; the user's choice, or the
        # control file's ssh=).  Upgrade: only where Solo's sshd is ALREADY set up - its task is registered, or the
        # old route's block was just taken out (a Solo from before SOLO 28 is moved to its own sshd, as before) -
        # and never on a computer whose user chose no ssh, which "wherever sshd.exe is" would have turned on.
        $haveSshTask = [bool](Get-ScheduledTask -TaskName $SshTaskName -ErrorAction SilentlyContinue)
        $wantSsh = ($Action -eq 'Install' -and [bool]$SshIntoSd) -or ($Action -eq 'Upgrade' -and ($haveSshTask -or $script:oldBlockRemoved))
        if ($Action -eq 'Upgrade') { Note ('  upgrade: ssh task registered=' + $haveSshTask + '  old route block removed=' + [bool]$script:oldBlockRemoved) }
        # 21 Nov 26 - SOLO 86 (outcome audit P3 S2, owner's R2: "an upgrade should not shut or open what the administrator set"; Linux Solo
        # does the same: ssh off there means no unit, so an upgrade finds nothing to start).  remote.ssh off only DISABLES the task
        # (the Doors branch above), and Register-SshTask below registers it again ENABLED and starts sshd.  A task found Disabled on an
        # upgrade is the administrator's own off: it is left disabled, sshd is not started, and nothing is registered.
        $sshAdminOff = $false
        if ($Action -eq 'Upgrade' -and $haveSshTask) { $sshAdminOff = ([string](Get-ScheduledTask -TaskName $SshTaskName).State -eq 'Disabled') }
        if ($wantSsh -and $sshAdminOff) {
            Note '  upgrade: the ssh task is disabled (remote.ssh off): left as it is, not registered again and sshd not started'
        }
        elseif ($wantSsh) {
            # 18 Nov 26 - SOLO 78: the listen address.  Install: the box (open, else local).  Upgrade: what is installed.
            if ($Action -eq 'Install') { $sshListen = if ($SshScope -eq 'open') { 'open' } else { 'local' } }
            else {
                $cfgListen = Get-InstalledSshListen
                $scopeTmp = Join-Path $env:TEMP 'sd-solo-ssh-scope.txt'
                Remove-Item -LiteralPath $scopeTmp -Force -ErrorAction SilentlyContinue
                $null = Invoke-Shipped 'solo-ssh-firewall.ps1' @('-ScopeFile', $scopeTmp)
                $ruleScope = ''
                try { $ruleScope = ([IO.File]::ReadAllText($scopeTmp)).Trim() } catch { $ruleScope = '' }
                $sshListen = Resolve-SshUpgradeListen $cfgListen $ruleScope
                Note ('  upgrade: config LISTEN=' + $(if ($cfgListen) { $cfgListen } else { '(unreadable)' }) + '  rule scope=' + $(if ($ruleScope) { $ruleScope } else { '(unreadable)' }) + '  -> ' + $sshListen)
            }
            Register-SshTask $sshListen
            if ($Action -eq 'Install' -and $SshScope -ne 'leave') {
                # The one admin step Solo's ssh still has.  03 Dec 26 - RELEASE_1.1 445: a reload's narrowed network types go with
                # -Open (-SshProfiles; empty is every type).
                $sshFwArgs = @($(if ($SshScope -eq 'open') { '-Open' } else { '-Restrict' }))
                if (($SshScope -eq 'open') -and ($SshProfiles -ne '')) { $sshFwArgs += @('-Profiles', $SshProfiles) }
                if (($SshScope -eq 'open') -and $KeepSshAddresses) { $sshFwArgs += @('-KeepAddresses') }   # 03 Dec 26 - RELEASE_1.1 447
                $c = Invoke-Shipped 'solo-ssh-firewall.ps1' $sshFwArgs
                if ($c -ne 0) { Fail ('solo-ssh-firewall.ps1 exited ' + $c) }
            }
            elseif ($Action -eq 'Upgrade') {
                # An upgrade does not revisit a rule that is there, and no rule means this computer only,
                # which is what -Restrict would make.  Until 06 Oct 26 (SOLO 36) a MANAGED computer with no rule
                # was opened here, because the master reached it over Microsoft's port 22 before; the user
                # may have chosen otherwise now, so nothing is opened by an upgrade.
                $haveRule = @(Get-NetFirewallRule -Name 'SD-Solo-SSH-In-TCP' -ErrorAction SilentlyContinue).Count -gt 0
                Note ('  firewall   : rule SD-Solo-SSH-In-TCP present=' + $haveRule + ' (left as it is)')
            }
        }
        else { Note '  not set up: ssh was not chosen (or, on an upgrade, it was not set up before)' }
    }

    # SOLO 62: the doors helper (REMOTE.API / REMOTE.SSH), on every install and upgrade; taken away on removal.
    Note ''
    Note '--- doors helper'
    if ($Action -eq 'Remove') { Remove-DoorsTask } else { Register-DoorsTask }

    # 18 Nov 26 - P-0288: the event log source sd-audit, to which every session copies each audit record (k_error.c audit_message(),
    # win32audit.c win32_audit_event()), as SD Core for Windows' sd.iss registers it; on every install and upgrade, removed on removal.
    Note ''
    Note '--- audit event log source sd-audit'
    if ($Action -eq 'Remove') { Remove-AuditEventSource } else { Register-AuditEventSource }

    # 20 Nov 26 - SOLO 74: the job clock (one task that runs every job in $jobs; an older install's per-job tasks go).  It was a task for
    # each definition (16 Nov 26, S.247), which the doors helper could not make for a new job.
    if ($Action -ne 'Remove') {
        Note ''
        Note '--- scheduled jobs (the job clock)'
        Set-JobClock
    }
}
catch {
    Fail ('ERROR ' + $_.Exception.Message)
    Note $_.ScriptStackTrace
}

Note ''
if ($fails.Count -eq 0) { Note 'VERDICT      : PASS'; $code = 0 }
else {
    Note ('VERDICT      : FAIL - ' + ($fails -join '; '))
    Note ('FAILED STEPS : ' + (($script:failedSteps.ToArray()) -join ', '))
    $code = 1
}
Save-Report
exit $code
