; sd-solo.iss - Inno Setup script for SD Core Solo.  SOLO 8.
;
; Build (MSYS2 bash, from sdb_ai/sd64):
;   python3 gplbld/stage.py --stage ../../stage --force --bootstrap
;   "<Inno Setup 6>\ISCC.exe" /DStage=..\..\stage gplbld\sd-solo.iss
;
; A PERSONAL, PER-USER INSTALL (owner's rulings, PROJECT_STATUS.md "WHAT SD CORE
; SOLO IS").  PrivilegesRequired=lowest: the whole tree goes to
; %USERPROFILE%\SDCoreSolo (ruling 1), copied from <stage>\SDCoreSolo, which
; holds no path - sd.exe finds its tree from its own location (SOLO 2).  The
; machine-wide work is ONE UAC prompt at the end, solo-machine.ps1 through
; ShellExec('runas') - the shape SOLO 1 measured with probe-solo-installer.iss.
;
; ORDER AT ssPostInstall, and why:
;   1. solo-setup.ps1, unelevated: sd -start, the account (ruling 10), the
;      administrator password and the global one when one was given (rulings
;      12, 15; SOLO 36: it may be left blank); on an upgrade (a data tree already existed), UPDATE.ACCOUNTS
;      ALL - an upgrade replaces NEWVOC but rebuilds no account's own live
;      VOC, so without this a release that adds a verb ships it to nobody
;      (SOLO 9); sd -stop.  Sessions need a started SD; the stop hands SD over
;      to the task.
;   2. PATH, the user's own (HKCU).
;   3. solo-machine.ps1, elevated: the S4U startup task, registered and started
;      (SOLO 3, ruling 2); API firewall; and, wherever OpenSSH is found, SOLO'S
;      OWN SSH SERVER (SOLO 28, the owner's ruling of 2 Oct 2026): a second S4U
;      startup task running solo-sshd.ps1 as this user, on port 4251, fixed, and
;      its firewall rule - not a choice.  It replaces the old route, a
;      "Match User" block in the SYSTEM sshd_config, which this step now takes
;      OUT.  Solo and the full product can be installed at the same time: the
;      refusal that used to stop this installer when the full product was
;      present went with that route (the owner, 2 Oct 2026: they are meant to
;      coexist), and ssh is no longer shared - Solo's is on 4251, the full
;      product's on 22.
;
; RULING 17 (25 Sep 2026): optional installs of the packages the release puts
; beside this file - <src>\python\python-3*-amd64.exe, per-user and unelevated
; (step 0), and <src>\ssh-server\*.msi, inside the elevated step before its ssh
; work (solo-machine.ps1 -SshMsi).  Offered only when the package is there and
; nothing equivalent is installed.  The uninstaller leaves both alone: they are
; separate products with their own entries in Apps.
;
; SOLO 37 (6 Oct 2026): THE UNINSTALLER ASKS KEEP OR DELETE (5.9.1's opt-in data
; removal, built).  Keep leaves the account's files and sd.conf with a stamp and
; removes the rest; a new install over that folder offers them back (see the
; comments at CurStepChanged, PrepareToInstall and OfferDataRemoval).  16 Nov 2026,
; SOLO 72 (Linux Solo S.234 N9): Keep also keeps the passwords, the audit trail,
; the TLS and ssh keys and the settings SD Core keeps, and a reload that finds the
; passwords asks none (KeepDataPass, KeptPasswordsUsed).
;
; WHAT IS NOT HERE YET (SOLO 8 in PROJECT_STATUS.md): ruling 13's deletion
; of the gpl.bp source at the end of install, and dropping the multi-user
; scripts from stage.py's ship list (they are copied and never run).
;
; DO NOT MERGE WITH sd.iss.  sd.iss is the multi-user product and still builds
; it; this file shares its generated upgrade.iss and nothing else.

#ifndef Stage
  #define Stage "..\..\stage"
#endif
#ifndef AppVer
  #define AppVer "WS2.0-2"
#endif
; 11 Dec 26 - AppVer WS2.0-1 -> WS2.0-2, a bug-fix release for Windows only (owner, 11 Dec: "we have to do a 2.0-2 release now
; for windows only"; RELEASE_1.1 469, a phantom held its window).  AppId unchanged, so WS2.0-1 -> WS2.0-2 is an upgrade.
; 06 Dec 26 - AppVer WS2.0-0 -> WS2.0-1, the 2.0-1 release (owner, 6 Dec: "prepare 2.0-1"); the kernel and BASIC stamps and
; $release move with it.  AppId is unchanged, so WS2.0-0 -> WS2.0-1 is a recognised upgrade.
; 28 Sep 26 - ruling 37: "SD Core Solo for Windows", WS1.1-0.  AppId below is
; unchanged, so an S1.1-0 install is still recognised and upgraded.
; 29 Sep 26 - first release is WS1.1-1 (no 1.1-0 was released), owner's ruling.
; 30 Sep 26 - WS1.1-2: managed-mode ssh key install (request 49) and first-use
; certificate pinning in the client library (SOLO 24).
#define AppName      "SD Core Solo for Windows"
#define AppPublisher "SD Core"
; 22 Nov 26 - AppPublisher was "String Database" (Apps & features shows it); owner: "String Database" should appear nowhere a user could see it.
#define SoloDir      "{%USERPROFILE}\SDCoreSolo"
; upgrade.iss names the data root {#DataDir}; in Solo it is the install folder.
#define DataDir      "{app}"

; A STAGE THAT HAS BEEN PROBED CARRIES TEST CREDENTIALS AND A TEST ACCOUNT
; (probe-solo-stage.py sets passwords and makes the builder's own account in
; it).  Shipping either would give every install somebody else's password, so
; the build refuses.  stage.py --force makes a clean one.  $STORED (26 Sep 26,
; SOLO 15 piece 4) is the account password DPAPI-kept for one-shot commands.
#if FileExists(AddBackslash(Stage) + "SDCoreSolo\sdsys\$cred\$ADMIN") || \
    FileExists(AddBackslash(Stage) + "SDCoreSolo\sdsys\$cred\$GLOBAL") || \
    FileExists(AddBackslash(Stage) + "SDCoreSolo\sdsys\$cred\$STORED")
  #error The stage holds a test password in sdsys\$cred - run stage.py --force --bootstrap first
#endif
; ISPP's documented loop: FindNext returns found-or-not, not a new handle.
#define UserEntries 0
#define FindHandle 0
#define FindResult 0
#sub CountUserEntry
  #if FindGetFileName(FindHandle) != "." && FindGetFileName(FindHandle) != ".."
    #expr UserEntries = UserEntries + 1
  #endif
#endsub
#for {FindHandle = FindResult = FindFirst(AddBackslash(Stage) + "SDCoreSolo\user_accounts\*", faAnyFile); FindResult; FindResult = FindNext(FindHandle)} CountUserEntry
#if FindHandle
  #expr FindClose(FindHandle)
#endif
#if UserEntries > 0
  #error The stage holds an account in user_accounts - run stage.py --force --bootstrap first
#endif

[Setup]
AppId={{5E0C3A92-7B14-4D2F-A8C6-2F9D1B7E4A63}
AppName={#AppName}
AppVersion={#AppVer}
AppVerName={#AppName} {#AppVer}
AppPublisher={#AppPublisher}
PrivilegesRequired=lowest
DefaultDirName={#SoloDir}
DisableDirPage=yes
UsePreviousAppDir=no
DisableProgramGroupPage=yes
OutputBaseFilename=sd-solo-setup-{#AppVer}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
; Windows 10 and 11 - sd.iss "MinVersion" records the owner's ruling.
MinVersion=10.0
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
ChangesEnvironment=yes
SetupLogging=yes
UninstallDisplayName={#AppName} {#AppVer}

[Messages]
; 19 Nov 26 - RELEASE_1.1 356 (sit6, owner): a reinstall skips every page before Ready, so Ready is the first page and has no Back
; button, while Inno's stock ReadyLabel2a still says "or click Back if you want to review or change any settings".  True either way:
ReadyLabel2a=Click Install to continue with the installation.
; 21 Nov 26 - SOLO 90 (sit12, owner: Inno's stock text "The application may be launched by selecting the installed shortcuts" - "a user would not
; know what that means"): a plain result line and where to start it, as SD Core's own closing page opens "SD Core is installed.".  The
; shortcut's name is the [Icons] one.  Results only (the installer-text rule); a failed step or a note still replaces or adds to it (CurPageChanged).
FinishedLabel=SD Core Solo is installed.%nStart it from the Start menu: SD Core Solo.
FinishedLabelNoIcons=SD Core Solo is installed.

[Tasks]
; 27 Sep 26 - RULING 24: NO "Add to PATH" BOX AND NO "Install Python" BOX.  The
; owner: "always install python in both modes ... add to path is always true in
; both modes".  PATH is always added (CurStepChanged); Python is installed
; whenever no Python 3.13+ is registered.
; 06 Oct 26 - SOLO 39: THE FINISH PAGE SAYS WHAT DID NOT COMPLETE.  After a failed step the dialog said "These steps
; did not complete" and the page behind it still said "Setup has finished installing ... on your computer" (seen on
; a standard account, SOLO 38).  StepsNotCompleted carries the dialog's list to CurPageChanged, which puts it, the
; log path and "Click Finish" on the page under the heading "Setup finished with problems", and fits the label's
; height after the last sentence (the first try lost its last line, as the SOLO 36/37 sentences would have).  A clean
; install is untouched.  Guard: test-finishfail-units.py.
; 06 Oct 26 - SOLO 36 (owner: one mode, the global password optional): NOTHING IS FORCED ANY MORE.  Ruling
; 22 made the API and ssh on and open in managed mode; now both are a choice in every install, on this page
; or, for a box the control file answers (api=, ssh=), there: a box the file answers is not shown
; (its Check function), and the page is skipped when the file answers both.  ssh is a real choice too
; (the owner, 6 Oct, reversing part of SOLO 28's "not a choice"): "Provide Solo's ssh server" starts
; ticked where an OpenSSH server is already installed (what the install did before) and the install-the-
; package box below starts unticked, as it always did.
; 06 Oct 26 - THE PARENT BOXES WERE NOT TICKABLE ON THEIR OWN (SOLO 34).  Found by the owner in a fresh VM:
; clicking "Let other computers reach it" ticked both boxes, clicking "Provide the SD Core API" alone did
; nothing - so "API on, other computers off" could not be chosen, though solo-machine.ps1 has the path for
; it (-Api without -ApiNetwork gives api-firewall.ps1 -Restrict).  Inno's own rule, read in the full
; product's sd.iss (the comment before its [Tasks] group 2): a task with children is unchecked
; automatically when none of its children is checked unless it carries checkablealone, so the parent
; cannot be ticked alone.  The full product has the flag on its parents; Solo's two did not.
; "unchecked" stays, or the flag would make the box tick by default.
Name: "api"; Description: "Provide the SD Core API (port 4249)"; Flags: unchecked checkablealone; Check: ApiAsked
; 16 Nov 26 - SOLO 69 (owner, 14 Nov: "Solo should follow Core in management of API and SSH access"; "Core's questions, API off"): the
; children carry SD Core for Windows' wording (sd.iss [Tasks] 2 and 3); the defaults were already Core's and Linux Solo's - the API
; unticked (off), ssh this computer only.  Windows keeps Core's two-level boxes, which also offer "the API on, this computer only";
; Linux's two yes/no questions are its terminal form of the same.
; 03 Dec 26 - RELEASE_1.1 440, as Core: "other computers", not "on your network" - the boxes open every type of network (437).
Name: "api\network"; Description: "Let other computers reach it"; Flags: unchecked dontinheritcheck; Check: ApiAsked
; 06 Oct 26 - SOLO 36.  Was one box, "Let other computers reach Solo's ssh port (4251)", with Solo's sshd set
; up whenever an OpenSSH server was found (SOLO 28).  Now a parent that turns Solo's sshd on, ticked by
; default (so test-isstasks-units.py does not list it among the opt-in parents), and the same child as the API.
; 30 Nov 26 - S.316 / SOLO 94: "ssh" NOW STARTS UNTICKED.  The owner, approving in the Linux chat "ask Windows Solo to
; start its 'Provide Solo's ssh server' box unticked" (Linux mail 2026-11-30T2000), so the tightest default holds
; with an OpenSSH server present too, as Linux Solo's menu (Enter = no ssh access).  Unticking removes nothing: Solo's
; listener on 4251 is its own, the computer's ssh server is untouched.  test-isstasks-units.py now holds it opt-in.
Name: "ssh"; Description: "Provide Solo's ssh server (port 4251)"; Flags: unchecked checkablealone; Check: SshAskedFound
Name: "ssh\network"; Description: "Let other computers connect to this one over ssh (port 4251)"; Flags: unchecked dontinheritcheck; Check: SshAskedFound
; 25 Sep 26 - RULING 17: the release carries Microsoft's OpenSSH MSI and
; python.org's Python .exe beside this installer (ssh-server\, python\) - both
; mandatory since ruling 23.  The MSI is installed only when no sshd already is
; (optional in every install since SOLO 36; it was forced in managed mode, ruling 22).  Read from {src},
; never copied: the release is also a read-only USB stick (ruling 9).
; 06 Oct 26 (SOLO 34) - checkablealone as for "api" above, so the server can be installed without opening it to
; the network.  "unchecked" is NEW and is not optional: until now this box had no "unchecked" and showed
; unticked only because its child was unticked (the same automatic rule); with checkablealone it would
; have started TICKED and installed OpenSSH on every standalone install.
Name: "installssh"; Description: "Install the OpenSSH server"; Flags: unchecked checkablealone; Check: SshAskedMsi
Name: "installssh\network"; Description: "Let other computers connect to this one over ssh (port 4251)"; \
    Flags: unchecked dontinheritcheck; Check: SshAskedMsi
; 25 Sep 26 - NO BOX FOR "ssh lands in SD".  Ruling 5 makes it the product, not
; a choice; the box that was here ("Start SD Core Solo when I sign in over
; ssh") read to the owner as starting the SERVER on sign-in, which it never
; did - SD starts at boot from the task.  When Solo's sshd is on it is set up and
; started at boot (solo-machine.ps1, SOLO 28); since SOLO 36 whether it is on is
; the "ssh" / "installssh" box above, or the control file's ssh=.

[Dirs]
Name: "{app}\user_accounts"; Flags: uninsneveruninstall
Name: "{app}\group_accounts"; Flags: uninsneveruninstall
; The API's TLS identity (api.pem, made by sd on the first connection).  sd
; never creates this folder itself (sd_tlssrv.c); it inherits the profile's
; ACL - the user, SYSTEM, Administrators - which win32_owner_only() accepts.
; Kept at uninstall so a reinstall keeps the same server key.
Name: "{app}\sd-tls"; Flags: uninsneveruninstall
; 28 Sep 26 - where !ps_script/!ps_script_out write the script they run
; (gpl.bp/ps_scripto).  They fail closed with status -1 when it is absent, and
; nothing else makes it: the multi-user sd.iss did, through secure-psdir.ps1,
; which Solo does not ship.  APPEND.SD.PATH answered "Could not SHOW the system
; PATH (status -1)" on every Solo install.  The profile's inherited ACL (the
; user, SYSTEM, Administrators) is the right one here - there is no other SD
; user to keep out.  [Dirs] runs on upgrades too, so an existing tree gains it.
Name: "{app}\sdsys\pstmp"; Flags: uninsneveruninstall
; 28 Sep 26 - ruling 33: the SD Core server's compiled programs (managed
; mode), which SYNC.GLOBAL.CATALOG puts in the global catalogue.  Starts empty
; (owner: the server fills it after installing).  [Dirs] only ever creates, and
; no stage.py list names it, so an upgrade keeps what the server put there.
Name: "{app}\sdsys\global.bp.out"; Flags: uninsneveruninstall
; 9 Nov 26 - RELEASE_1.1 197, from Core 5113c36a (Linux 29c4a48f, S.87): the copies a VOC update
; saves before it removes a listed record; RESTORE.VOC puts one back.  Starts empty and is kept.
Name: "{app}\sdsys\voc_removed.saved"; Flags: uninsneveruninstall
; 28 Sep 26 - rulings 34 and 36: the verbs denied to the local user (record
; denied.verbs), set from the control file and changed by DENY.VERBS.  Kept
; like global.bp.out.
Name: "{app}\sdsys\solo.policy"; Flags: uninsneveruninstall
; 9 Nov 26 - SOLO 47: the documentation PDFs PDF shows (DOCS.INSTALL copies them in, from a directory the
; administrator names).  Starts empty and is kept; the list of allowed viewers is the file sdsys\viewers,
; made by SET.VIEWER, so nothing is allowed as delivered.
Name: "{app}\sdsys\pdf"; Flags: uninsneveruninstall

[InstallDelete]
; 01 Oct 26 - the server is sd-solo.exe now.  An install made before the rename
; has it as sd.exe (plain "sd" belongs to the full product) and a launcher,
; sd-solo.cmd; either left behind would start the old program by name.
Type: files; Name: "{app}\usr\bin\sd.exe"
Type: files; Name: "{app}\usr\bin\sd-solo.cmd"

[Files]
; The programs and scripts.  sdsys, the account folders and sd.conf are laid
; down by the entries below, which know about upgrades.
Source: "{#Stage}\SDCoreSolo\*"; DestDir: "{app}"; \
    Excludes: "\sdsys\*,\user_accounts\*,\group_accounts\*,\sd.conf,\sd-standalone.conf"; \
    Flags: recursesubdirs createallsubdirs ignoreversion

; The data tree, whole, on a first install - sd.iss's DataTreeAbsent entry.  On
; an existing tree the generated upgrade.iss below replaces the shipped half
; and keeps the user's own.  Kept at uninstall (5.9.1).
Source: "{#Stage}\SDCoreSolo\sdsys\*"; DestDir: "{app}\sdsys"; \
    Flags: recursesubdirs createallsubdirs uninsneveruninstall; Check: DataTreeAbsent

; sd.conf: ALWAYS the one with APIPORT commented out (no listener).  6 Oct 26 - SOLO 33,
; the owner's choice of option 1.  It used to be the APIPORT variant when the API box was
; ticked, and then the unelevated solo-setup.ps1 step started SD with the listener on, in
; the user's session, BEFORE any firewall rule existed: Windows showed its "allow this app?"
; alert behind the consent prompt, and an Allow left two sdwind.exe rules open to every
; address on Public.  Now that first start listens on nothing; solo-machine.ps1 (elevated)
; makes the API firewall rule and then runs solo-api-listener.ps1 -On, and only then
; starts the startup task, whose SD runs in session 0 and cannot show an alert.  So the API
; box decides the listener through solo-machine.ps1, not through which file is copied here.
; Never overwritten, never uninstalled.
Source: "{#Stage}\SDCoreSolo\sd-standalone.conf"; DestDir: "{app}"; DestName: "sd.conf"; \
    Flags: onlyifdoesntexist uninsneveruninstall

#include AddBackslash(Stage) + "upgrade.iss"

; 12 Nov 26 - SOLO 62, the owner's choice ("Installer keeps the MSI"): Microsoft's OpenSSH MSI from beside this installer is
; kept in the Solo folder, on every install and upgrade, ticked ssh box or not.  REMOTE.SSH LOCAL or OPEN on a Solo installed
; without ssh has the doors helper set ssh up later (solo-machine.ps1 -Action Doors), and with no ssh server on the computer it
; installs one from this copy, as -SshMsi does here.  External, so the file is never in the installer or the repository; a
; release folder without one installs nothing here.  Logged, so the uninstaller removes it.
Source: "{src}\ssh-server\*.msi"; DestDir: "{app}\ssh-server"; Flags: external skipifsourcedoesntexist ignoreversion

; 19 Nov 26 - RELEASE_1.1 351 (Linux S.262; Core 35d5b38f; owner 19 Nov: the CURRENT state holds no GPL client, all four).  THE
; CLIENT LIBRARIES COME FROM BESIDE THE INSTALLER: the clean-room library, one for all four products, in the release package's
; clients\Windows64 (gplbld\stage-clients.ps1 puts it there, for a cycle too).  The DLLs go in usr\bin
; as before, and every file in usr\clients\client64, where a person building a client program finds them.  Its
; SDConnectLocal starts the sd.exe beside the DLL and Solo's server is sd-solo.exe, so on a Solo-only computer a local connect
; fails at once (as Linux Solo's); a program reaches Solo over the API, port 4249 named.  external + skipifsourcedoesntexist:
; nothing binary in the installer; no clients folder beside it, no client library installed.  stage.py's PF_RETIRED deletes
; the GPL copies first, so an upgrade keeps none.
; 21 Nov 26 - RELEASE_1.1 383, as SD Core (owner: "pull the 32 bit dlls from the release ... the old programs written for qm
; will not work out of the box with sd").  Only the 64-bit pair is installed; the 32-bit set stays in the private store.
; PF_RETIRED still deletes an earlier 32-bit copy, and the emptied usr\clients\client32 with it.
Source: "{src}\clients\Windows64\*.dll"; DestDir: "{app}\usr\bin"; Flags: external ignoreversion skipifsourcedoesntexist
Source: "{src}\clients\Windows64\*.dll"; DestDir: "{app}\usr\clients\client64"; Flags: external ignoreversion skipifsourcedoesntexist
Source: "{src}\clients\Windows64\*.dll.a"; DestDir: "{app}\usr\clients\client64"; Flags: external ignoreversion skipifsourcedoesntexist

; 10 Nov 26 - RELEASE_1.1 215: the Start menu shortcut, which Solo never had (owner, 10 Nov:
; "can solo get a start menu shortcut as well?").  In the person's own Start menu, as the
; install is theirs (PrivilegesRequired=lowest); the uninstaller removes it.  It opens a
; console window like any other, and sd-solo grows a window smaller than 140 by 43 itself
; (win32vt.c grow_console_window()), so the shortcut carries no size of its own.  Working
; folder: the data tree, as the full product's shortcut has.
[Icons]
; 12 Nov 26 - SOLO 63 (owner: "change both shortcuts to use conhost"): the shortcut runs sd-solo inside conhost.exe, the
; classic console, named outright.  Started plainly, a console program on Windows 11 is handed to Windows Terminal when that
; is the default terminal, and in that window a full-screen page took about a second; in conhost.exe, measured the same day,
; 0.09 s.  {sys} is System32: this installer runs in 64-bit mode, and conhost.exe has no SysWOW64 copy.  The icon stays Solo's.
Name: "{userprograms}\SD Core Solo"; Filename: "{sys}\conhost.exe"; Parameters: """{app}\usr\bin\sd-solo.exe"""; WorkingDir: "{#DataDir}"; IconFilename: "{app}\usr\bin\sd-solo.exe"

[Code]
const
  SoloKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{5E0C3A92-7B14-4D2F-A8C6-2F9D1B7E4A63}_is1';

var
  { Sampled ONCE in InitializeSetup: a live DirExists is changed by the first
    file this installer writes (sd.iss records the ~3,260 files that cost). }
  DataTreeWasAbsent: Boolean;
  DataTreeBeforeHome: Boolean;   { 18 Nov 26 - round 6 (P-1435, P-2329): an upgraded tree from before the home screen keeps the prompt }
  { Solo's own uninstall key: present means an UPGRADE of a live install, which
    skips every page and re-runs only the startup task.  Absent with a data
    tree means a reinstall over kept data: the tasks are asked again, the
    passwords are not (the tree already has them - ruling 15). }
  SoloWasInstalled: Boolean;
  SshServerWasFound: Boolean;
  { Ruling 17: the packages beside the installer ('' when absent), and whether
    a usable Python is already registered.  Sampled once, like the rest. }
  SshMsiPath, PythonExePath: String;
  PythonWasFound: Boolean;
  { Ruling 15: a computer is managed if and only if it has a global password.
    Read from the tree when the passwords are not asked (upgrade, or a kept
    tree reinstalled). }
  GlobalWasFound: Boolean;
  { SOLO 18: the optional control file beside the installer, new trees only.
    SOLO 36: its presence no longer means anything but its own answers.  A
    password it gives is used only if it passes the pages' own checks; anything
    missing or refused is asked for - except the global password, where blank
    or absent means "none" and nothing is asked. }
  UseControl, CfAdminOk, CfGlobalOk: Boolean;
  CfAdmin, CfGlobal: String;
  { 28 Sep 26 - ruling 34: the control file's deny-verbs line, as written. }
  CfDeny: String;
  { 20 Oct 26 - RELEASE_1.1 165, THE OS SWITCH (Linux Solo acd94b9; the owner: "carry the switch", and Linux's "ask during install"):
    the control file's os-access=, none, sh, os or both; '' when not given or not one of those (then the page asks).  On a new tree only,
    like the rest of the control file.  OsAccessPage is the question, shown on a new install only (18 Nov 26, P-7047: an upgrade keeps the switches). }
  CfOsAccess: String;
  OsAccessPage: TInputOptionWizardPage;
  { 17 Nov 26 - four-version audit round 4 (P-7877), Linux Solo's --os-access: /OSACCESS=none|sh|os|both on the installer's command
    line, '' when not given or not one of those.  It answers the question on a new tree (over the control file, as Linux Solo's
    command line wins) AND on an upgrade, where it turns on what it names and turns nothing off.  An upgrade with no /OSACCESS keeps
    the switches the installation has.  CfSshKey (P-7371) is the control file's ssh-public-key-file=, '' for none.  CfRefusal
    (18 Nov 26, P-8156) is why the control file stops the install before anything is written, '' when it does not. }
  CmdOsAccess, CfSshKey, CfRefusal: String;
  { 18 Nov 26 - four-version audit P-4266, Linux Solo's --account-password-file: /ACCOUNTPASSWORDFILE=<file> on the command line, a
    new tree only - the account password from the file's first line, so a control-file install that gives a global password (where
    the account page is not shown) sets it too.  '' when not given.  Never logged. }
  CmdAccountPw: String;
  { 12 Nov 26 - SOLO 56 group 6, THE START QUESTION (Linux Solo S.221 START-ASK / START-SET, control file start=; SD Core for Windows
    RELEASE_1.1 210, task startprompt): where new sessions start.  The control file's start=, menu or terminal; '' when not given or not
    one of those (then the page asks).  StartPage is one unticked box, shown on a new tree only: an upgrade keeps the site's start. }
  CfStart: String;
  StartPage: TInputOptionWizardPage;
  { 16 Nov 26 - SOLO 54, THE PDF READER QUESTION (Linux Solo's ask_viewer, Solo carry 14): the pdf verb shows the documentation even
    when the account has no OS access, so it starts only a reader the administrator allowed, and none is allowed as delivered.
    ViewerFound is the first known reader the machine's App Paths names ('' when none); ViewerAllowedAlready is a "pdf " line in
    sdsys\viewers (an upgrade keeps what the administrator chose).  CfViewer is the control file's viewer=: 'none', a reader's
    name, or '' (asked). }
  CfViewer, ViewerFound: String;
  ViewerAllowedAlready: Boolean;
  ViewerPage: TInputOptionWizardPage;
  { 06 Oct 26 - SOLO 36: the control file's api= and ssh=, 'off', 'local' or
    'open'; '' when not given or not one of those (then the Tasks page asks). }
  CfApi, CfSsh: String;
  AdminPage, GlobalPage, AccountPage: TInputQueryWizardPage;
  { 06 Oct 26 - SOLO 37 (owner: removal and reinstall work the same on both
    ports; the data stays in place).  The uninstaller's Keep leaves only the
    account's files and sd.conf, with a stamp (.sdcore-kept).  A new install
    over such a folder (KeptWasFound) offers them back; either answer moves the
    old folder aside to KeptFolder ('' until then), and Yes then copies the
    account's files and sd.conf into the new tree (solo-setup.ps1 -ReloadFrom).
    CfReload is the control file's reload-data= ('yes', 'no' or ''). }
  KeptWasFound: Boolean;
  ReloadPage: TInputOptionWizardPage;
  KeptFolder, CfReload: String;
  { 16 Nov 26 - SOLO 72 (Linux Solo 6d53db4, S.234 N9; the owner, 14 Nov: "N9 same as core").  Keep now keeps the passwords
    ($cred), the audit trail, the API's TLS identity, the AI settings, the SDNet logins and where sessions start, as SD Core does.
    KeptPwFound: the kept $cred holds all three records a password-asking install writes (sduser, $admin, $stored), so a reload
    asks no password; KeptGlobalFound: it also holds $global (managed); KeptStartFound: there is a kept start.default.
    DataChoseDelete is the uninstaller's answer, asked before anything is removed (the ssh host key's step needs it). }
  KeptPwFound, KeptGlobalFound, KeptStartFound, DataChoseDelete: Boolean;
  { 21 Nov 26 - SOLO 85 (Linux Solo e5a2c3e, S.282 DOORS-KEPT): the API and ssh as the uninstaller's Keep noted them in doors.saved
    (solo-machine.ps1 Remove), 'off', 'local' or 'open'; both '' when there is no usable note.  A reload that keeps the data takes them
    as its answers (KeptDoorsUsed) and the Tasks page does not ask. }
  KeptApi, KeptSsh: String;
  { 03 Dec 26 - RELEASE_1.1 445: an open door's network types as the uninstall noted them (api.profiles= / ssh.profiles=, e.g.
    'Private' or 'Domain,Private'); '' when not noted, which is every type. }
  KeptApiProfiles, KeptSshProfiles: String;
  { 06 Oct 26 - SOLO 39.  The steps CurStepChanged found not completed, one per line as the
    dialog lists them ('' when all passed).  The finish page reads it: it said "Setup has finished
    installing ..." after a failed step, which the dialog before it contradicted.  Declared here
    because CurPageChanged comes before CurStepChanged and Pascal needs the name first. }
  StepsNotCompleted: String;

function SetEnvironmentVariable(lpName: String; lpValue: String): BOOL;
  external 'SetEnvironmentVariableW@kernel32.dll stdcall';

function MoveFileW(lpExistingFileName: String; lpNewFileName: String): BOOL;
  external 'MoveFileW@kernel32.dll stdcall';

{ RELEASE_1.1 110 (sd.iss UseWindowsPowerShellModules): a PowerShell 7
  PSModulePath breaks Windows PowerShell's own modules in every child. }
procedure UseWindowsPowerShellModules;
begin
  SetEnvironmentVariable('PSModulePath',
    ExpandConstant('{commonpf64}\WindowsPowerShell\Modules;{sys}\WindowsPowerShell\v1.0\Modules'));
end;

(* {sys} STARTS THE 32-BIT POWERSHELL, AND {sysnative} CANNOT BE USED INSTEAD.
   Measured 25 Sep 2026 with a probe installer in 64-bit mode: ShellExec 'open'
   of {sys}\...\powershell.exe gave a 32-bit PowerShell that cannot see
   System32\OpenSSH\sshd.exe (the owner's first install: "sshd.exe: none
   found", sshd -t skipped); {sysnative} gave 64-bit.  But under 'runas' the
   path is resolved by the elevation service, which is 64-bit and has no
   Sysnative: the owner's second install failed to start with code 3 (path not
   found).  So this stays {sys}, and solo-machine.ps1 re-launches itself in the
   64-bit PowerShell through Sysnative, which a 32-bit process CAN see. *)
function PowerShellExe: String;
begin
  Result := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
end;

function SoloRoot: String;
begin
  Result := ExpandConstant('{%USERPROFILE}') + '\SDCoreSolo';
end;

function ForUser: String;
begin
  Result := GetEnv('USERDOMAIN') + '\' + GetUserNameString;
end;

(* The first file matching Pattern in {src}\Dir, or ''.  Written as a
   paren-star comment because a brace comment ends at the first closing
   brace, and the source-folder constant contains one. *)
function FindBeside(Dir, Pattern: String): String;
var
  F: TFindRec;
begin
  Result := '';
  if FindFirst(ExpandConstant('{src}\') + Dir + '\' + Pattern, F) then
  begin
    Result := ExpandConstant('{src}\') + Dir + '\' + F.Name;
    FindClose(F);
  end;
end;

{ A 64-bit Python 3.13 or later registered under Root (PEP 514) - the helper's
  floor (build-sdpy.ps1: stable ABI, 3.13).  Key names are "3.14", "3.13-32". }
function PythonInHive(Root: Integer): Boolean;
var
  Names: TArrayOfString;
  I, Dot, Minor: Integer;
  N: String;
begin
  Result := False;
  if not RegGetSubkeyNames(Root, 'Software\Python\PythonCore', Names) then
    Exit;
  for I := 0 to GetArrayLength(Names) - 1 do
  begin
    N := Names[I];
    Dot := Pos('.', N);
    if (Copy(N, 1, 2) = '3.') and (Pos('-32', N) = 0) and (Dot = 2) then
    begin
      Minor := StrToIntDef(Copy(N, 3, Length(N) - 2), 0);
      if Minor >= 13 then
      begin
        Log('SD Core Solo: Python ' + N + ' already registered');
        Result := True;
      end;
    end;
  end;
end;

{ Letters, digits and punctuation: solo-setup.ps1 sends the password to sd's
  standard input as ASCII bytes, and solo_password refuses anything outside
  33-126 (the byte-order-mark defect, PROJECT_STATUS.md SOLO 8). }
{ 25 Sep 26 - THE PASSWORD RULE, gpl.bp/pw_complex arm for arm: at least 8
  characters, a lower-case letter, an upper-case letter, a digit and a symbol.
  Every prompt that sets a password runs it (test-pwcomplex-units.ps1, which
  names this function); the refusal is message 10920 word for word.
  27 Sep 26 - moved above InitializeSetup so the control file's passwords
  (SOLO 18) are checked by the same code as the pages'. }
function PasswordComplex(P: String): Boolean;
var
  I, C: Integer;
  Lo, Up, Dg, Sy: Boolean;
begin
  Result := False;
  if Length(P) < 8 then
    Exit;
  Lo := False; Up := False; Dg := False; Sy := False;
  for I := 1 to Length(P) do
  begin
    C := Ord(P[I]);
    if (C >= 97) and (C <= 122) then
      Lo := True
    else if (C >= 65) and (C <= 90) then
      Up := True
    else if (C >= 48) and (C <= 57) then
      Dg := True
    else if (C >= 32) and (C <= 126) then
      Sy := True
    else
      Exit;
  end;
  Result := Lo and Up and Dg and Sy;
end;

function PasswordProblem(A, B: String): String;
var
  I: Integer;
begin
  Result := '';
  if A = '' then
    Result := 'Enter a password.'
  else if A <> B then
    Result := 'The passwords do not match.'
  else
  begin
    for I := 1 to Length(A) do
      if (Ord(A[I]) < 33) or (Ord(A[I]) > 126) then
      begin
        Result := 'Use letters, digits and punctuation only.';
        Exit;
      end;
    if not PasswordComplex(A) then
      Result := 'A password needs at least 8 characters, with a lower-case letter, an upper-case letter, a digit and a symbol.';
  end;
end;

{ How a control-file password fared, for the log - never the password itself. }
function PasswordFate(Given: String; Problem: String): String;
begin
  if Given = '' then
    Result := 'missing, asked for'
  else if Problem = '' then
    Result := 'given, accepted'
  else
    Result := 'given, refused (' + Problem + '), asked for';
end;

{ 16 Nov 26 - SOLO 54.  A reader's name as SET.VIEWER takes one bare: a-z 0-9 . _ + -, not starting with a dot, at most 60. }
function IsReaderName(const S: String): Boolean;
var
  I: Integer;
begin
  Result := (S <> '') and (Length(S) <= 60) and (S[1] <> '.');
  if not Result then
    Exit;
  for I := 1 to Length(S) do
    if Pos(S[I], 'abcdefghijklmnopqrstuvwxyz0123456789._+-') = 0 then
    begin
      Result := False;
      Exit;
    end;
end;

{ 16 Nov 26 - SOLO 54 (Linux Solo's find_pdf_reader): the first known reader the machine's App Paths names, or ''.  The names and
  their order are tool_viewers' (cnames).  HKLM only, both views: only an administrator writes there.  SET.VIEWER tests the program
  itself when it is allowed, so a name found here is only what is offered. }
function FindPdfReader: String;
var
  Names: TArrayOfString;
  I: Integer;
  V, K: String;
begin
  Result := '';
  SetArrayLength(Names, 8);
  Names[0] := 'msedge';  Names[1] := 'acrobat';  Names[2] := 'acrord32';  Names[3] := 'foxitpdfreader';
  Names[4] := 'sumatrapdf';  Names[5] := 'pdfxedit';  Names[6] := 'firefox';  Names[7] := 'chrome';
  for I := 0 to GetArrayLength(Names) - 1 do
  begin
    K := 'SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\' + Names[I] + '.exe';
    V := '';
    if not RegQueryStringValue(HKLM64, K, '', V) then
      RegQueryStringValue(HKLM32, K, '', V);
    if Trim(V) <> '' then
    begin
      Result := Names[I];
      Exit;
    end;
  end;
end;

{ 16 Nov 26 - SOLO 54: whether sdsys\viewers already allows a reader for pdf (a line that begins "pdf "). }
function ViewerListHasPdf(const Root: String): Boolean;
var
  Lines: TArrayOfString;
  I: Integer;
begin
  Result := False;
  if not LoadStringsFromFile(Root + '\sdsys\viewers', Lines) then
    Exit;
  for I := 0 to GetArrayLength(Lines) - 1 do
    if CompareText(Copy(Trim(Lines[I]), 1, 4), 'pdf ') = 0 then
    begin
      Result := True;
      Exit;
    end;
end;

{ SOLO 18: the control file's answers, read and checked once.  Passwords are
  never logged - only whether each was given and whether it was accepted. }
procedure LoadControlFile;
var
  F, P, PwProblem: String;
  KeyText, PwText: AnsiString;
begin
  F := ExpandConstant('{src}\sd-solo-setup.conf');
  UseControl := DataTreeWasAbsent and FileExists(F);
  CfAdminOk := False;
  CfGlobalOk := False;
  CfSshKey := '';
  CfRefusal := '';
  { 17 Nov 26 - P-7877: the command line's /OSACCESS=, read on every install, a new tree and an upgrade alike. }
  CmdOsAccess := Lowercase(Trim(ExpandConstant('{param:OSACCESS|}')));
  if (CmdOsAccess <> 'none') and (CmdOsAccess <> 'sh') and (CmdOsAccess <> 'os') and (CmdOsAccess <> 'both') then
  begin
    if CmdOsAccess <> '' then
      Log('SD Core Solo: /OSACCESS "' + CmdOsAccess + '" is not none, sh, os or both - ignored');
    CmdOsAccess := '';
  end;
  Log('SD Core Solo: command line os-access "' + CmdOsAccess + '"');
  { 18 Nov 26 - P-4266: /ACCOUNTPASSWORDFILE=<file>, the account password, as Linux Solo's --account-password-file.  On a new tree
    only (an upgrade keeps the account's password); a file that cannot be read, or a password the rules refuse, refuses the install
    (CfRefusal, InitializeSetup).  The file is the caller's to delete. }
  CmdAccountPw := '';
  PwProblem := '';
  P := Trim(ExpandConstant('{param:ACCOUNTPASSWORDFILE|}'));
  if (P <> '') and DataTreeWasAbsent then
  begin
    if not LoadStringFromFile(P, PwText) then
      CfRefusal := 'Cannot read the account password file ' + P + '.'
    else
    begin
      CmdAccountPw := String(PwText);
      if Pos(#10, CmdAccountPw) > 0 then
        CmdAccountPw := Copy(CmdAccountPw, 1, Pos(#10, CmdAccountPw) - 1);
      if Pos(#13, CmdAccountPw) > 0 then
        CmdAccountPw := Copy(CmdAccountPw, 1, Pos(#13, CmdAccountPw) - 1);
      PwProblem := PasswordProblem(CmdAccountPw, CmdAccountPw);
      if PwProblem <> '' then
        CfRefusal := 'The account password in ' + P + ' is refused: ' + PwProblem;
      if CfRefusal <> '' then
        CmdAccountPw := '';
    end;
    if CfRefusal = '' then
      Log('SD Core Solo: command line account password file "' + P + '": given, accepted')
    else
      Log('SD Core Solo: command line account password file "' + P + '": refused');
  end
  else if P <> '' then
    Log('SD Core Solo: /ACCOUNTPASSWORDFILE ignored - this computer already has a data tree');
  if not UseControl then
  begin
    if FileExists(F) then
      Log('SD Core Solo: control file ' + F + ' IGNORED - this computer already has a data tree');
    Exit;
  end;
  CfAdmin := Trim(GetIniString('install', 'admin-password', '', F));
  CfGlobal := Trim(GetIniString('install', 'global-password', '', F));
  P := PasswordProblem(CfAdmin, CfAdmin);
  CfAdminOk := P = '';
  Log('SD Core Solo: control file ' + F + '; admin-password ' + PasswordFate(CfAdmin, P));
  { 06 Oct 26 - SOLO 36: a blank or absent global-password is the answer "none": this computer will NOT
    be managed, nothing is asked, and the log, install-summary.log and the finish page say so. }
  if CfGlobal = '' then
  begin
    CfGlobalOk := False;
    Log('SD Core Solo: control file gives no global password - this computer will NOT be managed by an SD Core server');
  end
  else
  begin
    P := PasswordProblem(CfGlobal, CfGlobal);
    if (P = '') and (CfGlobal = CfAdmin) then
      P := 'Use a password different from the administrator password.';
    CfGlobalOk := P = '';
    Log('SD Core Solo: control file global-password ' + PasswordFate(CfGlobal, P));
  end;
  { 18 Nov 26 - P-4266, ruling 19: the account password from /ACCOUNTPASSWORDFILE differs from the administrator and global ones
    (one login name, two passwords, the account's checked first). }
  if (CmdAccountPw <> '') and (((CfAdmin <> '') and (CmdAccountPw = CfAdmin)) or ((CfGlobal <> '') and (CmdAccountPw = CfGlobal))) then
  begin
    CfRefusal := 'The account password in the /ACCOUNTPASSWORDFILE file must differ from the administrator and global passwords.';
    CmdAccountPw := '';
  end;
  { SOLO 36: api= and ssh=.  Anything but off, local or open is not an answer: the Tasks page asks. }
  CfApi := Lowercase(Trim(GetIniString('install', 'api', '', F)));
  if (CfApi <> 'off') and (CfApi <> 'local') and (CfApi <> 'open') then
  begin
    if CfApi <> '' then
      Log('SD Core Solo: control file api "' + CfApi + '" is not off, local or open - asked for');
    CfApi := '';
  end;
  CfSsh := Lowercase(Trim(GetIniString('install', 'ssh', '', F)));
  if (CfSsh <> 'off') and (CfSsh <> 'local') and (CfSsh <> 'open') then
  begin
    if CfSsh <> '' then
      Log('SD Core Solo: control file ssh "' + CfSsh + '" is not off, local or open - asked for');
    CfSsh := '';
  end;
  Log('SD Core Solo: control file api "' + CfApi + '" ssh "' + CfSsh + '"');
  { SOLO 37: reload-data= answers the saved-data question: yes or no.  It does nothing where there is no
    kept data, so one file can say it for every computer.  Anything else is not an answer. }
  CfReload := Lowercase(Trim(GetIniString('install', 'reload-data', '', F)));
  if (CfReload <> 'yes') and (CfReload <> 'no') then
  begin
    if CfReload <> '' then
      Log('SD Core Solo: control file reload-data "' + CfReload + '" is not yes or no - ignored');
    CfReload := '';
  end;
  Log('SD Core Solo: control file reload-data "' + CfReload + '"');
  { 28 Sep 26 - ruling 34: verbs denied to the local user.  Not a secret, so
    logged whole; DENY.VERBS (run by solo-setup) checks each name. }
  CfDeny := Trim(GetIniString('install', 'deny-verbs', '', F));
  Log('SD Core Solo: control file deny-verbs "' + CfDeny + '"');
  { 17 Nov 26 - four-version audit round 4 (P-7371), Linux Solo's ssh-public-key-file=: a public key file on this computer whose
    owner may ssh straight into sd-solo on Solo's own port.  Optional and used only when given; solo-setup.ps1 checks the key and
    adds its one line to Solo's own key file.
    18 Nov 26 - four-version audit round 5 (P-8156), as Linux Solo (installsdsolo.sh:574, :826): a key file the installer cannot
    read, or a key with ssh=off, REFUSES the install (InitializeSetup, before anything is written); it used to go on without the
    key.  A key with no ssh answer is ssh local, as Linux Solo's ssh_default_choice, so the Tasks page does not ask. }
  CfSshKey := Trim(GetIniString('install', 'ssh-public-key-file', '', F));
  Log('SD Core Solo: control file ssh-public-key-file "' + CfSshKey + '"');
  if CfSshKey <> '' then
  begin
    if not LoadStringFromFile(CfSshKey, KeyText) then
      CfRefusal := 'Cannot read the ssh public key ' + CfSshKey + ' (ssh-public-key-file in ' + F + ').'
    else if CfSsh = 'off' then
      CfRefusal := 'An ssh public key needs ssh on: ' + F + ' says ssh=off and also gives ssh-public-key-file.'
    else if CfSsh = '' then
    begin
      CfSsh := 'local';
      Log('SD Core Solo: control file gives an ssh public key and no ssh answer - ssh local');
    end;
  end;
  { 20 Oct 26 - RELEASE_1.1 165: os-access= answers the shell and OS access question (see OsAccessPage).  Anything else is not an
    answer and the page asks. }
  CfOsAccess := Lowercase(Trim(GetIniString('install', 'os-access', '', F)));
  if (CfOsAccess <> 'none') and (CfOsAccess <> 'sh') and (CfOsAccess <> 'os') and (CfOsAccess <> 'both') then
  begin
    if CfOsAccess <> '' then
      Log('SD Core Solo: control file os-access "' + CfOsAccess + '" is not none, sh, os or both - asked for');
    CfOsAccess := '';
  end;
  Log('SD Core Solo: control file os-access "' + CfOsAccess + '"');
  { 12 Nov 26 - SOLO 56 group 6: start= answers the start question (see StartPage).  Anything else is not an answer and the page asks. }
  CfStart := Lowercase(Trim(GetIniString('install', 'start', '', F)));
  if (CfStart <> 'menu') and (CfStart <> 'terminal') then
  begin
    if CfStart <> '' then
      Log('SD Core Solo: control file start "' + CfStart + '" is not menu or terminal - asked for');
    CfStart := '';
  end;
  Log('SD Core Solo: control file start "' + CfStart + '"');
  { 16 Nov 26 - SOLO 54: viewer= answers the PDF reader question: none, or a reader's name (letters, digits and . _ + -, not starting
    with a dot), which SET.VIEWER looks up in App Paths and tests.  Anything else is not an answer and the page asks. }
  CfViewer := Lowercase(Trim(GetIniString('install', 'viewer', '', F)));
  if not IsReaderName(CfViewer) and (CfViewer <> 'none') then
  begin
    if CfViewer <> '' then
      Log('SD Core Solo: control file viewer "' + CfViewer + '" is not none or a reader''s name - asked for');
    CfViewer := '';
  end;
  Log('SD Core Solo: control file viewer "' + CfViewer + '"');
end;

{ 20 Oct 26 - RELEASE_1.1 165, THE OS SWITCH.  The answer to "turn on the shell and OS access?" as the word solo-setup.ps1 takes:
  none, sh, os or both.  The control file answers it on a new tree; otherwise it is what the page's two boxes say, and an unticked page
  (also what a silent install gets, as Inno shows no page) is none: nothing is turned on, so on a new account both stay off and on an
  upgrade they stay as they were. }
function OsAccessWord: String;
var
  ShOn, OsOn: Boolean;
begin
  { 18 Nov 26 - P-7047: an upgrade is not asked, and keeps what the installation has.  17 Nov 26 - P-7877, as Linux Solo: an explicit
    /OSACCESS on the command line is applied, on an upgrade too (solo-setup.ps1 only ever turns a switch on), and wins over the
    control file on a new tree. }
  if CmdOsAccess <> '' then
  begin
    Result := CmdOsAccess;
    Exit;
  end;
  if not DataTreeWasAbsent then
  begin
    Result := 'none';
    Exit;
  end;
  if UseControl and (CfOsAccess <> '') then
  begin
    Result := CfOsAccess;
    Exit;
  end;
  ShOn := OsAccessPage.Values[0];
  OsOn := OsAccessPage.Values[1];
  if ShOn and OsOn then
    Result := 'both'
  else if ShOn then
    Result := 'sh'
  else if OsOn then
    Result := 'os'
  else
    Result := 'none';
end;

{ 16 Nov 26 - SOLO 54, THE PDF READER QUESTION.  The reader solo-setup.ps1 allows (SET.VIEWER ADD PDF name), or '' for none.  The control
  file answers it on a new tree; otherwise the page's one box, unticked as delivered (also what a silent install gets: nothing is allowed
  unless someone said so).  Not asked, and '', where no known reader is installed or a reader is already allowed. }
function ViewerWord: String;
begin
  Result := '';
  if UseControl and (CfViewer <> '') then
  begin
    if CfViewer <> 'none' then
      Result := CfViewer;
    Exit;
  end;
  if (ViewerFound = '') or ViewerAllowedAlready then
    Exit;
  if ViewerPage.Values[0] then
    Result := ViewerFound;
end;

{ 12 Nov 26 - SOLO 56 group 6, THE START QUESTION.  The word solo-setup.ps1 takes: terminal (it runs SET.START.DEFAULT TERMINAL),
  menu (nothing is written: no start.default is the home screen), or '' on an upgrade, which keeps the start the site has.  The control
  file answers it on a new tree; otherwise the page's one box (unticked, also what a silent install gets) is menu. }
function StartWord: String;
begin
  Result := '';
  { 18 Nov 26 - round 6 (P-1435, P-2329): an upgrade keeps the site's start, and a tree from before the home screen with no
    start.default keeps the prompt every session of that release started at (SD Core for Windows and Linux Solo do the same). }
  if not DataTreeWasAbsent then
  begin
    if DataTreeBeforeHome and not FileExists(SoloRoot + '\sdsys\start.default') then
      Result := 'terminal';
    Exit;
  end;
  { 16 Nov 26 - SOLO 72 (Linux Solo S.234 N9, SD Core's START-ASK): a reload takes where sessions start from the kept start.default,
    which solo-setup.ps1 copies back, and asks nothing.  (ReloadChosen's test, written out: that function comes later.) }
  if KeptWasFound and (ReloadPage.SelectedValueIndex = 0) and KeptStartFound then
    Exit;
  if UseControl and (CfStart <> '') then
  begin
    Result := CfStart;
    Exit;
  end;
  if StartPage.Values[0] then
    Result := 'terminal'
  else
    Result := 'menu';
end;

{ 21 Nov 26 - SOLO 85: a real file, not a folder and not a link (a reparse point is never read as kept data, as Linux Solo's [ ! -L ]). }
function PlainFile(const Path: String): Boolean;
var
  FR: TFindRec;
begin
  Result := False;
  if FindFirst(Path, FR) then
  begin
    try
      Result := ((FR.Attributes and FILE_ATTRIBUTE_DIRECTORY) = 0) and ((FR.Attributes and $400) = 0);
    finally
      FindClose(FR);
    end;
  end;
end;

{ 21 Nov 26 - SOLO 85: the word the uninstaller noted for one door, from a line that is exactly key=off, key=local or key=open (the last
  one wins, as Linux Solo's kept_door); '' when there is none. }
function KeptDoorWord(const Path, Key: String): String;
var
  Lines: TArrayOfString;
  I: Integer;
  L: String;
begin
  Result := '';
  if not LoadStringsFromFile(Path, Lines) then
    Exit;
  for I := 0 to GetArrayLength(Lines) - 1 do
  begin
    L := Trim(Lines[I]);
    if (L = Key + '=off') or (L = Key + '=local') or (L = Key + '=open') then
      Result := Copy(L, Length(Key) + 2, Length(L));
  end;
end;

{ 03 Dec 26 - RELEASE_1.1 445 (the owner, 3 Dec 2026: SD keeps the administrator's narrowing through a reload).  The network types the
  uninstaller noted for an OPEN door, from a line that is exactly key.profiles=<one of the six narrowed lists solo-machine.ps1 writes>
  (the last one wins); '' for none, for Any, or for anything else - every type, as an older doors.saved with no such line means. }
function KeptDoorProfiles(const Path, Key: String): String;
var
  Lines: TArrayOfString;
  I: Integer;
  L, V: String;
begin
  Result := '';
  if not LoadStringsFromFile(Path, Lines) then
    Exit;
  for I := 0 to GetArrayLength(Lines) - 1 do
  begin
    L := Trim(Lines[I]);
    if Copy(L, 1, Length(Key) + 10) = Key + '.profiles=' then
    begin
      V := Copy(L, Length(Key) + 11, Length(L));
      if (V = 'Domain') or (V = 'Private') or (V = 'Public') or (V = 'Domain,Private') or (V = 'Domain,Public') or (V = 'Private,Public') then
        Result := V
      else
        Result := '';
    end;
  end;
end;

{ 21 Nov 26 - SOLO 88 (VM sit12; the owner: "we need something at the beginning of the install so that a standard account is not blocked by
  the elevation request later in the install").  A STANDARD account - no Administrators group in its token at all - is asked for an
  administrator's name and password at the START, before anything is written, instead of meeting that request at the machine step after every
  page and the files.  `whoami /groups` lists the group S-1-5-32-544 for an administrator even when its token is filtered ("Group used for deny
  only"), so an administrator's ordinary double-click is NOT standard and is never asked here; a list that cannot be read is not standard
  either.  (Inno's IsAdmin cannot decide this: it is True only when Setup is ELEVATED - measured, see InitializeSetup.) }
function AccountIsStandard: Boolean;
var
  Tmp: String;
  Lines: TArrayOfString;
  I, Code: Integer;
begin
  Result := False;
  Tmp := ExpandConstant('{tmp}\sd-groups.txt');
  if not Exec(ExpandConstant('{cmd}'), '/c whoami /groups /fo csv /nh > "' + Tmp + '"', '', SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
    Exit;
  if not LoadStringsFromFile(Tmp, Lines) then
    Exit;
  DeleteFile(Tmp);
  if GetArrayLength(Lines) = 0 then
    Exit;
  Result := True;
  for I := 0 to GetArrayLength(Lines) - 1 do
    if Pos('S-1-5-32-544', Lines[I]) > 0 then
      Result := False;
end;

{ 21 Nov 26 - SOLO 88: ask Windows for elevation once, now, with a command that does nothing.  An administrator would be shown a consent
  prompt; a standard account is asked for an administrator's name and password.  ShellExec is False when that is declined or cannot be
  given (error 1223); the process's own exit code is the proof that it ran elevated-capable. }
function ElevationGiven: Boolean;
var
  Code: Integer;
begin
  Result := ShellExec('runas', ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
                      '-NoProfile -NonInteractive -WindowStyle Hidden -Command "exit 0"', '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
end;

{ 22 Nov 26 - SOLO 91 (VM sit13: after a standard account declined Windows' prompt, the "was not installed" box opened BEHIND another window and
  the owner thought Setup had "just ended").  At InitializeSetup there is no wizard window yet to own a box, and Windows' prompt has just taken
  the foreground, so Inno's MsgBox can open behind whatever window was in front.  Windows' own MessageBox with MB_TOPMOST and MB_SETFOREGROUND
  comes to the front. }
function MessageBoxW(hWnd: HWND; lpText, lpCaption: String; uType: Cardinal): Integer;
  external 'MessageBoxW@user32.dll stdcall';

procedure FrontBox(const Text: String; IsError: Boolean);
var
  Kind: Cardinal;
begin
  if IsError then Kind := $10 else Kind := $40;            { MB_ICONERROR or MB_ICONINFORMATION, with MB_OK (0) }
  MessageBoxW(0, Text, SetupMessage(msgSetupAppTitle), Kind or $40000 or $10000);   { MB_TOPMOST, MB_SETFOREGROUND }
end;

function InitializeSetup: Boolean;
var
  Missing: String;
begin
  UseWindowsPowerShellModules;
  { 21 Nov 26 - SOLO 88.  THIS INSTALLER NEVER REFUSES AN ACCOUNT BY ITS RIGHTS.  An "if not IsAdmin then refuse" check stood here for about two
    hours and was withdrawn: MEASURED on VM sit12 (the owner's screenshot), Inno 6's IsAdmin is True only when Setup is ELEVATED, so an
    administrator's ordinary double-click was refused too ("Solo is not supposed to need an elevated account").  The one thing done for a
    STANDARD account is to ask it, here at the start and before anything is written, for the administrator's name and password the machine step
    will want later; if that is declined the install stops with one line, and a silent install skips it (nobody to answer).  The machine step
    still asks again, as before: Windows does not let one prompt carry over to a second process. }
  if (not WizardSilent) and AccountIsStandard then
  begin
    Log('SD Core Solo: a standard account; asking for an administrator now');
    FrontBox('Setup needs an administrator''s name and password to finish. Windows asks for them next.', False);    { SOLO 91: in front }
    if not ElevationGiven then
    begin
      Log('SD Core Solo: NOT INSTALLED - no administrator name and password were given');
      FrontBox('SD Core Solo was not installed.' + #13#10#13#10 +
               'An administrator''s name and password were not given. Run Setup again when you have them.', True);    { SOLO 91: in front }
      Result := False;
      Exit;
    end;
  end;
  { 2 Oct 26 - SOLO 28.  THERE IS NO REFUSAL HERE ANY MORE.  This used to stop with "SD Core is installed
    on this computer. Uninstall it first." when the multi-user product's uninstall key or its sd.exe
    was present.  The reasons recorded for it - shared pipe and program names, semaphores - were gone by
    the 1-2 Oct work (API ports 4247/4249, sd and sd-solo, each product's own shared-memory and
    semaphore names, its own firewall rule names), the one that was left was ssh, and Solo's ssh is its
    own sshd on its own port now.  The owner: the two products are meant to be installed at the same
    time.  NOT YET WITNESSED: both running together on one computer. }
  { SOLO 37: kept data is what the uninstaller's Keep leaves - its stamp, the account, and (SOLO 72) an sdsys holding only the
    kept items: no catalogue (gcat), which every installed tree has.  Such a folder is a NEW tree: the whole data tree is laid
    down over it and the kept items are copied back from where PrepareToInstall moves the folder.  A tree that still has its
    catalogue (an earlier release's uninstall, or one copied from another Windows user) is NOT kept data: it is reinstalled
    over as before. }
  KeptWasFound := FileExists(SoloRoot + '\.sdcore-kept') and DirExists(SoloRoot + '\user_accounts\sduser') and
                  not DirExists(SoloRoot + '\sdsys\gcat');
  DataTreeWasAbsent := KeptWasFound or not DirExists(SoloRoot + '\sdsys');
  { 18 Nov 26 - four-version audit round 6 (P-1435, P-2329), as SD Core for Windows' DataTreeBeforeHome and Linux Solo's START-KEEP: a
    tree kept from a release before the home screen (WS1.1-3 and earlier: its newvoc has no set.start.default), where every session
    started at the prompt.  Sampled before [Files] replaces newvoc. }
  DataTreeBeforeHome := (not DataTreeWasAbsent) and DirExists(SoloRoot + '\sdsys\newvoc') and
                        not FileExists(SoloRoot + '\sdsys\newvoc\set.start.default');
  KeptPwFound := KeptWasFound and FileExists(SoloRoot + '\sdsys\$cred\sduser') and
                 FileExists(SoloRoot + '\sdsys\$cred\$admin') and FileExists(SoloRoot + '\sdsys\$cred\$stored');
  KeptGlobalFound := KeptPwFound and FileExists(SoloRoot + '\sdsys\$cred\$global');
  KeptStartFound := KeptWasFound and FileExists(SoloRoot + '\sdsys\start.default');
  { 21 Nov 26 - SOLO 85: the API and ssh doors as the uninstaller's Keep noted them; both or neither, as it writes them. }
  KeptApi := '';
  KeptSsh := '';
  KeptApiProfiles := '';
  KeptSshProfiles := '';
  if KeptWasFound and PlainFile(SoloRoot + '\doors.saved') then
  begin
    KeptApi := KeptDoorWord(SoloRoot + '\doors.saved', 'api');
    KeptSsh := KeptDoorWord(SoloRoot + '\doors.saved', 'ssh');
    if (KeptApi = '') or (KeptSsh = '') then
    begin
      KeptApi := '';
      KeptSsh := '';
    end;
    { 03 Dec 26 - RELEASE_1.1 445: an open door's narrowed network types; '' is every type. }
    if KeptApi = 'open' then
      KeptApiProfiles := KeptDoorProfiles(SoloRoot + '\doors.saved', 'api');
    if KeptSsh = 'open' then
      KeptSshProfiles := KeptDoorProfiles(SoloRoot + '\doors.saved', 'ssh');
  end;
  ViewerFound := FindPdfReader;
  ViewerAllowedAlready := ViewerListHasPdf(SoloRoot);
  SoloWasInstalled := RegKeyExists(HKCU, SoloKey);
  SshServerWasFound := FileExists(ExpandConstant('{sys}\OpenSSH\sshd.exe')) or
                       FileExists(ExpandConstant('{commonpf64}\OpenSSH\sshd.exe'));
  { SOLO 28: the old "an ssh port already open starts ticked" detection (ssh-firewall.ps1 -ScopeFile
    against Microsoft's rule for port 22) is gone with the system-sshd route - Solo's port is its own,
    4251, and its rule is Solo's (solo-ssh-firewall.ps1), so there is nothing already open to find. }
  SshMsiPath := FindBeside('ssh-server', '*.msi');
  PythonExePath := FindBeside('python', 'python-3*-amd64.exe');
  { 27 Sep 26 - OWNER'S RULING: "installation package must always have the SSH
    MSI and Python exe available, otherwise it is an invalid installation
    package."  Refused in every mode, before anything is written.  Installing
    them stays optional (ruling 17; SOLO 36: managed mode needs nothing). }
  if (SshMsiPath = '') or (PythonExePath = '') then
  begin
    Missing := '';
    if SshMsiPath = '' then Missing := Missing + 'ssh-server\*.msi' + #13#10;
    if PythonExePath = '' then Missing := Missing + 'python\python-3*-amd64.exe' + #13#10;
    MsgBox('Invalid installation package. Missing beside this installer:' + #13#10 + #13#10 + Missing, mbError, MB_OK);
    Result := False;
    Exit;
  end;
  GlobalWasFound := FileExists(SoloRoot + '\sdsys\$cred\$GLOBAL');
  LoadControlFile;
  if CfRefusal <> '' then
  begin
    Log('SD Core Solo: NOT INSTALLED - ' + CfRefusal);
    SuppressibleMsgBox('SD Core Solo was not installed.' + #13#10#13#10 + CfRefusal, mbError, MB_OK, IDOK);
    Result := False;
    Exit;
  end;
  PythonWasFound := PythonInHive(HKCU) or PythonInHive(HKLM64) or PythonInHive(HKLM32);
  Log('SD Core Solo: beside the installer: msi="' + SshMsiPath + '" python="' +
      PythonExePath + '"; Python 3.13+ already registered=' + IntToStr(Ord(PythonWasFound)));
  Log('SD Core Solo: data tree absent=' + IntToStr(Ord(DataTreeWasAbsent)) +
      ' installed=' + IntToStr(Ord(SoloWasInstalled)) +
      ' sshd=' + IntToStr(Ord(SshServerWasFound)) +
      ' global=' + IntToStr(Ord(GlobalWasFound)) +
      ' keptdata=' + IntToStr(Ord(KeptWasFound)) +
      ' keptpasswords=' + IntToStr(Ord(KeptPwFound)) +
      ' keptglobal=' + IntToStr(Ord(KeptGlobalFound)) +
      ' keptstart=' + IntToStr(Ord(KeptStartFound)) +
      ' pdfreader="' + ViewerFound + '" pdfallowed=' + IntToStr(Ord(ViewerAllowedAlready)));
  Result := True;
end;

function DataTreeAbsent: Boolean;
begin
  Result := DataTreeWasAbsent;
end;

function DataTreeUpgrade: Boolean;
begin
  Result := not DataTreeWasAbsent;
end;

{ 06 Oct 26 - SOLO 37.  Kept data is a folder the uninstaller's Keep left: no
  catalogue in sdsys (so the install is a NEW tree), the stamp, and the
  account.  Yes reloads it, No starts clean; both move the old folder aside, so
  nothing is ever deleted.  The answer is read from the page, so going Back and
  changing it works. }
function ReloadChosen: Boolean;
begin
  Result := KeptWasFound and (ReloadPage.SelectedValueIndex = 0);
end;

{ 21 Nov 26 - SOLO 85 (Linux Solo S.282, the owner: "settings do not change after delete and install if the user chooses keep data").  A
  reload of kept data whose uninstall noted the API and ssh doors takes them as its answers, and the Tasks page is not shown for them: an API
  the administrator opened is opened again, and an ssh he had switched off stays off.  A control file's api= or ssh= still wins for that door;
  a reload declined, or no note, asks as before. }
function KeptDoorsUsed: Boolean;
begin
  Result := ReloadChosen and (KeptApi <> '') and (KeptSsh <> '');
end;

{ 16 Nov 26 - SOLO 72 (Linux Solo S.234 N9): a reload of kept data whose $cred holds the three records keeps the passwords and
  asks none (SD Core: "Password exists - not changed").  A control file that gives a password replaces the kept ones, as Linux's
  password files do: that is how a computer becomes managed after the fact, or a forgotten password is replaced. }
function KeptPasswordsUsed: Boolean;
begin
  Result := ReloadChosen and KeptPwFound and not (UseControl and ((CfAdmin <> '') or (CfGlobal <> '')));
end;

function SshMsiOffered: Boolean;
begin
  Result := (SshMsiPath <> '') and not SshServerWasFound;
end;

function PythonExeOffered: Boolean;
begin
  Result := (PythonExePath <> '') and not PythonWasFound;
end;

{ 06 Oct 26 - SOLO 36.  The control file's api= and ssh= answer a choice; a box
  it answers is not shown on the Tasks page (these are the boxes' Check
  functions), and the page is skipped when it answers both. }
function ApiAnswered: Boolean;
begin
  Result := UseControl and (CfApi <> '');
end;

function SshAnswered: Boolean;
begin
  Result := UseControl and (CfSsh <> '');
end;

function ApiAsked: Boolean;
begin
  Result := not ApiAnswered;
end;

{ "Provide Solo's ssh server" is offered where an OpenSSH server is already
  installed; where only the MSI is offered, "Install the OpenSSH server" is. }
function SshAskedFound: Boolean;
begin
  Result := SshServerWasFound and not SshAnswered;
end;

function SshAskedMsi: Boolean;
begin
  Result := SshMsiOffered and not SshAnswered;
end;

{ A computer is managed if and only if it has a global password (ruling 15).
  On a new tree that is whether the Global page holds one - a control file's
  accepted one is already in it; on an existing tree, the tree's own $GLOBAL.
  SOLO 36: there is no Mode page.  SOLO 37: kept data has no $GLOBAL (the
  uninstaller removes the passwords), so a reinstall over it is a new tree that
  asks for one - the way to add one later, or to drop one. }
function Managed: Boolean;
begin
  { 16 Nov 26 - SOLO 72: a reload that keeps the passwords is managed when the kept register has a global password. }
  if KeptPasswordsUsed then
    Result := KeptGlobalFound
  else if DataTreeWasAbsent then
    Result := GlobalPage.Values[0] <> ''
  else
    Result := GlobalWasFound;
end;

{ 06 Oct 26 - SOLO 36: each of these is its box, or the control file's answer.
  It was the box OR managed mode (the owner's ruling of 27 Sep, ruling 22),
  which is withdrawn: the API and ssh are a choice in every install. }
function ApiWanted: Boolean;
begin
  if ApiAnswered then
    Result := CfApi <> 'off'
  else if KeptDoorsUsed then
    Result := KeptApi <> 'off'
  else
    Result := WizardIsTaskSelected('api');
end;

function ApiNetworkWanted: Boolean;
begin
  if ApiAnswered then
    Result := CfApi = 'open'
  else if KeptDoorsUsed then
    Result := KeptApi = 'open'
  else
    Result := WizardIsTaskSelected('api\network');
end;

{ Solo's own sshd on 4251 is set up (SOLO 28), and Microsoft's OpenSSH package
  installed first when none is there. }
function SshWanted: Boolean;
begin
  if SshAnswered then
    Result := CfSsh <> 'off'
  else if KeptDoorsUsed then
    Result := KeptSsh <> 'off'
  else if SshServerWasFound then
    Result := WizardIsTaskSelected('ssh')
  else
    Result := WizardIsTaskSelected('installssh');
end;

{ Each branch asks only about the boxes that are on the page: the earlier code
  never asked WizardIsTaskSelected about a box its Check had hidden either. }
function SshOpenWanted: Boolean;
begin
  if SshAnswered then
    Result := CfSsh = 'open'
  else if KeptDoorsUsed then
    Result := KeptSsh = 'open'
  else if SshServerWasFound then
    Result := WizardIsTaskSelected('ssh\network')
  else
    Result := WizardIsTaskSelected('installssh\network');
end;

{ 17 Nov 26 - four-version audit P-3890 (Linux Solo installsdsolo.sh, the warning after ACCESS-ASK): a global password with the API
  or ssh not open to the network.  The sentence says the result only (the 20 Sep rule); what it means for an SD Core server is in
  the Solo docs.  A new tree only: on an upgrade the Tasks page is not shown and its boxes say nothing. }
function AccessWord(Wanted, Network: Boolean): String;
begin
  if not Wanted then
    Result := 'off'
  else if Network then
    Result := 'open'
  else
    Result := 'local';
end;

function ManagedClosedNote: String;
var
  A, S: String;
begin
  Result := '';
  if SoloWasInstalled or not Managed then
    Exit;
  A := AccessWord(ApiWanted, ApiNetworkWanted);
  S := AccessWord(SshWanted, SshOpenWanted);
  if (A <> 'open') or (S <> 'open') then
    Result := 'This computer has a global password, but the API is ' + A + ' and ssh is ' + S + '.';
end;

procedure InitializeWizard;
begin
  { 06 Oct 26 - SOLO 36: THE MODE PAGE IS GONE (owner: "remove the standalone
    version and just make entry of the global password ... optional").  A
    computer is managed if and only if it has a global password.

    28 Sep 26 - THE ORDER IS ACCOUNT, ADMINISTRATOR, GLOBAL (owner: "account
    password, admin password, and if a managed client global password").  It
    was administrator, global, account.  The comparisons follow the order: the
    global page, now last, is checked against both earlier ones.

    25 Sep 26 - rulings 18 and 21: THE ACCOUNT PASSWORD.  Every session asks
    for it - local, ssh, API and one-shot - so it is asked on every new tree,
    whether or not the API box is ticked (it was the API password, after the
    tasks page, until the owner made it global).

    06 Oct 26 - SOLO 37: THE FIRST PAGE AFTER THE WELCOME is the reload
    question, shown only when the folder holds kept data (the same words as SD
    Core for Linux Solo).  Yes is the default.  Either answer moves the old
    folder aside, never deleting it; the passwords are asked either way. }
  ReloadPage := CreateInputOptionPage(wpWelcome, 'Saved data', 'Saved data was found: ' + SoloRoot,
    'Reload your saved data and configuration into this new install?', True, False);
  ReloadPage.Add('Yes - reload them');
  ReloadPage.Add('No - start clean; the saved data is moved aside, not deleted');
  ReloadPage.SelectedValueIndex := 0;
  { reload-data= in the control file answers it. }
  if UseControl and (CfReload = 'no') then
    ReloadPage.SelectedValueIndex := 1;

  { 10 Oct 26 - the owner, at the wizard of a fresh VM: the pages did not say what a password must be, so it was
    learned only from the refusal.  "It should be the same as Core": finish-install.ps1 states the rule once
    before it asks (its PwRuleText, message 10920 word for word), so each page here carries the same sentence
    above its boxes.  test-pwcomplex-units asserts it is on all three. }
  AccountPage := CreateInputQueryPage(ReloadPage.ID, 'Account password',
    'SD Core Solo for Windows asks for this password whenever it is used.',
    'A password needs at least 8 characters, with a lower-case letter, an upper-case letter, a digit and a symbol.');
  AccountPage.Add('Password:', True);
  AccountPage.Add('Confirm password:', True);

  AdminPage := CreateInputQueryPage(AccountPage.ID, 'Administrator password',
    'This password unlocks the administrator commands.',
    'A password needs at least 8 characters, with a lower-case letter, an upper-case letter, a digit and a symbol.');
  AdminPage.Add('Password:', True);
  AdminPage.Add('Confirm password:', True);

  { SOLO 36: asked on every new install; both boxes blank is the answer "no
    global password", so this computer is not managed (the same sentence as
    SD Core for Linux Solo's prompt). }
  GlobalPage := CreateInputQueryPage(AdminPage.ID, 'Global password',
    'Leave blank if no SD Core server manages this computer.',
    'A password needs at least 8 characters, with a lower-case letter, an upper-case letter, a digit and a symbol.');
  GlobalPage.Add('Password:', True);
  GlobalPage.Add('Confirm password:', True);

  { 20 Oct 26 - RELEASE_1.1 165, THE OS SWITCH (the owner: "ask during install" - Linux Solo's installer asks the same two questions - and
    his ruling that both are OFF as delivered).  Two boxes, both unticked: the shell (the SH verb and "!") and OS access (OS.EXECUTE, files
    outside the account, Python, the editors that run outside SD).  Shown on a new install AND on an upgrade, the one run in which an existing
    Solo, whose shell was never gated before, would otherwise lose it without a word.  The installer's text is options and results only
    (the 20 Sep rule); what each does, and that an upgrade changes the default, is in the installation page of the Solo docs.  After the
    last password page.  18 Nov 26 - four-version audit P-7047, as Linux Solo: shown on a new install only; an upgrade skips it and
    keeps the switches the installation has (ShouldSkipPage, OsAccessWord). }
  OsAccessPage := CreateInputOptionPage(GlobalPage.ID, 'Shell and OS access',
    'Both are off unless you turn them on.', 'Turn on for your account:', False, False);
  OsAccessPage.Add('Shell (SH)');
  OsAccessPage.Add('OS access (OS.EXECUTE, files outside the account, Python, editors)');
  OsAccessPage.Values[0] := False;
  OsAccessPage.Values[1] := False;

  { 12 Nov 26 - SOLO 56 group 6, THE START QUESTION: one box, unticked (the home screen, as delivered).  Options only on the screen;
    what each start means is in the installation page of the Solo docs. }
  StartPage := CreateInputOptionPage(OsAccessPage.ID, 'Where sessions start',
    'New sessions start at the home screen unless you choose otherwise.', '', False, False);
  StartPage.Add('Start new sessions at the command prompt, not the home screen');
  StartPage.Values[0] := False;

  { 16 Nov 26 - SOLO 54, THE PDF READER QUESTION: one box, unticked (nothing allowed, as delivered).  Options only on the screen; what
    allowing a reader means is in the installation page of the Solo docs. }
  ViewerPage := CreateInputOptionPage(StartPage.ID, 'PDF reader',
    'No program is allowed to show the documentation unless you choose one.', '', False, False);
  ViewerPage.Add('Allow ' + ViewerFound + ' to show the documentation (the pdf command)');
  ViewerPage.Values[0] := False;

  { SOLO 18: the control file's accepted answers fill their pages, which are
    then skipped; a page it did not answer is shown empty. }
  if UseControl then
  begin
    if CfAdminOk then
    begin
      AdminPage.Values[0] := CfAdmin;
      AdminPage.Values[1] := CfAdmin;
    end;
    if CfGlobalOk then
    begin
      GlobalPage.Values[0] := CfGlobal;
      GlobalPage.Values[1] := CfGlobal;
    end;
  end;
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := False;
  { SOLO 37: asked only where kept data was found, and not when the control file
    answers it (reload-data=) or answers everything else too (an unattended
    install, where "no answer" means yes, as on Linux). }
  if PageID = ReloadPage.ID then
    Result := (not KeptWasFound) or (UseControl and ((CfReload <> '') or (CfAdminOk and CfGlobalOk)))
  { 16 Nov 26 - SOLO 72: none of the three password pages when a reload keeps the passwords. }
  else if PageID = AdminPage.ID then
    Result := (not DataTreeWasAbsent) or KeptPasswordsUsed or (UseControl and CfAdminOk)
  { SOLO 36: the global password is asked on every new tree.  A control file
    settles it when it gives an accepted one or none at all (blank or absent);
    one the rules refuse is asked for. }
  else if PageID = GlobalPage.ID then
    Result := (not DataTreeWasAbsent) or KeptPasswordsUsed or (UseControl and ((CfGlobal = '') or CfGlobalOk))
  { SOLO 18: not with a control file that gives a global password - the
    owner's ruling is that the user sets the account password at the first
    login, at the console, and that route needs a $GLOBAL.  SOLO 36: with no
    global password (a file with none, a refused one, or no file) the account
    password is asked here, on every route. }
  else if PageID = AccountPage.ID then
    Result := (not DataTreeWasAbsent) or KeptPasswordsUsed or (UseControl and CfGlobalOk) or (CmdAccountPw <> '')   { P-4266 }
  { SOLO 36: the page asks the API and ssh in every install; skipped on an
    upgrade, and when the control file answers both. }
  { 20 Oct 26 - RELEASE_1.1 165: the OS switch question, skipped when a control file (a new tree) answers it.
    18 Nov 26 - four-version audit P-7047, as Linux Solo: NOT ASKED ON AN UPGRADE.  The upgrade keeps the switches the installation
    has (OsAccessWord gives none, which solo-setup.ps1 reads as "leave both as they are"): an upgrade must not shut what the
    administrator opened, nor open what he shut.  He changes them with ADMIN, then set.os.access. }
  else if PageID = OsAccessPage.ID then
    Result := (not DataTreeWasAbsent) or (CmdOsAccess <> '') or (UseControl and (CfOsAccess <> ''))
  else if PageID = wpSelectTasks then
    Result := SoloWasInstalled or KeptDoorsUsed or (ApiAnswered and SshAnswered)   { 21 Nov 26 - SOLO 85: KeptDoorsUsed }
  { 12 Nov 26 - SOLO 56 group 6: the start question on a new tree only, skipped when a control file answers it. }
  else if PageID = StartPage.ID then
    Result := (not DataTreeWasAbsent) or (ReloadChosen and KeptStartFound) or (UseControl and (CfStart <> ''))
  { 16 Nov 26 - SOLO 54: the PDF reader question, on a new tree and an upgrade, only where a known reader is installed and none is
    allowed yet; skipped when a control file answers it. }
  else if PageID = ViewerPage.ID then
    Result := (ViewerFound = '') or ViewerAllowedAlready or (UseControl and (CfViewer <> ''))
  else if PageID = wpReady then
    Result := UseControl and CfAdminOk and CfGlobalOk;
end;

{ 19 Nov 26 - Linux Solo S.274: the kept scheduled jobs' result for the finish page; set after the machine step (MachineJobsLine). }
var
  JobsNote: String;
  { 20 Nov 26 - RELEASE_1.1 367: the reload's "ACCOUNT SWITCHES : ..." line from solo-setup's report, or ''. }
  SwitchesNote: String;

{ 27 Sep 26 - the greyed "forced" boxes (ShowForcedTasks) went with ruling 24.
  2 Oct 26 - SOLO 28: CurPageChanged went too.  It ticked the ssh box when
  Microsoft's port-22 rule was already open; Solo's port is its own now and
  there is no such rule to find.  06 Oct 26 - SOLO 36: CurPageChanged is back
  for one sentence on the finish page. }
procedure CurPageChanged(CurPageID: Integer);
begin
  { SOLO 39: a step that did not complete is a result, so the finish page says so instead of "Setup has
    finished installing".  Same words as the dialog that preceded it; first, so the sentences below are
    added to this text. }
  if (CurPageID = wpFinished) and (StepsNotCompleted <> '') then
  begin
    WizardForm.FinishedHeadingLabel.Caption := 'Setup finished with problems';
    WizardForm.FinishedLabel.Caption := 'These steps did not complete:' + #13#10 + StepsNotCompleted + #13#10 +
      'Details: ' + ExpandConstant('{app}\install-summary.log') + #13#10#13#10 + 'Click Finish to exit Setup.';
  end;
  { A control file with no global password leaves this computer NOT managed -
    also what a typo in the key name, or an old file, ends in.  Said once, as
    SD Core for Linux Solo says it; no dialog. }
  if (CurPageID = wpFinished) and UseControl and (CfGlobal = '') then
    WizardForm.FinishedLabel.Caption := WizardForm.FinishedLabel.Caption + #13#10#13#10 +
      'The control file gives no global password, so this computer will NOT be managed by an SD Core server.';
  { 17 Nov 26 - P-3890: a global password with the API or ssh not open (ManagedClosedNote). }
  if (CurPageID = wpFinished) and (ManagedClosedNote <> '') then
    WizardForm.FinishedLabel.Caption := WizardForm.FinishedLabel.Caption + #13#10#13#10 + ManagedClosedNote;
  { 21 Nov 26 - SOLO 85: the doors a reload put back, as Linux Solo says "The API is open, as it was before: not asked."; results only. }
  if (CurPageID = wpFinished) and KeptDoorsUsed then
    WizardForm.FinishedLabel.Caption := WizardForm.FinishedLabel.Caption + #13#10#13#10 +
      'The API is ' + KeptApi + ' and ssh is ' + KeptSsh + ', as they were before the uninstall.';
  { 19 Nov 26 - Linux Solo S.274: the kept scheduled jobs' result, success or not; nothing when there were none. }
  if (CurPageID = wpFinished) and (JobsNote <> '') then
    WizardForm.FinishedLabel.Caption := WizardForm.FinishedLabel.Caption + #13#10#13#10 + 'Scheduled jobs: ' + JobsNote;
  { 20 Nov 26 - RELEASE_1.1 367 (Linux Solo S.278 "Account switches: ..."): a reload's carried switches, success or not. }
  if (CurPageID = wpFinished) and (SwitchesNote <> '') then
    WizardForm.FinishedLabel.Caption := WizardForm.FinishedLabel.Caption + #13#10#13#10 + 'Account switches: ' + SwitchesNote;
  { SOLO 37: where the old folder went.  It stays until the user deletes it. }
  if (CurPageID = wpFinished) and (KeptFolder <> '') then
  begin
    if ReloadChosen then
      WizardForm.FinishedLabel.Caption := WizardForm.FinishedLabel.Caption + #13#10#13#10 +
        'Your saved data and configuration were reloaded. The previous folder is kept as ' + KeptFolder +
        '; delete it when you are satisfied.'
    else
      WizardForm.FinishedLabel.Caption := WizardForm.FinishedLabel.Caption + #13#10#13#10 +
        'Your saved data was moved to ' + KeptFolder + '. Nothing was deleted.';
  end;
  { SOLO 39: the label is only as tall as Inno's short default text needs, so whatever is added above is cut off
    at the bottom - the failure text lost its last line on the first try (seen in the guest), and the two
    sentences above would be clipped the same way.  Fitted once, after the last of them. }
  if CurPageID = wpFinished then
    WizardForm.FinishedLabel.AdjustHeight;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Problem: String;
begin
  Result := True;
  Problem := '';
  if CurPageID = AdminPage.ID then
  begin
    Problem := PasswordProblem(AdminPage.Values[0], AdminPage.Values[1]);
    if (Problem = '') and (CmdAccountPw <> '') and (AdminPage.Values[0] = CmdAccountPw) then   { P-4266 }
      Problem := 'Use a password different from the account password.';
  end
  else if CurPageID = GlobalPage.ID then
  begin
    { SOLO 36: both boxes blank is the answer "no global password" - not
      managed.  Anything else is a password and keeps every rule. }
    if (GlobalPage.Values[0] = '') and (GlobalPage.Values[1] = '') then
      Exit;
    if (GlobalPage.Values[0] = '') or (GlobalPage.Values[1] = '') then
      Problem := 'The passwords do not match.'
    else
      Problem := PasswordProblem(GlobalPage.Values[0], GlobalPage.Values[1]);
    if (Problem = '') and (GlobalPage.Values[0] = AdminPage.Values[0]) then
      Problem := 'Use a password different from the administrator password.';
    { Ruling 19: one login name, two passwords, the user's checked first - an
      equal global password would land the master in an ordinary session.
      Checked here since 28 Sep 26: the global page now comes after the
      account page.  Unchanged in the control-file path, where the global
      password comes from the file and no account password is asked. }
    if (Problem = '') and (GlobalPage.Values[0] = AccountPage.Values[0]) then
      Problem := 'Use a password different from the account password.';
    if (Problem = '') and (CmdAccountPw <> '') and (GlobalPage.Values[0] = CmdAccountPw) then   { P-4266 }
      Problem := 'Use a password different from the account password.';
  end
  else if CurPageID = AccountPage.ID then
    Problem := PasswordProblem(AccountPage.Values[0], AccountPage.Values[1]);
  if Problem <> '' then
  begin
    MsgBox(Problem, mbError, MB_OK);
    Result := False;
  end;
end;

{ 15 Nov 26 - RELEASE_1.1 321 (Core's VM, measured by vm-321-check; the window code is the same here, win32vt.c:441): A FINISHED SD
  WINDOW OUTLIVES sd -stop.  When a session ends with an error, SD's window host (itself sd-solo.exe) waits at "SD stopped ... Press
  Enter to close this window" with the runtime's DLLs loaded; no session list holds it, so sd -stop cannot end it, and Setup meets the
  files-in-use page (Core's named cygsodium-26.dll).  Called only AFTER sd -stop: SD is down, so what is left of BinDir's own SD
  program is such a window and closing it loses nothing.  sd is the name before the rename.  Returns PowerShell's exit.
  16 Nov 26 - RELEASE_1.1 246: it ends a running sd-ai.exe from BinDir too (the AI helper, which SD starts per request), so the
  helper's program is not in use when Setup replaces or removes it.  After sd -stop no session is left to be waiting on one. }
function CloseLeftoverSdWindows(const BinDir: String): Integer;
var
  Bin, Params: String;
begin
  Bin := BinDir;
  StringChangeEx(Bin, '''', '''''', True);
  Params := '-NoProfile -NonInteractive -Command "Get-Process -Name sd-solo,sd,sd-ai -ErrorAction SilentlyContinue | ' +
            'Where-Object { $_.Path -like ''' + Bin + '\*'' } | ' +
            'ForEach-Object { Stop-Process -Id $_.Id -Force; Wait-Process -Id $_.Id -Timeout 5 -ErrorAction SilentlyContinue }"';
  if not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Params, '', SW_HIDE, ewWaitUntilTerminated, Result) then
    Result := -1;
  Log('SD Core Solo: leftover SD windows closed after sd -stop, exit ' + IntToStr(Result));
end;

{ An upgrade replaces sd.exe, so a running SD is stopped first. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
  SdExe: String;
begin
  Result := '';
  SdExe := SoloRoot + '\usr\bin\sd-solo.exe';
  { An install from before the rename has the server as sd.exe. }
  if (not FileExists(SdExe)) and FileExists(SoloRoot + '\usr\bin\sd.exe') then
    SdExe := SoloRoot + '\usr\bin\sd.exe';
  if FileExists(SdExe) then
  begin
    Exec(SdExe, '-stop', SoloRoot + '\usr\bin', SW_HIDE, ewWaitUntilTerminated, Code);
    Log('SD Core Solo: sd -stop before copying, exit ' + IntToStr(Code));
    CloseLeftoverSdWindows(SoloRoot + '\usr\bin');
  end;
  { 06 Oct 26 - SOLO 37: kept data is moved aside, whichever way the user answered - "yes" copies what it
    needs back from there (solo-setup.ps1 -ReloadFrom), "no" leaves it.  It is never deleted (the owner's
    rule for every question here).  A move that fails stops the install before anything is written, with
    the reason, rather than installing over the data. }
  if KeptWasFound then
  begin
    KeptFolder := SoloRoot + '.kept-' + GetDateTimeString('yyyymmdd-hhnnss', '-', ':');
    if DirExists(KeptFolder) or FileExists(KeptFolder) then
    begin
      Result := 'Cannot set the saved data aside: ' + KeptFolder + ' already exists.';
      KeptFolder := '';
      Exit;
    end;
    if not MoveFileW(SoloRoot, KeptFolder) then
    begin
      Result := 'Cannot set the saved data aside: ' + SoloRoot + ' could not be moved to ' + KeptFolder +
                ' (error ' + IntToStr(DLLGetLastError) + '). Close anything using it and run the installer again.';
      Log('SD Core Solo: ' + Result);
      KeptFolder := '';
      Exit;
    end;
    Log('SD Core Solo: saved data moved to ' + KeptFolder);
  end;
end;

procedure AppendSummary(Title, ReportPath: String);
var
  Report: AnsiString;
begin
  if not LoadStringFromFile(ReportPath, Report) then
    Report := '(no report at ' + ReportPath + ')';
  SaveStringToFile(ExpandConstant('{app}\install-summary.log'),
    '=== ' + Title + ' ' + GetDateTimeString('yyyy-mm-dd hh:nn:ss', '-', ':') + #13#10 +
    String(Report) + #13#10, True);
  Log('SD Core Solo: ' + Title + #13#10 + String(Report));
end;

procedure AddToUserPath(Dir: String);
var
  Paths: String;
begin
  if not RegQueryStringValue(HKCU, 'Environment', 'Path', Paths) then
    Paths := '';
  if Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(Paths) + ';') > 0 then
    Exit;
  if (Paths <> '') and (Copy(Paths, Length(Paths), 1) <> ';') then
    Paths := Paths + ';';
  RegWriteExpandStringValue(HKCU, 'Environment', 'Path', Paths + Dir);
end;

procedure RemoveFromUserPath(Dir: String);
var
  Paths: String;
  P: Integer;
begin
  if not RegQueryStringValue(HKCU, 'Environment', 'Path', Paths) then
    Exit;
  Paths := ';' + Paths + ';';
  P := Pos(';' + Uppercase(Dir) + ';', Uppercase(Paths));
  if P = 0 then
    Exit;
  Delete(Paths, P, Length(Dir) + 1);
  RegWriteExpandStringValue(HKCU, 'Environment', 'Path', Copy(Paths, 2, Length(Paths) - 2));
end;

var
  LastMachineReport: String;

{ 06 Oct 26 (SOLO 31).  The names of the machine-step sections that failed, from the report's own
  "FAILED STEPS : a, b" line (solo-machine.ps1), or '' when there is no such line.  The dialog used
  to say "startup task, firewall and ssh" for any failure, including one check failing while all
  three had worked. }
function MachineFailedSteps: String;
var
  Text: AnsiString;
  S: String;
  P, E: Integer;
begin
  Result := '';
  if (LastMachineReport = '') or not LoadStringFromFile(LastMachineReport, Text) then
    Exit;
  S := String(Text);
  P := Pos('FAILED STEPS : ', S);
  if P = 0 then
    Exit;
  S := Copy(S, P + Length('FAILED STEPS : '), Length(S));
  E := Pos(#13, S);
  if E = 0 then
    E := Pos(#10, S);
  if E > 0 then
    S := Copy(S, 1, E - 1);
  Result := Trim(S);
end;

{ 19 Nov 26 - Linux Solo S.274 (e93b946).  The report's "SCHEDULED JOBS : ..." line (solo-machine.ps1 Restore-JobTasks, written
  only when kept job definitions were there), or ''.  Read right after the Install or Upgrade step, before another machine step
  replaces the report, and put on the finish page (JobsNote): a job that lost its task is not a failed step, so it was only in the log. }
function MachineJobsLine: String;
var
  Text: AnsiString;
  S: String;
  P, E: Integer;
begin
  Result := '';
  if (LastMachineReport = '') or not LoadStringFromFile(LastMachineReport, Text) then
    Exit;
  S := String(Text);
  P := Pos('SCHEDULED JOBS : ', S);
  if P = 0 then
    Exit;
  S := Copy(S, P + Length('SCHEDULED JOBS : '), Length(S));
  E := Pos(#13, S);
  if E = 0 then
    E := Pos(#10, S);
  if E > 0 then
    S := Copy(S, 1, E - 1);
  Result := Trim(S);
end;

{ 20 Nov 26 - RELEASE_1.1 367.  The text after Tag on its line in the report at Path (solo-setup.ps1 writes "ACCOUNT SWITCHES : ..."
  only on a reload), or ''. }
function ReportLineAfter(const Path, Tag: String): String;
var
  Text: AnsiString;
  S: String;
  P, E: Integer;
begin
  Result := '';
  if not LoadStringFromFile(Path, Text) then
    Exit;
  S := String(Text);
  P := Pos(Tag, S);
  if P = 0 then
    Exit;
  S := Copy(S, P + Length(Tag), Length(S));
  E := Pos(#13, S);
  if E = 0 then
    E := Pos(#10, S);
  if E > 0 then
    S := Copy(S, 1, E - 1);
  Result := Trim(S);
end;

{ 30 Nov 26 - SOLO 93 (owner: "Yes, fix the installer").  WINDOWS' PROMPT FOR THE MACHINE STEP MUST COME TO THE FRONT.  On the dev host
  the install's and then the uninstall's runas request each waited two minutes unseen and ended 1223 ("No UAC prompt appeared", owner):
  Windows shows the consent prompt at once only for the program in the foreground, and only flashes the taskbar for one behind another
  window - the owner was at another window while Setup worked.  So Setup's own window (the wizard, or the uninstall window) is brought to
  the foreground just before the request.  Windows lets a process take the foreground only while it shares input with the one that has it,
  hence AttachThreadInput for that moment.  No question or step is added; when the window is already in front this changes nothing. }
function GetForegroundWindow: HWND;
  external 'GetForegroundWindow@user32.dll stdcall';
function GetWindowThreadProcessId(hWnd: HWND; var lpdwProcessId: DWORD): DWORD;
  external 'GetWindowThreadProcessId@user32.dll stdcall';
function GetCurrentThreadId: DWORD;
  external 'GetCurrentThreadId@kernel32.dll stdcall';
function AttachThreadInput(idAttach, idAttachTo: DWORD; fAttach: BOOL): BOOL;
  external 'AttachThreadInput@user32.dll stdcall';
function SetForegroundWindow(hWnd: HWND): BOOL;
  external 'SetForegroundWindow@user32.dll stdcall';
function BringWindowToTop(hWnd: HWND): BOOL;
  external 'BringWindowToTop@user32.dll stdcall';

procedure SetupWindowToFront;
var
  Own, Fg: HWND;
  Pid, FgThread, MyThread: DWORD;
  Attached: Boolean;
begin
  if IsUninstaller then
    Own := UninstallProgressForm.Handle
  else
    Own := WizardForm.Handle;
  Fg := GetForegroundWindow;
  if (Own = 0) or (Fg = Own) then
  begin
    Log('SD Core Solo: Setup''s window is already in front for Windows'' prompt');
    Exit;
  end;
  MyThread := GetCurrentThreadId;
  FgThread := 0;
  if Fg <> 0 then
    FgThread := GetWindowThreadProcessId(Fg, Pid);
  Attached := False;
  if (FgThread <> 0) and (FgThread <> MyThread) then
    if AttachThreadInput(MyThread, FgThread, True) then
      Attached := True;
  BringWindowToTop(Own);
  SetForegroundWindow(Own);
  if Attached then
    AttachThreadInput(MyThread, FgThread, False);
  if GetForegroundWindow = Own then
    Log('SD Core Solo: Setup''s window brought to the front for Windows'' prompt')
  else
    Log('SD Core Solo: Setup''s window could NOT be brought to the front; Windows may only flash its prompt in the taskbar');
end;

function RunMachineStep(Action, Extra: String): Integer;
var
  Params, ResultPath: String;
  Code: Integer;
begin
  ResultPath := ExpandConstant('{tmp}\solo-machine.txt');
  LastMachineReport := ResultPath;
  DeleteFile(ResultPath);
  Params := '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}') +
            '\solo-machine.ps1" -Action ' + Action + ' -ForUser "' + ForUser +
            '" -AppDir "' + ExpandConstant('{app}') + '" -Result "' + ResultPath + '"' + Extra;
  Log('SD Core Solo: runas ' + PowerShellExe + ' ' + Params);
  SetupWindowToFront;     { SOLO 93 }
  if not ShellExec('runas', PowerShellExe, Params, '', SW_HIDE, ewWaitUntilTerminated, Code) then
  begin
    if Code = 1223 then
      Log('SD Core Solo: the elevated step did not start, code 1223 (Windows'' prompt was declined or not answered in time)')
    else
      Log('SD Core Solo: the elevated step did not start, code ' + IntToStr(Code));
    Result := -1;
  end
  else
    Result := Code;
  AppendSummary('solo-machine ' + Action + ' (exit ' + IntToStr(Result) + ')', ResultPath);
end;

{ 03 Dec 26 - RELEASE_1.1 445: a noted network-type list for the summary; '' is every type. }
function DefaultProfiles(const P: String): String;
begin
  if P = '' then
    Result := 'every type'
  else
    Result := P;
end;

function YesNo(B: Boolean): String;
begin
  if B then
    Result := 'yes'
  else
    Result := 'no';
end;

{ 06 Oct 26 - SOLO 36: what the installer decided, before any step runs, in
  install-summary.log.  Never a password.  The one fact an administrator may
  not have meant - no global password, so not managed - is said in words. }
procedure AppendChoices;
var
  S: String;
begin
  S := '=== installer choices ' + GetDateTimeString('yyyy-mm-dd hh:nn:ss', '-', ':') + #13#10 +
       'new tree       : ' + YesNo(DataTreeWasAbsent) + #13#10 +
       'control file   : ' + YesNo(UseControl) + #13#10 +
       'managed        : ' + YesNo(Managed);
  if not DataTreeWasAbsent then
    S := S + ' (read from the tree; an upgrade never adds, changes or removes the global password)'
  else if Managed then
    S := S + ' (a global password was given)'
  else
    S := S + ' (no global password: this computer is NOT managed by an SD Core server)';
  S := S + #13#10;
  { 17 Nov 26 - P-3890: the same sentence the finish page adds, so an unattended install records it too. }
  if ManagedClosedNote <> '' then
  begin
    S := S + 'WARNING        : ' + ManagedClosedNote + #13#10;
    Log('SD Core Solo: ' + ManagedClosedNote);
  end;
  { SOLO 37: what happened to kept data - the answer, and where the old folder is. }
  if KeptFolder <> '' then
  begin
    if ReloadChosen then
    begin
      S := S + 'saved data     : RELOAD - the kept data and sd.conf go into the new tree; the old folder is ' + KeptFolder + #13#10;
      { 16 Nov 26 - SOLO 72: SD Core's and Linux Solo's wording. }
      if KeptPasswordsUsed then
        S := S + 'passwords      : kept from the previous install - not changed' + #13#10
      else if KeptPwFound then
        S := S + 'passwords      : given by the control file; they replace the kept ones' + #13#10
      else
        S := S + 'passwords      : none were kept; this install set new ones' + #13#10;
    end
    else
      S := S + 'saved data     : START CLEAN - the kept data was moved to ' + KeptFolder + ', not reloaded' + #13#10;
  end;
  { 21 Nov 26 - SOLO 85: the doors the uninstall noted, taken as the answers. }
  if KeptDoorsUsed then
    S := S + 'doors kept     : api ' + KeptApi + ', ssh ' + KeptSsh + ' (noted by the uninstall; not asked)' + #13#10 +
             'network types  : api ' + DefaultProfiles(KeptApiProfiles) + ', ssh ' + DefaultProfiles(KeptSshProfiles) + '   (RELEASE_1.1 445: as noted)' + #13#10;
  if SoloWasInstalled then
    S := S + 'api and ssh    : not asked on an upgrade; the install keeps what it has' + #13#10
  else
    S := S + 'api            : ' + YesNo(ApiWanted) + '   reachable from other computers: ' + YesNo(ApiNetworkWanted) + #13#10 +
             'ssh            : ' + YesNo(SshWanted) + '   reachable from other computers: ' + YesNo(SshOpenWanted) +
             '   OpenSSH package to install: ' + YesNo(SshWanted and not SshServerWasFound) + #13#10;
  { 20 Oct 26 - RELEASE_1.1 165: the answer, so install-summary.log says what was asked for (none leaves both switches as they are:
    off on a new account, unchanged on an upgrade). }
  S := S + 'shell and OS   : ' + OsAccessWord + '   (none leaves both as they are)' + #13#10;
  { 12 Nov 26 - SOLO 56 group 6: the start question's answer (blank on an upgrade, which keeps the site's start). }
  if StartWord = '' then
    S := S + 'sessions start : not asked on an upgrade; the install keeps what it has' + #13#10
  else
    S := S + 'sessions start : ' + StartWord + '   (menu is the home screen)' + #13#10;
  { 16 Nov 26 - SOLO 54: the PDF reader allowed now, or why none. }
  if ViewerWord <> '' then
    S := S + 'pdf reader     : ' + ViewerWord + ' (set.viewer add pdf ' + ViewerWord + ')' + #13#10
  else if ViewerAllowedAlready then
    S := S + 'pdf reader     : not asked; a reader is already allowed' + #13#10
  else if ViewerFound = '' then
    S := S + 'pdf reader     : not asked; no known reader is in App Paths' + #13#10
  else
    S := S + 'pdf reader     : none allowed' + #13#10;
  SaveStringToFile(ExpandConstant('{app}\install-summary.log'), S + #13#10, True);
  Log('SD Core Solo: ' + S);
end;

{ 9 Nov 26 - RELEASE_1.1 197, from Core 25b7df77 (Linux 843344ba, S.87 batch 15).
  PARAMETERS SD NO LONGER HAS ARE TAKEN OUT OF A KEPT sd.conf.  config.c refuses an
  unrecognised parameter and SD then does not start, and sd.conf is onlyifdoesntexist,
  so an upgrade keeps a file written while a parameter existed.  Only a line that
  BEGINS with the exact name and an equals sign is removed.  test-retiredconf-units
  holds the list to config.c, and to solo-setup.ps1's copy for a reloaded sd.conf.
  Run at ssInstall, before anything can start SD. }
function RetiredConfNames: String;
begin
  Result := 'INVCASE CODEPAGE EXCLREM RINGWAIT TXCHAR APILOGIN CREATUSR JNLDIR JNLMODE GDI FIXUSERS PORTMAP FILERULE';
end;

function IsRetiredConfLine(L: String): Boolean;
var
  Eq: Integer;
  K: String;
begin
  Result := False;
  Eq := Pos('=', L);
  if Eq < 2 then
    Exit;
  K := Copy(L, 1, Eq - 1);
  if Pos(' ', K) > 0 then
    Exit;
  Result := Pos(' ' + K + ' ', ' ' + RetiredConfNames + ' ') > 0;
end;

procedure RemoveRetiredConf;
var
  Lines, Kept: TArrayOfString;
  I, N: Integer;
  Conf, Removed: String;
begin
  Conf := ExpandConstant('{app}\sd.conf');
  if not LoadStringsFromFile(Conf, Lines) then
    Exit;
  SetArrayLength(Kept, GetArrayLength(Lines));
  N := 0;
  Removed := '';
  for I := 0 to GetArrayLength(Lines) - 1 do
  begin
    if IsRetiredConfLine(Lines[I]) then
      Removed := Removed + ' ' + Copy(Lines[I], 1, Pos('=', Lines[I]) - 1)
    else
    begin
      Kept[N] := Lines[I];
      N := N + 1;
    end;
  end;
  if Removed = '' then
    Exit;
  SetArrayLength(Kept, N);
  if SaveStringsToFile(Conf, Kept, False) then
    Log('RetiredConf: removed from sd.conf:' + Removed)
  else
    Log('RetiredConf: COULD NOT rewrite sd.conf, which still names:' + Removed);
end;

{ 21 Nov 26 - UpgradeScreenTheme (17 Nov, P-4944, Linux Solo S.117: a kept sd.conf with no SCREENTHEME line got paper after its [sd]
  line) IS REMOVED.  The owner, chat 21 Nov 2026, on the same one-time change in SD Core: "Each user can change their theme, I would
  think they would get their existing theme back."  A kept sd.conf is left exactly as it is, with or without a SCREENTHEME line; the
  delivered paper is the shipped sd.conf's, written only on a NEW tree.  solo-setup.ps1 no longer adds it to a reloaded sd.conf either. }

procedure CurStepChanged(CurStep: TSetupStep);
var
  Params, ReportPath, Extra, Failed: String;
  Code: Integer;
begin
  { 9 Nov 26 - RELEASE_1.1 197: see RemoveRetiredConf. }
  if CurStep = ssInstall then
  begin
    RemoveRetiredConf;
  end;

  if CurStep <> ssPostInstall then
    Exit;
  Failed := '';
  AppendChoices;

  { 0. Python, per-user, unelevated (ruling 17).  InstallLauncherAllUsers=0, or
    the launcher alone would want elevation.  PrependPath=1: the helper finds
    python3.dll by PATH (SOLO 14).  Judged by the exit code AND by a Python
    3.13+ being registered afterwards.
    27 Sep 26 - RULING 24: "always install python in both modes" - no box, and
    on upgrades too: whenever no Python 3.13+ is registered (PythonExeOffered;
    the .exe is always beside the installer, ruling 23).  A usable Python
    already registered is left alone. }
  if PythonExeOffered then
  begin
    ReportPath := ExpandConstant('{app}\python-install.log');
    Params := '/quiet InstallAllUsers=0 InstallLauncherAllUsers=0 PrependPath=1 ' +
              'Include_test=0 /log "' + ReportPath + '"';
    Log('SD Core Solo: ' + PythonExePath + ' ' + Params);
    if not Exec(PythonExePath, Params, '', SW_HIDE, ewWaitUntilTerminated, Code) then
      Code := -1;
    SaveStringToFile(ExpandConstant('{tmp}\python.txt'),
      'installer : ' + PythonExePath + #13#10 +
      'arguments : ' + Params + #13#10 +
      'exit      : ' + IntToStr(Code) + #13#10 +
      'registered afterwards (HKCU PythonCore 3.13+): ' + IntToStr(Ord(PythonInHive(HKCU))) + #13#10 +
      'its own log: ' + ReportPath + #13#10, False);
    AppendSummary('python (exit ' + IntToStr(Code) + ')', ExpandConstant('{tmp}\python.txt'));
    if (Code <> 0) or not PythonInHive(HKCU) then
      Failed := Failed + '  Python' + #13#10;
  end;

  { 1. The account and, on a new tree, the passwords - unelevated. }
  ReportPath := ExpandConstant('{tmp}\solo-setup.txt');
  Params := '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}') +
            '\solo-setup.ps1" -AppDir "' + ExpandConstant('{app}') + '" -User "' +
            GetUserNameString + '" -Report "' + ReportPath + '"';
  { 13 Nov 26 - RELEASE_1.1 252 (P-25): the installer's own folder, for the changes document and the pdf folder a release package
    keeps beside it (Linux Solo S.216).  AddBackslash + '.' so that a root folder (E:\, a USB stick) cannot end in the backslash
    that would escape the closing quote. }
  Params := Params + ' -SourceDir "' + AddBackslash(ExpandConstant('{src}')) + '."';
  { 20 Oct 26 - RELEASE_1.1 165: the shell and OS access answer, for a new tree and an upgrade alike (solo-setup.ps1 turns on what it
    names with SET.OS.ACCESS and reads the state back; none turns on nothing). }
  SetEnvironmentVariable('SD_SOLO_OS_ACCESS', OsAccessWord);
  { 12 Nov 26 - SOLO 56 group 6: the start question's answer, '' on an upgrade (solo-setup.ps1 refuses a start word on one). }
  SetEnvironmentVariable('SD_SOLO_START', StartWord);
  { 16 Nov 26 - SOLO 54: the PDF reader to allow, new tree and upgrade alike ('' allows nothing). }
  SetEnvironmentVariable('SD_SOLO_VIEWER', ViewerWord);
  if DataTreeWasAbsent then
  begin
    { SOLO 37: reload the kept data (moved aside by PrepareToInstall) into this new tree. }
    if ReloadChosen and (KeptFolder <> '') then
      Params := Params + ' -ReloadFrom "' + KeptFolder + '"';
    { 16 Nov 26 - SOLO 72: a reload that keeps the passwords gives solo-setup.ps1 none; it copies the kept $cred back. }
    if not KeptPasswordsUsed then
    begin
      Params := Params + ' -Passwords';
      SetEnvironmentVariable('SD_SOLO_ADMIN_PW', AdminPage.Values[0]);
      if Managed then
      begin
        Params := Params + ' -Global';
        SetEnvironmentVariable('SD_SOLO_GLOBAL_PW', GlobalPage.Values[0]);
      end;
      { 18 Nov 26 - P-4266: the /ACCOUNTPASSWORDFILE password when one was given (the account page was not shown). }
      if CmdAccountPw <> '' then
        SetEnvironmentVariable('SD_SOLO_ACCOUNT_PW', CmdAccountPw)
      else
        SetEnvironmentVariable('SD_SOLO_ACCOUNT_PW', AccountPage.Values[0]);
    end;
    { 28 Sep 26 - ruling 34: the control file's deny-verbs, on a new tree only
      (an existing tree keeps its list; the server changes it with DENY.VERBS). }
    if UseControl and (CfDeny <> '') then
      SetEnvironmentVariable('SD_SOLO_DENY_VERBS', CfDeny);
    { 17 Nov 26 - P-7371: the control file's ssh public key, on a new tree.  Its ssh is on: a key with ssh=off, or one that cannot
      be read, never gets this far (18 Nov 26, P-8156: InitializeSetup refuses the install, as Linux Solo). }
    if UseControl and (CfSshKey <> '') then
      SetEnvironmentVariable('SD_SOLO_SSH_KEY_FILE', CfSshKey);
  end
  else
    { A data tree already existed: its one account's live VOC predates
      whatever NEWVOC this release ships (upgrade, or a kept tree reinstalled
      over, or a tree moved from another Windows user - all three leave an
      account whose VOC was never rebuilt from the new templates). }
    Params := Params + ' -Upgrade';
  if not Exec(PowerShellExe, Params, ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, Code) then
    Code := -1;
  SetEnvironmentVariable('SD_SOLO_ADMIN_PW', '');
  SetEnvironmentVariable('SD_SOLO_GLOBAL_PW', '');
  SetEnvironmentVariable('SD_SOLO_ACCOUNT_PW', '');
  SetEnvironmentVariable('SD_SOLO_DENY_VERBS', '');
  SetEnvironmentVariable('SD_SOLO_SSH_KEY_FILE', '');
  SetEnvironmentVariable('SD_SOLO_OS_ACCESS', '');
  SetEnvironmentVariable('SD_SOLO_START', '');
  SetEnvironmentVariable('SD_SOLO_VIEWER', '');
  AppendSummary('solo-setup (exit ' + IntToStr(Code) + ')', ReportPath);
  { 20 Nov 26 - RELEASE_1.1 367: a reload's carried switches, for the finish page. }
  SwitchesNote := ReportLineAfter(ReportPath, 'ACCOUNT SWITCHES : ');
  if SwitchesNote <> '' then
    Log('SD Core Solo: account switches: ' + SwitchesNote);
  if Code <> 0 then
    Failed := Failed + '  account and passwords' + #13#10;

  { 2. PATH - always, both modes (ruling 24). }
  AddToUserPath(ExpandConstant('{app}\usr\bin'));

  { 3. The one elevated step. }
  if SoloWasInstalled then
  begin
    { 06 Oct 26 - SOLO 36: an upgrade asks nothing and keeps the API and ssh as they are.  It used to
      pass -Managed so that solo-machine.ps1 opened Solo's ssh port for a managed computer with no rule
      for it; that fallback is gone (a managed computer's user may have chosen otherwise). }
    Code := RunMachineStep('Upgrade', '');
  end
  else
  begin
    { 06 Oct 26 - SOLO 36: each choice is its box, or the control file's answer; nothing is forced. }
    Extra := '';
    if ApiWanted then
      Extra := Extra + ' -Api';
    if ApiNetworkWanted then
      Extra := Extra + ' -ApiNetwork';
    { 03 Dec 26 - RELEASE_1.1 445: the reload of an open API the administrator had narrowed keeps it narrowed (a control file's api=
      wins, and is every type). }
    if KeptDoorsUsed and (not ApiAnswered) and ApiNetworkWanted and (KeptApiProfiles <> '') then
      Extra := Extra + ' -ApiProfiles ' + KeptApiProfiles;
    { 03 Dec 26 - RELEASE_1.1 447, as Linux's "ufw: narrowed": the reload of an open API keeps the administrator's narrowing by
      address too (the rule itself stays at Keep, SOLO 96, so its addresses are read from it). }
    if KeptDoorsUsed and (not ApiAnswered) and ApiNetworkWanted then
      Extra := Extra + ' -KeepApiAddresses';
    { Solo's ssh is its OWN sshd on port 4251 (SOLO 28), set up only when it is wanted (SOLO 36), from an
      OpenSSH server already installed or from the MSI beside the installer.  Its firewall rule
      (solo-ssh-firewall.ps1) is open to other computers or this-computer-only - the same shape as the
      API's.  "leave" means no Solo sshd and no package.  18 Nov 26 - SOLO 78: the same -SshScope is
      also sshd's listen address (open 0.0.0.0, restrict 127.0.0.1; solo-machine.ps1), the rule the
      second wall. }
    if SshWanted then
    begin
      if not SshServerWasFound then
        Extra := Extra + ' -SshMsi "' + SshMsiPath + '"';
      if SshOpenWanted then
        Extra := Extra + ' -SshScope open'
      else
        Extra := Extra + ' -SshScope restrict';
      { 03 Dec 26 - RELEASE_1.1 445: as the API's, for an open ssh the administrator had narrowed. }
      if KeptDoorsUsed and (not SshAnswered) and SshOpenWanted and (KeptSshProfiles <> '') then
        Extra := Extra + ' -SshProfiles ' + KeptSshProfiles;
      { 03 Dec 26 - RELEASE_1.1 447: and its address narrowing, as the API's. }
      if KeptDoorsUsed and (not SshAnswered) and SshOpenWanted then
        Extra := Extra + ' -KeepSshAddresses';
      Extra := Extra + ' -SshIntoSd';
    end
    else
      Extra := Extra + ' -SshScope leave';
    { 03 Dec 26 - RELEASE_1.1 432: kept data found and "start clean" chosen - the kept ssh host key goes and a new one is made. }
    if KeptWasFound and (ReloadPage.SelectedValueIndex = 1) then
      Extra := Extra + ' -NewHostKey';
    Code := RunMachineStep('Install', Extra);
  end;
  { 19 Nov 26 - S.274: the kept jobs' result, for the finish page (MachineJobsLine). }
  JobsNote := MachineJobsLine;
  if JobsNote <> '' then
    Log('SD Core Solo: scheduled jobs: ' + JobsNote);
  { 06 Oct 26 (SOLO 31): name only the sections that failed.  Exit 2 is the script REFUSING (nothing
    changed) and -1 is it not starting: those are "not run".  Any other failure with no names in the
    report keeps the old three-step wording rather than saying nothing. }
  if (Code = -1) or (Code = 2) then
    Failed := Failed + '  startup task, firewall and ssh (not run)' + #13#10
  else if Code <> 0 then
  begin
    if MachineFailedSteps <> '' then
      Failed := Failed + '  ' + MachineFailedSteps + #13#10
    else
      Failed := Failed + '  startup task, firewall and ssh' + #13#10;
  end;

  StepsNotCompleted := Failed;
  if Failed <> '' then
  begin
    Log('SD Core Solo: steps not completed: ' + Failed);
    MsgBox('These steps did not complete:' + #13#10 + Failed + #13#10 +
           'Details: ' + ExpandConstant('{app}\install-summary.log'), mbError, MB_OK);
  end;
end;

function InitializeUninstall: Boolean;
begin
  UseWindowsPowerShellModules;
  Result := True;
end;

{ 06 Oct 26 - SOLO 37 (owner: uninstall asks about keeping the data AND the
  configuration, and removal and reinstall work the same on both ports - SD Core
  for Linux Solo's way).  PROJECT_STATUS 5.9.1's rule, built here for the first
  time: the default keeps the user's data, the question names what Delete
  destroys and where, and a SILENT uninstall never deletes it.  KEEP leaves the
  account's files and sd.conf in place and removes everything else - the
  passwords, the audit trail, the deny list, GLOBAL.BP.OUT, the TLS key, the ssh
  pieces - with a stamp (.sdcore-kept) so a new install can tell kept data from
  any other folder.  DELETE removes the whole folder.  Keep and Delete are command
  links, Keep first so it is the focused one (the multi-user sd.iss KeepOrDelete
  measured that Escape does nothing and that the order is forced by focus
  following Labels[0]).  It returns "the user chose Delete". }
function KeepOrDelete(const Instruction, Text: String): Boolean;
var
  Labels: TArrayOfString;
begin
  SetArrayLength(Labels, 2);
  Labels[0] := 'Keep';
  Labels[1] := 'Delete';
  Result := TaskDialogMsgBox(Instruction, Text, mbConfirmation, MB_YESNO, Labels, 0) = IDNO;
end;

{ Everything inside Root except the uninstaller's own files (unins*, which Setup
  removes after this returns) and the names in KeepDirs and KeepFiles (each is
  '|name|name|', lower case).  A reparse point (a junction, a symbolic link) is
  never followed and never deleted: it makes the result False.
  16 Nov 26 - SOLO 72: '|audit.*|' in KeepFiles keeps every file whose name begins audit. (the rotated trail), and a reparse
  point is never KEPT either, whatever its name: only a real folder or file is kept data (Linux Solo's keep_prune). }
function RemoveFolderContents(const Root, KeepDirs, KeepFiles: String): Boolean;
var
  FR: TFindRec;
  Full, Tag: String;
  IsDirectory, Keep: Boolean;
begin
  Result := True;
  if FindFirst(AddBackslash(Root) + '*', FR) then
  begin
    try
      repeat
        if (FR.Name <> '.') and (FR.Name <> '..') then
        begin
          Full := AddBackslash(Root) + FR.Name;
          IsDirectory := (FR.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0;
          Tag := '|' + Lowercase(FR.Name) + '|';
          if IsDirectory then
            Keep := Pos(Tag, KeepDirs) > 0
          else
            Keep := (Pos(Tag, KeepFiles) > 0) or (CompareText(Copy(FR.Name, 1, 5), 'unins') = 0) or
                    ((Pos('|audit.*|', KeepFiles) > 0) and (CompareText(Copy(FR.Name, 1, 6), 'audit.') = 0));
          if (FR.Attributes and $400) <> 0 then
            Keep := False;
          if not Keep then
          begin
            if (FR.Attributes and $400) <> 0 then
              Result := False
            else if IsDirectory then
            begin
              if not DelTree(Full, True, True, True) then
                Result := False;
            end
            else if not DeleteFile(Full) then
              Result := False;
          end;
        end;
      until not FindNext(FR);
    finally
      FindClose(FR);
    end;
  end;
end;

{ KEEP: the account's files and sd.conf stay; everything else goes; the stamp is
  written last, and only when there is an account to keep.
  16 Nov 26 - SOLO 72 (Linux Solo 6d53db4, S.234 N9; the owner, 14 Nov 2026: "N9 same as core"): what SD Core keeps with its
  accounts stays too, each in Solo's own place - the API's TLS identity (sd-tls) and the user's ssh keys (ssh) beside the
  account; in sdsys the passwords ($cred), the AI settings (ai), the SDNet logins (netlogins), the administrator's VOC
  changes (newvoc.mods) and the saved VOC records (voc_removed.saved), the audit trail with its rotated copies, and where
  sessions start (start.default).  The rest of sdsys - the system files, the deny list, GLOBAL.BP.OUT - goes with the
  installation.  The ssh host key is kept by the machine step (solo-sshd.ps1 -KeepHostKey), in its admin-only folder.
  16 Nov 26 - from Linux Solo 2d3db81 (S.247): the scheduled jobs' definitions ($jobs) are kept too.  Their tasks were removed by the
  machine step (solo-machine.ps1 Remove-AllJobTasks); a reinstall that reloads the kept data gives them back (Restore-JobTasks).
  20 Nov 26 - RELEASE_1.1 367 (Linux Solo b5219e1, S.278; the owner, chat 20 Nov, asked whether Keep should restore what the
  administrator had turned on: "yes"): the account register (accounts) too.  A reload reads only the administrator's switches
  back from it (solo-setup.ps1 REGISTER-CARRY), never the whole record.
  21 Nov 26 - SOLO 87 (outcome audit P4/P5 S5, S14, S20; Linux Solo S.287; R3 "settings do not change after delete and install if the
  user chooses keep data"): three more, as Linux Solo keeps them - the deny list (solo.policy), which a managed computer's
  administrator set and which a reinstall without --deny-verbs would otherwise leave EMPTY (a loosening), the PDF reader allow-list
  (viewers), and the documentation PDFs (pdf).  A reload puts them back (solo-setup.ps1 RELOAD-KEPT: the deny list only when this
  install is given none, the PDFs added beside the release's own and never over them).  GLOBAL.BP.OUT still goes (the dialog says so). }
function KeepDataPass(const Root: String): Boolean;
begin
  { 21 Nov 26 - SOLO 85: doors.saved, the API and ssh doors as they were (solo-machine.ps1 Remove writes it), is kept with sd.conf. }
  Result := RemoveFolderContents(Root, '|user_accounts|sdsys|sd-tls|ssh|', '|sd.conf|.sdcore-kept|doors.saved|');
  if DirExists(Root + '\user_accounts') then
    if not RemoveFolderContents(Root + '\user_accounts', '|sduser|', '|') then
      Result := False;
  if DirExists(Root + '\sdsys') then
    if not RemoveFolderContents(Root + '\sdsys', '|$cred|ai|netlogins|newvoc.mods|voc_removed.saved|$jobs|accounts|solo.policy|pdf|',
                                '|audit|audit.*|start.default|viewers|') then
      Result := False;
end;

{ A delete that fails is tried again, up to five times half a second apart: a handle held for an
  instant (the daemon's last, a scanner, the indexer) is not a file that cannot be removed.  Seen
  twice on 8 and 9 Oct 2026 (the "could not be removed" box); what held it was gone by the time
  anyone looked. }
function KeepDataOnly(const Root: String): Boolean;
var
  Tries: Integer;
begin
  { 16 Nov 26 - SOLO 72, START-SAVE (SD Core's of 14 Nov, Linux Solo S.234 N9): where sessions start is ALWAYS kept.  A tree whose
    setting was never changed has no start.default; it is written as the tree behaved - the home screen when the tree has it
    (gpl.bp.out\tool_home, the compiled program), the prompt otherwise. }
  if DirExists(Root + '\sdsys') and not FileExists(Root + '\sdsys\start.default') then
  begin
    if FileExists(Root + '\sdsys\gpl.bp.out\tool_home') then
      SaveStringToFile(Root + '\sdsys\start.default', 'menu' + #13#10, False)
    else
      SaveStringToFile(Root + '\sdsys\start.default', 'terminal' + #13#10, False);
  end;
  Result := KeepDataPass(Root);
  Tries := 1;
  while (not Result) and (Tries < 5) do
  begin
    Sleep(500);
    Result := KeepDataPass(Root);
    Tries := Tries + 1;
  end;
  if DirExists(Root + '\user_accounts\sduser') then
    SaveStringToFile(Root + '\.sdcore-kept',
      'SD Core Solo for Windows {#AppVer} - kept data' + #13#10 +
      'kept ' + GetDateTimeString('yyyy-mm-dd hh:nn:ss', '-', ':') + #13#10, False);
end;

{ 16 Nov 26 - SOLO 72: THE QUESTION IS ASKED FIRST, at usUninstall before anything is removed, because the machine step that
  runs there needs the answer: Keep keeps Solo's ssh host key (solo-machine.ps1 -KeepHostKey).  OfferDataRemoval acts on it at
  usPostUninstall, as before.  Keep is the answer until the question is answered.
  03 Dec 26 - SOLO 96: Keep also leaves Solo's firewall rules (solo-machine.ps1 Remove with -KeepHostKey), as Linux Solo; the
  dialog says so. }
procedure AskDataChoice;
var
  Root: String;
  ChoseDelete: Boolean;
begin
  Root := ExpandConstant('{app}');
  { A SILENT UNINSTALL NEVER DELETES THE USER'S DATA: there is nobody to answer, so it is Keep.  Written
    as two statements, not "UninstallSilent or not KeepOrDelete(...)": Pascal Script does not promise to
    skip the right-hand side, and a dialog in a silent uninstall is the failure this exists to prevent. }
  ChoseDelete := False;
  if not UninstallSilent then
    ChoseDelete := KeepOrDelete('Keep or delete your SD Core Solo data and configuration?',
      Root + #13#10#13#10 +
      'Keep leaves your account sduser with its data, sd.conf, your passwords, the audit trail, the TLS and ssh ' +
      'keys, the list of denied commands, the documentation PDFs and your settings. A new installation offers them back.' + #13#10#13#10 +
      'Keep also leaves the firewall rules for ports 4249 and 4251.' + #13#10#13#10 +
      'Keep removes these: the system files, GLOBAL.BP.OUT and the install logs.' + #13#10#13#10 +
      'Delete removes the whole folder, for good.');
  DataChoseDelete := ChoseDelete;
  Log('SD Core Solo: data choice: ' + YesNo(ChoseDelete) + ' to delete');
end;

procedure OfferDataRemoval;
var
  Root: String;
begin
  Root := ExpandConstant('{app}');
  if not DataChoseDelete then
  begin
    if KeepDataOnly(Root) then
    begin
      Log('SD Core Solo: the account, sd.conf and the kept settings are in ' + Root);
      if not UninstallSilent then
        MsgBox('Your account, sd.conf, passwords and settings were kept in ' + Root + '.' + #13#10#13#10 +
               'A new installation offers them back. Deleting the folder removes them for good.',
               mbInformation, MB_OK);
    end
    else
    begin
      Log('SD Core Solo: some of ' + Root + ' could not be removed; the account and sd.conf were left in place');
      { A silent uninstall has nobody to click OK, and the box held it open. }
      if not UninstallSilent then
        MsgBox('Some of ' + Root + ' could not be removed. The account and sd.conf were left in place.',
               mbError, MB_OK);
    end;
    Exit;
  end;
  { 15 Nov 26 (Linux Solo S.122, mail 2026-11-15T2050): deleted is said only when the folder is gone, as Linux's
    deletesdsolo.sh refuses to report success while the tree is still there; RemoveDir's answer was not read. }
  if RemoveFolderContents(Root, '|', '|') and (RemoveDir(Root) or not DirExists(Root)) then
  begin
    { 26 Oct 26, SOLO 37: the contents are gone and the folder was left behind empty.  RemoveDir removes a
      directory only when it is empty, so this can never delete anything that is still there. }
    MsgBox('Your SD Core Solo data and configuration were deleted from ' + Root + '.', mbInformation, MB_OK);
  end
  else
    MsgBox('Some of ' + Root + ' could not be deleted. Delete the folder yourself.', mbError, MB_OK);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Code: Integer;
  Extra: String;
begin
  { After Setup has removed what it installed, so what is left is the data. }
  if CurUninstallStep = usPostUninstall then
    OfferDataRemoval;
  if CurUninstallStep = usUninstall then
  begin
    { 16 Nov 26 - SOLO 72: asked before anything is removed; Keep keeps the ssh host key. }
    AskDataChoice;
    Extra := '';
    if not DataChoseDelete then
      Extra := ' -KeepHostKey';
    Exec(ExpandConstant('{app}\usr\bin\sd-solo.exe'), '-stop', ExpandConstant('{app}\usr\bin'),
         SW_HIDE, ewWaitUntilTerminated, Code);
    Log('SD Core Solo: sd -stop, exit ' + IntToStr(Code));
    CloseLeftoverSdWindows(ExpandConstant('{app}\usr\bin'));
    if RunMachineStep('Remove', Extra) <> 0 then
      MsgBox('The startup task, firewall rule or ssh setting could not be removed.' + #13#10 +
             'Details: ' + ExpandConstant('{app}\install-summary.log'), mbError, MB_OK);
    RemoveFromUserPath(ExpandConstant('{app}\usr\bin'));
  end;
end;
