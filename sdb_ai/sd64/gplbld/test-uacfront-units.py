"""test-uacfront-units.py - Setup's window comes to the front before Windows' prompt for the machine step.

    python test-uacfront-units.py

Exit 0 all checks passed, 1 a check failed, 2 the guard could not run.  No install, no VM, no elevation.

WHY IT EXISTS (SOLO 93, 30 Nov 2026).  On the dev host the install's and the uninstall's runas requests each waited two
minutes unseen and ended 1223: Windows shows the consent prompt at once only for the program in the foreground and only
flashes the taskbar for one behind another window.  sd-solo.iss now brings its own window forward first.

THE RULES IT CHECKS, read from sd-solo.iss itself:
  1. SetupWindowToFront exists, picks UninstallProgressForm in the uninstaller and WizardForm in Setup, and calls
     SetForegroundWindow on that handle, with AttachThreadInput attached and then detached.
  2. RunMachineStep calls SetupWindowToFront BEFORE its ShellExec('runas', ...), and every runas in RunMachineStep is
     preceded by it.
  3. It logs whether the window ended up in front (the instrument shows what it did).

THE NULL CASE IS REFUSED: a file without RunMachineStep is exit 2.  MUTANTS (the call removed; the call moved after
the ShellExec; the detach removed; the uninstaller's form dropped) must each be caught.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ISS = os.path.join(HERE, 'sd-solo.iss')


def body(text, head):
    """The text of the routine whose header matches head, up to the next routine header, or None."""
    m = re.search(head, text, re.M)
    if not m:
        return None
    rest = text[m.end():]
    n = re.search(r'^(function|procedure) ', rest, re.M)
    return rest[:n.start()] if n else rest


def judge(text):
    bad = []
    front = body(text, r'^procedure SetupWindowToFront;')
    run = body(text, r'^function RunMachineStep\(')
    if front is None:
        bad.append('no procedure SetupWindowToFront')
    else:
        if 'UninstallProgressForm.Handle' not in front or 'WizardForm.Handle' not in front:
            bad.append('SetupWindowToFront does not choose the uninstall window and the wizard')
        if 'SetForegroundWindow(Own)' not in front:
            bad.append('SetupWindowToFront does not call SetForegroundWindow on its own window')
        if 'AttachThreadInput(MyThread, FgThread, True)' not in front or 'AttachThreadInput(MyThread, FgThread, False)' not in front:
            bad.append('SetupWindowToFront does not attach and then detach the input')
        if 'could NOT be brought to the front' not in front:
            bad.append('SetupWindowToFront does not log when the window stayed behind')
    if run is not None:
        runas = [m.start() for m in re.finditer(r"ShellExec\('runas'", run)]
        calls = [m.start() for m in re.finditer(r'SetupWindowToFront;', run)]
        if not runas:
            bad.append('RunMachineStep has no ShellExec runas')
        for r in runas:
            if not any(c < r for c in calls):
                bad.append('a runas in RunMachineStep is not preceded by SetupWindowToFront')
    return bad


def main():
    print('sd-solo.iss: ' + ISS)
    if not os.path.isfile(ISS):
        print('NO TREE: sd-solo.iss not found')
        return 2
    with open(ISS, encoding='utf-8-sig') as f:
        text = f.read()
    run = body(text, r'^function RunMachineStep\(')
    if run is None:
        print('REFUSED: no RunMachineStep in sd-solo.iss (the null case)')
        return 2
    print('RunMachineStep: %d lines; runas calls: %d; SetupWindowToFront calls: %d'
          % (run.count('\n'), run.count("ShellExec('runas'"), run.count('SetupWindowToFront;')))
    bad = judge(text)
    for b in bad:
        print('FAIL ' + b)

    call = '  SetupWindowToFront;     { SOLO 93 }\n'
    mutants = {
        'the call removed': text.replace(call, '', 1),
        'the call moved after the ShellExec': text.replace(call, '', 1).replace(
            '    Result := -1;\n  end\n  else\n    Result := Code;', '    Result := -1;\n  end\n  else\n    Result := Code;\n' + call, 1),
        'the detach removed': text.replace('    AttachThreadInput(MyThread, FgThread, False);\n', '', 1),
        "the uninstaller's form dropped": text.replace('UninstallProgressForm.Handle', 'WizardForm.Handle', 1),
    }
    missed = 0
    for name, mt in mutants.items():
        if mt == text or not judge(mt):
            print('FAIL mutant not caught: ' + name)
            missed += 1
        else:
            print('ok   mutant caught: ' + name)
    if bad or missed:
        print('test-uacfront-units: FAILED (%d checks failed, %d mutants missed)' % (len(bad), missed))
        return 1
    print('test-uacfront-units: all checks passed, %d mutants caught' % len(mutants))
    return 0


if __name__ == '__main__':
    sys.exit(main())
