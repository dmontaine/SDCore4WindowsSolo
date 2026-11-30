"""test-cyclesummary-units.py - cycle.ps1 must not call a cycle complete over a failed installer step.

    python test-cyclesummary-units.py

Exit 0 all checks passed, 1 a check failed, 2 the guard could not run.  No install, no VM, no elevation.

WHY IT EXISTS (SOLO 93, 30 Nov 2026).  The 02:02 cycle on ACEVM ended "CYCLE COMPLETE" while install-summary.log
held "=== solo-machine Install (exit -1)": sd-solo.iss RunMachineStep returns -1 when the elevated step did not
start, and cycle.ps1's failure filter took only exits 1-9.

WHAT IT CHECKS, read from cycle.ps1 itself, never from a copy: the -match patterns of the Where-Object filter that
fills $stepFails.  Each sample line below must be flagged (FAIL lines) or left alone (PASS lines), the way PowerShell's
-match would (case-insensitive).

THE NULL CASE IS REFUSED: a cycle.ps1 with no such filter, or a filter with no patterns, is exit 2.  MUTANTS (the
old 1-9 filter; the FAIL-line pattern dropped; a filter that flags everything) must each be caught.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CYCLE = os.path.join(HERE, 'cycle.ps1')

MUST_FLAG = [
    '=== solo-machine Install (exit -1) 2026-11-30 02:08:31',
    '=== solo-machine Install (exit 2) 2026-11-30 02:08:31',
    '=== solo-setup (exit 13) 2026-11-30 02:06:29',
    '  FAIL the host key served on port 4251 is not Solo\'s (ssh-keyscan read "")',
    'VERDICT      : FAIL - a step printed no success line',
]
MUST_PASS = [
    '=== solo-setup (exit 0) 2026-11-30 02:06:29',
    '=== solo-setup 2026-11-30T02:06:17',
    '=== installer choices 2026-11-30 02:06:17',
    '  PASS  sd -internal is closed',
    'VERDICT      : PASS - every step printed its success line',
    '  | You are welcome to modify or redistribute this software subject to certain',
]


def patterns_of(text):
    """The -match patterns inside the Where-Object block that fills $stepFails, or None."""
    m = re.search(r"\$stepFails = @\(Get-Content[^\n]*Where-Object \{(.*?)\}\)", text, re.S)
    if not m:
        return None
    return re.findall(r"-match '([^']*)'", m.group(1))


def judge(pats):
    """The list of wrong verdicts for these patterns."""
    bad = []
    rx = [re.compile(p, re.I) for p in pats]
    for line in MUST_FLAG:
        if not any(r.search(line) for r in rx):
            bad.append('NOT flagged (a failure would pass): ' + line)
    for line in MUST_PASS:
        if any(r.search(line) for r in rx):
            bad.append('flagged (a clean step would fail): ' + line)
    return bad


def main():
    print('cycle.ps1: ' + CYCLE)
    if not os.path.isfile(CYCLE):
        print('NO TREE: cycle.ps1 not found')
        return 2
    with open(CYCLE, encoding='utf-8-sig') as f:
        text = f.read()
    pats = patterns_of(text)
    if not pats:
        print('REFUSED: no $stepFails Where-Object filter with -match patterns in cycle.ps1 (the null case)')
        return 2
    print('patterns read: %d' % len(pats))
    for p in pats:
        print('  ' + p)
    print('samples: %d must be flagged, %d must not' % (len(MUST_FLAG), len(MUST_PASS)))

    bad = judge(pats)
    for b in bad:
        print('FAIL ' + b)

    mutants = {
        'the old 1-9 exit filter': [r'^=== .* \(exit [1-9]\d*\)' if 'exit' in p else p for p in pats],
        'the FAIL-line pattern dropped': [p for p in pats if 'FAIL\\s' not in p or 'VERDICT' in p],
        'a filter that flags everything': pats + ['.'],
    }
    missed = 0
    for name, mp in mutants.items():
        if mp == pats or not judge(mp):
            print('FAIL mutant not caught: ' + name)
            missed += 1
        else:
            print('ok   mutant caught: ' + name)

    if bad or missed:
        print('test-cyclesummary-units: FAILED (%d wrong verdicts, %d mutants missed)' % (len(bad), missed))
        return 1
    print('test-cyclesummary-units: all %d samples judged right, %d mutants caught' % (len(MUST_FLAG) + len(MUST_PASS), len(mutants)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
