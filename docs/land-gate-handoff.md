# Adopting the landing gate

Four files, one command, four steps. The gate is in front of the push path every lane already uses; it does not change how a lane lands, and it holds no credential.

| file | what it is |
| --- | --- |
| `scripts/land.py` | the gate: reads the guards' names, runs them in a chosen environment, refuses, then pushes |
| `scripts/land.json` | the lane's settings: gate command, skip file, push command, push environment, browser guards, hidden binaries |
| `scripts/land_skip.json` | the deferrals, by exact guard name, each with the reason it cannot pass before a commit or a deploy |
| `scripts/land_selftest.py` | the proof, in four steps |

## The four steps

1. `python3 scripts/land.py --dry-run "probe" README.md` - it prints which environment it ran in and then either passes or names the guards that failed.
2. Plant a failing test, run the same command, require exit 1 and `REFUSED: 1 guard(s) failed: the test suite` - the name, not a word from the middle of the sentence.
3. Plant a guard that prints `cannot decide - ...` and exits 3, run the same command, require exit 1 and a refusal that names that guard. **Cannot-decide is a refusal at a landing gate.** A guard that could not run has not passed, and a lane that wants to land anyway declares it by name in `scripts/land_skip.json` with a reason.
4. `python3 scripts/land_selftest.py --full` - it plants both faults and the browser one itself, removes them in a finally, and exits 0 only when every fault was caught.

A lane that runs steps 1 to 3 has proved that a failing test refuses and that the browser half is exercised. Step 4 is the one that proves the property most lanes need most: a guard the lane cannot run locally must stop the landing unless it is declared.

## The skip file is the mechanism, not a formality

`scripts/land_skip.json` holds guards that genuinely cannot pass before a commit or a deploy exists - a guard that reads the git index, one that plants faults in the working tree, one that compares the served site with the checkout. That is the whole list.

A skip file holding anything else is a list of things the lane has decided not to check. Every entry needs the reason and the route that does run it, and an entry naming a guard that is not in the tree fails the gate, so the file cannot outlive what it excuses.

## A lane that already has its own gate

Apply the same rule to its own code rather than adopting this one on top of it: a gate that treats a non-zero exit from a guard it could not name as a pass is the fault this file exists to prevent, and it does not matter which script contains it.
