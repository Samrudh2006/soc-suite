# How this account's scheduled workflows actually fire

**Measured 2027-01-01T15:33:33Z over the seven days from 2026-12-25T15:33:33Z.** Last re-measured: 2027-01-01. Re-measure monthly, and update both this line and `docs/schedule-reliability.json` - a number like "3.46 to 8.71 hours late" is only true of the week it was measured in.

## Why this is here

A guard whose only proof is a nightly is unproven for as long as the nightly has not run, and several of the fleet's guards are exactly that: the corpus regressions, the live-page checks, the full gate with no CI profile. The honest way to read a green badge is to know when its route last ran. So the question is measured rather than assumed, per workflow, from the Actions API: `event=schedule`, counted since the workflow file first landed inside the window, with the delay taken against the cron's own nominal minute.

## The measurement

**Thirteen routes.** A route is one workflow with a `schedule:` trigger at the moment of measurement, across the sixteen repositories this lane plumbed, whether or not it fired; `overmatch`'s `live` job shares its workflow's cron and is listed as its own row because it is its own route, and a route registered inside the window is counted from the moment it landed. Counted any other way the number changes, so the definition goes beside it.

| PhishScope gate-pack regression | `17 2 * * *` | 7 | 7 | 6.33-7.47 | 2027-01-01 | success |
| beaconhunter corpus regression | `17 3 * * *` | 7 | 7 | 6.70-8.21 | 2027-01-01 | success |
| chainfish full gate, no profile | `17 3 * * *` | 2 | 2 | 7.80-7.94 | 2027-01-01 | success |
| dangle 66-provider re-probe | `41 3 * * *` | 7 | 7 | 6.87-8.65 | 2027-01-01 | success |
| ioctrace full gate, no profile | `17 20 * * *` | 2 | 2 | 4.77-5.12 | 2027-01-01 | failure |
| keyhawk served page | `17 2 * * *` | 2 | 1 | 7.63-7.63 | 2027-01-01 | success |
| loghawk nightly dataset gate | `23 19 * * *` | 7 | 7 | 3.46-7.13 | 2027-01-01 | failure |
| loghawk dataset URLs | `17 4 * * 1` | 1 | 1 | 8.71-8.71 | 2026-12-28 | success |
| overmatch served pages | `17 2 * * *` | 7 | 1 | 7.42-7.42 | 2027-01-01 | failure |
| sakshi re-measure | `17 3 * * *` | 7 | 7 | 6.75-8.28 | 2027-01-01 | success |
| soc-suite figures | `17 1 * * *` | 7 | 6 | 5.97-7.10 | 2027-01-01 | failure |
| uptime-monitor status sweep | `*/15 * * * *` | 672 | 27 | 0.00-0.22 | 2027-01-01 | failure |
| uptime-monitor served build | `17 */6 * * *` | 5 | 2 | 0.68-1.59 | 2027-01-01 | success |

## What it says

Across every daily route that fired at all, the delay was **3.46 to 8.71 hours** past the minute its cron asked for - the same range as last month, which is the part worth noticing: the scheduler is late by the same amount, not by more. Eight of the thirteen fired on every occasion the window asked them to: PhishScope, beaconhunter, dangle, sakshi and loghawk's nightly gate on all seven, chainfish and ioctrace on the two each was due, and loghawk's weekly dataset check on its one.

**The route that changed is overmatch's served pages: it was asked seven times and fired once.** Last month it had not been due yet, so it was counted as registered and not yet asked; this month it was asked and did not answer six times out of seven. That is the failure this page exists to catch, and it is the one line in the table that should be acted on rather than read. keyhawk's served page fired once of two, soc-suite's figures six of seven, uptime-monitor's served build two of five, and the `*/15` status sweep delivered **27 of 672** requested fires - unchanged in character from last month's 28, and still about four times a day.

None of this says a guard is wrong. It says that "the nightly will catch it" is not a guarantee on this account, so a route that has to fire is worth a second trigger that does not depend on the scheduler: `workflow_call` from the push workflow, as `pages.yml` already does with `figures.yml` here, or a push trigger that waits for the deploy instead of racing it, as keyhawk's `live.yml` and uptime-monitor's `served-build.yml` now do.

## What was changed after this measurement

**overmatch's served pages** was the route this window caught: due seven times, fired once. It has a
second trigger now (overmatch `ba08168`) - `.github/workflows/live.yml` runs `check_live.py` on every
push to main and waits for the deploy rather than racing it, retrying a 3 for ten minutes and failing a
1 at once, with the schedule kept as a backstop for a deploy nobody pushed. Its first push verified on
attempt 1 of 20: *"the served pages match commit ba08168"*.

**The other two routes with misses already had the second route, and that is the difference between a
miss and a hole.** soc-suite's figures is `workflow_call`ed by `pages.yml` on every push, so its 6 of 7
on the schedule is a backstop that missed once, not a guard that did not run; uptime-monitor's
served-build has run on push as well as on its `17 */6` cron since it landed, for the same reason. The
next re-measurement should show overmatch in that group rather than this one, and if it does not, the
push trigger is the thing to look at rather than the clock.

## Re-measuring

For each repository, ask the API for the workflow's scheduled runs and compare the count with what its cron implies:

    curl -s -H "Authorization: token $TOKEN" \
      "https://api.github.com/repos/Samrudh2006/<repo>/actions/workflows/<file>/runs?event=schedule&per_page=100"

Take the delay as the gap between each run's `created_at` and the nearest earlier minute the cron names, and take the due count from the moment the workflow file landed rather than from the start of the window: a workflow registered yesterday has not missed six fires.
