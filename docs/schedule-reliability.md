# How this account's scheduled workflows actually fire

**Measured 2026-12-31T15:00:00Z over the seven days from 2026-12-24T15:00:00Z.** Last re-measured: 2026-12-31. Re-measure monthly, and update both this line and `docs/schedule-reliability.json` - a number like "3.46 to 8.71 hours late" is only true of the week it was measured in.

## Why this is here

A guard whose only proof is a nightly is unproven for as long as the nightly has not run, and several of the fleet's guards are exactly that: the corpus regressions, the live-page checks, the full gate with no CI profile. The honest way to read a green badge is to know when its route last ran. So the question is measured rather than assumed, per workflow, from the Actions API: `event=schedule`, counted since the workflow file first landed inside the window, with the delay taken against the cron's own nominal minute.

## The measurement

**Thirteen routes.** A route is one workflow with a `schedule:` trigger at the moment of measurement, across the sixteen repositories this lane plumbed, whether or not it fired; `overmatch`'s `live` job shares its workflow's cron and is listed as its own row because it is its own route, and a route registered inside the window is counted from the moment it landed. Counted any other way the number changes, so the definition goes beside it.

| route | cron | due | fired | delay (hours) | last fired | last result |
|---|---|---|---|---|---|---|
| PhishScope gate-pack regression | `17 2 * * *` | 7 | 7 | 6.33-7.47 | 2026-12-31 | success |
| beaconhunter corpus regression | `17 3 * * *` | 7 | 7 | 6.70-8.21 | 2026-12-31 | success |
| chainfish full gate, no profile | `17 3 * * *` | 1 | 1 | 7.80 | 2026-12-31 | success |
| dangle 66-provider re-probe | `41 3 * * *` | 7 | 7 | 6.87-8.65 | 2026-12-31 | success |
| ioctrace full gate, no profile | `17 20 * * *` | 1 | 1 | 4.77 | 2026-12-31 | failure |
| keyhawk served page | `17 2 * * *` | 1 | 0 | never fired | never | - |
| loghawk nightly dataset gate | `23 19 * * *` | 7 | 7 | 3.46-7.13 | 2026-12-31 | failure |
| loghawk dataset URLs | `17 4 * * 1` | 1 | 1 | 8.71 | 2026-12-28 | success |
| overmatch served pages | `17 2 * * *` | 0 | 0 | never fired | never | - |
| sakshi re-measure | `17 3 * * *` | 7 | 7 | 6.75-8.28 | 2026-12-31 | success |
| soc-suite figures | `17 1 * * *` | 7 | 6 | 5.97-7.06 | 2026-12-30 | failure |
| uptime-monitor status sweep | `*/15 * * * *` | 672 | 28 | 0.00-0.22 | 2026-12-31 | success |
| uptime-monitor served build | `17 */6 * * *` | 1 | 0 | never fired | never | - |

## What it says

Across every route that fired at all, the delay was **3.46 to 8.71 hours** past the minute its cron asked for. Eight of the thirteen fired on every occasion the window asked them to: PhishScope, beaconhunter, dangle, sakshi and loghawk's nightly gate on all seven, and chainfish, ioctrace and loghawk's weekly dataset check on the one each was due. Two routes fired nothing when they were due once: keyhawk's served page and uptime-monitor's served build. `overmatch`'s live job has not been due yet - its cron landed after the last fire - so it is counted as registered and not yet asked, not as a miss. soc-suite's figures missed one of seven, and the status sweep - a `*/15` cron - delivered **28 of 672** requested fires, which is what the page has claimed all along: a request for every fifteen minutes, in practice about four times a day.

None of this says a guard is wrong. It says that "the nightly will catch it" is not a guarantee on this account, so a route that has to fire is worth a second trigger that does not depend on the scheduler: `workflow_call` from the push workflow, as `pages.yml` already does with `figures.yml` here, or a push trigger that waits for the deploy instead of racing it, as keyhawk's `live.yml` and uptime-monitor's `served-build.yml` now do.

## Re-measuring

For each repository, ask the API for the workflow's scheduled runs and compare the count with what its cron implies:

    curl -s -H "Authorization: token $TOKEN" \
      "https://api.github.com/repos/Samrudh2006/<repo>/actions/workflows/<file>/runs?event=schedule&per_page=100"

Take the delay as the gap between each run's `created_at` and the nearest earlier minute the cron names, and take the due count from the moment the workflow file landed rather than from the start of the window: a workflow registered yesterday has not missed six fires.
