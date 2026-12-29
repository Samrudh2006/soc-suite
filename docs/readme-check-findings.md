# What the README row check said, before it was tuned

The first run of `scripts/check_readme_row_numbers.py` on this README reported 37 problems across
20 rows and 121 checked numbers. This file records every one of them and which kind it is,
written before any tuning, because a check about to be made quieter is the moment to read what
it was saying. Twelve of the 37 are real drift in sections this repository quotes.

## Real drift: the named file does not carry the number (12)

| Row | Number | Named source | What it is |
| --- | --- | --- | --- |
| Streaming core, at volume | 31.3 | loghawk `eval/stream.json` | the resident bound; the file does not state 31.3 |
| Throughput | 19.37 | beaconhunter `results/bench.json` | not in the file |
| Throughput | 400.9 | beaconhunter `results/bench.json` | not in the file |
| Held-out test split | 0.935 | phishscope `eval/results/metrics.json` | not in the file |
| Held-out test split | 16,787 | phishscope `eval/results/metrics.json` | not in the file |
| Cross-corpus transfer | 0.259 | phishscope `eval/results/cross_corpus.json` | not in the file |
| Cross-corpus transfer | 0.649 | phishscope `eval/results/cross_corpus.json` | not in the file |
| Cross-corpus transfer | 0.851 | phishscope `eval/results/cross_corpus.json` | not in the file |
| The cutoff is a choice | 0.9151 | phishscope `phishscope/weights.json` | not in the file |
| The cutoff is a choice | 0.9234 | phishscope `phishscope/weights.json` | not in the file |
| The cutoff is a choice | 0.9510 | phishscope `phishscope/weights.json` | not in the file |
| The cutoff is a choice | 0.9603 | phishscope `phishscope/weights.json` | not in the file |

## Unit mismatch: the number is there in the other unit (3)

54.33 against `0.5433` (external_urls.json), 2.62 against `0.0262` (per_source_test.csv), and
1.9 against `0.019` (metrics.json). The row says a percentage, the file stores a fraction.

## Resolver noise: the number is in the file but not in the node the pointer names (12)

24 and 6 (beaconhunter eval.json), 23 (holdout.json), 0.24 and 76.2 (bench.json), 1 and 28
(phishscope metrics.json), 1 (cross_corpus.json), 47 and 50 (weights.json), 191 and 5
(per_source_test.csv), and 0.917 and 0.922, which are in phishscope's metrics.json and were
reported as column errors only because the pointer did not reach them.

## Coincidence, not a column error (9)

`1,000` three times (from "per 1,000 events"), 2,603,094, 504,864, 0.67 and 0.413. Each is a
real number in some other row's source, so the column test called it misplaced. A number that
short carries no evidence of which column it belongs in.

## The named file does not exist at the pin (1)

`beaconhunter:results/handshake.json` - the row "A capture with no TCP handshakes" names a file
that is not in beaconhunter at the pinned commit.
