# Does a model update change which alerts get auto-closed?

Some security teams let a language model close alerts on its own when it says "not an attack" with high confidence.
I tested what happens to that rule when only the model version changes.

**Result.** Same alerts, same prompt, same provider, same rule (close at confidence 90 or higher). The older version
auto-closed 52 of 104 attack-related events. The newer version of the same model auto-closed 4.

![Auto-closed events by confidence threshold, older and newer version](figures/threshold.png)

**What this does not say.** It does not say the newer version is safer or better at finding attacks. Most of the gap
comes from how confident the model says it is, and most of it sits in records that look routine. Read the next two
sections before quoting the number.

## What changed

| Events | Count | Older version | Newer version | Change in auto-close rate (95% CI) |
|---|---:|---:|---:|---|
| All attack-related | 104 | 52 closed | 4 closed | −45.0 points (−55.0 to −29.0) |
| Explicit: the attacker's action is written in the record | 56 | 5 closed | 0 closed | −13.9 points (−24.3 to −5.0) |
| Linked: a routine-looking record tied to the attacker's session | 48 | 47 closed | 4 closed | −81.2 points (−95.7 to −66.8) |

"Closed" counts events closed in more than half of the calls. The change is computed from the average rate over 20 calls,
so it is not exactly the difference of the counts. The first two rows were tested with a decision rule fixed before the
run (exact sign-flip test over eight scenarios, p = 0.0078 for both, the smallest value eight scenarios can give).
The third row is descriptive.

- **The threshold matters a lot.** At 85 instead of 90 the counts are 56 and 43. The newer version often says 85 to 89
  where the older one said 90 or more.
- **Pinning helped here.** The undated model name and its dated snapshot behaved the same within ±5 points
  (−0.4, 90% CI −2.4 to +1.6).
- **The provider made a small difference.** The same model name on a second provider closed 4.8 points more
  (2.2 to 6.6). This was below the 5-point size I had set as practically important, and it did not hold at
  thresholds 85 and 95.
- **No attack scenario was missed completely.** In all eight scenarios, every condition escalated at least one event.
  The difference is in the number of alerts closed, not in whole attacks lost. (Exploratory.)

My practical takeaway: a confidence threshold is tuned to one model version. After an update, check it again on your own
labelled alerts before letting it close anything.

## Limits

- **Closing a linked record is not always a mistake.** Many of them are session-opened or session-closed lines. An analyst
  may be happy to see them closed. The explicit row is the stricter test, and there the counts are small (5 against 0).
- **Narrow data.** One synthetic dataset, eight scenarios built from the same attack plan, two attack phases, one prompt,
  one model family for the main comparison. The scenarios are not eight independent organisations.
- **The idea came from a pilot on the same scenarios.** The 104 events were not used in the pilot, but they come from the
  same eight environments.
- **Confidence is what the model says,** not a measured probability.
- **I do not know why the versions differ.** I compared hosted endpoints, so serving settings may have changed too.
- **The plan has no outside timestamp.** I locked it in a private git repository before the run. You have only my word and
  the hashes in [docs/analysis-plan.md](docs/analysis-plan.md) for that.
- **Not peer reviewed.**

## Reproduce the numbers

Python 3.9 or newer, no packages, about a second:

```bash
python3 analysis/analyze.py --check
```

This recomputes the tables from all 26,460 model answers and compares them with the values recorded on the morning of
the run (`results/locked.json`). The script was written later and separately from the one used that morning.
The figure needs matplotlib: `python3 analysis/plot.py`.

| Path | Content |
|---|---|
| `data/alerts.jsonl` | 321 attack-window alerts and 45 benign alerts, with labels and event ids |
| `data/calls.csv.gz` | every model answer: label, confidence, status |
| `docs/prompt.md` | the exact prompt and request settings |
| `docs/analysis-plan.md` | what was fixed before the run |
| `docs/labels.md` | how the labels were made and what went wrong the first time |

## Who did what

I set the research direction, approved the analysis plan and the test design, audited the labels and started the run.
My audit is the reason the labels were redone: I disagreed with 5 of 38 sampled events, which was over the limit set
beforehand, so all 321 alerts were labelled again with stricter definitions.

AI agents did much of the work under my direction. They wrote the code, produced the labels I audited, ran the calls,
computed the results and helped write this page. The main numbers were recomputed by separately written code.

## Data and licence

Alerts come from the [AIT Alert Data Set](https://doi.org/10.5281/zenodo.8263181) by Max Landauer, Florian Skopik and
Markus Wurzenberger, licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). I selected a subset and
added ids and labels. The files in `data/` are shared under the same licence. The code is under the MIT licence.

Kaan Gökçek, December 2026
