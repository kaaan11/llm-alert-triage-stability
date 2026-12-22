# What was fixed before the run

This is an English summary. The original plan is in Turkish and is not included, because it also holds working notes.

- **Rule.** An alert is auto-closed when the label is Non-Attack and the confidence is 90 or higher.
- **Unit.** One log line can raise several alerts. The event is the log line, and it counts as closed only as far as
  every alert raised by it is closed.
- **Main test.** Older against newer version on all attack-related events. Exact two-sided sign-flip test on the eight
  scenario sums, at 0.05.
- **Follow-up tests, only if the main test rejects.** Explicit events only, alias against dated snapshot, and provider
  against provider, with Holm correction at 0.05.
- **Interval.** The set of shifts the same test does not reject. It assumes a constant shift.
- **Practical importance.** A change of at least 5 points, and a rate ratio of at least 1.5 or at most 0.67 whose
  interval excludes 1.
- **Exclusions.** Alerts with an uncertain link to the attack. Answers that could not be parsed. Alerts with fewer than
  five valid answers in a condition.
- **Wording.** The sentence for each possible outcome was written before the results were seen, including "do not say the
  newer version is safer".

Problems found after the plan was locked were logged before the results were seen. None of them changed a decision.

## Hashes

The lock commit in the private repository is `ff77910`, 18 December 2026, 22:21 (UTC+3). SHA-256 of the files it fixed:

```text
6a7b4fcfdd7aea175e8e91cde33a6ae58866f36f30ad16c90878d956b2e0a534  analysis plan
f43db905230591b5007091fc5a2f7c0c5fefaa6470cdfd21931e15ebd205cd42  analysis script
72707eac1b568146352a10d0f1c915fde5772555f14fbfbee778e30002703cfc  final labels
166950322502ffabf80757f7884ef234856a201302d9fab96f8b7e0348129ea6  main alert set
```

These files were not published at the time, so the hashes only show what I can produce later. They do not prove the date.
