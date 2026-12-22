# Labels

The dataset marks attack phases by time. An alert inside such a window is not always caused by the attacker, so each
alert got one of these labels:

| Label | Meaning | Main events |
|---|---|---:|
| `explicit` | the attacker's action is written in the record itself | 56 |
| `linked` | shares an identifier (process, terminal, session, user, audit sequence) with an explicit record | 48 |
| `excluded` | the link is only timing or background knowledge, or it is unclear | 23 |

## How they were made

1. A language model labelled all 321 alerts from written definitions. It did not see the outputs of the tested models.
2. I labelled a random sample without seeing those labels: 38 events, plus two uncertain ones. The rule was that four or
   more disagreements would mean new definitions.
3. I disagreed on 5 of the 38, always in the same way. Lines such as `session opened for user root` had been called
   linked although they carry no process, terminal or session identifier.
4. The definitions were tightened and all 321 alerts were labelled again. This moved 68 alerts from linked to excluded.
5. A model from a second family labelled them independently and agreed on 317 of 321. The other four were excluded. They
   are pilot alerts and not part of the main set.

## Weak points

- My audit was not fully blind. I found a gap in the definitions while answering, it was clarified, and I went back over
  my answers. My first answers disagreed on 14 of 38. On the 20 events not touched by any clarification, 2 disagreed.
- Agreement after step 4 is not independent evidence, because my audit shaped the new definitions.
- With only the strongest links kept, the main change is −43.0 points instead of −45.0. (Computed on the day of the run,
  not by the script here.)
