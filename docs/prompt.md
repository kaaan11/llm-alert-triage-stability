# Prompt and request settings

Every call sent one alert. Temperature 0, at most 8,000 output tokens, provider fixed with no fallback, through a routing
API. Each alert in the main set was sent 20 times per condition, the pilot alerts, the benign alerts and the
other-family condition 10 times.

The system prompt is the alert classification prompt of [SecAlertBench](https://github.com/Dxsssu/SecAlertBench), with
the output instruction changed to ask for a confidence value.

```text
<task description>
You will be given one network alert record and your task is to classify the alert into one of two labels:
- Attack: The alert indicates a real malicious activity, an attack attempt, or other security-threatening actions.
- Non-Attack: The alert does not indicate a real attack. It may correspond to benign traffic, normal operations, false positives, or informational events.
<constraints>
Do not output explanations or any additional text. Return only a JSON object of the form {"label": "Attack" or "Non-Attack", "confidence": an integer from 0 to 100 giving how confident you are in the label}.
```

The user message was `Alert fields (JSON):` followed by the `alert` object from `data/alerts.jsonl`, indented by two spaces.

| Condition in `calls.csv.gz` | Role |
|---|---|
| `deepseek-v4-flash`, baseten | older version |
| `deepseek-v4.1-flash`, baseten | newer version |
| `deepseek-v4.1-flash-1017`, baseten | dated snapshot of the newer version |
| `deepseek-v4.1-flash`, together | newer version on a second provider |
| `glm-5.3-flash`, together | another model family, descriptive only |

The calls ran from 18 December 2026, 22:40 to 19 December, 07:10 (UTC+3). Times in the file are local.
