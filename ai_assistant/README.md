# TRAWIQ Security — Alert Explanation Assistant

The first AI-assistant milestone is an **offline, deterministic explanation layer**.
It converts rule alerts and ML labels into analyst-friendly context, evidence,
recommended defensive checks, and explicit limitations.

## Why deterministic first?

The repository does not currently define an LLM provider, credentials policy,
or approved external data-sharing path. This implementation therefore makes
no external API calls and does not transmit alert telemetry. It is intentionally
not presented as a generative AI model.

## Usage

From the repository root:

```powershell
python -m ai_assistant.explain_alert
```

Or call it from Python:

```python
from ai_assistant.explain_alert import explain_alert

result = explain_alert({
    "rule_id": "TCP_SYN_FLOOD",
    "severity": "HIGH",
    "protocol": "TCP",
    "evidence": {"syn_count": 120},
})
print(result)
```

## Contract

`explain_alert(alert)` accepts a mapping containing common rule/ML alert fields
and returns:

- `title` and `summary`
- normalized `context` (severity, endpoints, protocol, timestamp, attack type)
- original evidence when supplied
- defensive `recommended_actions`
- `limitations` to prevent overclaiming

Unknown alert types receive a safe generic explanation. ML labels are described
as model classifications, not confirmed incidents.

## Tests

```powershell
python -m unittest discover -s tests -p "test_ai_assistant.py" -v
```
