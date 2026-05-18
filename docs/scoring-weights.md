# Scoring Weights Reference

## Overview

The PhishGuard Analyzer scoring engine evaluates email threats using a weighted scoring system. Each finding contributes to a total risk score (0-100) based on its severity, category weight, and confidence.

## Severity Base Scores

| Severity | Base Score | Example |
|----------|:----------:|---------|
| `info` | 0 | Minor header anomaly |
| `low` | 3 | Suspicious URL |
| `medium` | 10 | SPF softfail |
| `high` | 20 | DMARC failure |
| `critical` | 40 | Malicious attachment |

## Category Weights

Findings are grouped by category, each with a multiplier applied to the base score:

| Category | Weight | Description |
|----------|:------:|-------------|
| `header` | 1.0 | Email authentication (SPF, DKIM, DMARC) |
| `url` | 1.2 | Suspicious or malicious URLs |
| `dns` | 0.8 | DNS record validation |
| `attachment` | 1.5 | File attachment analysis |
| `sender` | 1.3 | Sender reputation and impersonation |
| `threat_intel` | 1.4 | External threat intelligence matches |

## Score Calculation

```
finding_impact = base_score * category_weight * confidence
total_score   = min(sum(finding_impacts), 100)
```

Where:
- `base_score` = Severity base value (0-40)
- `category_weight` = Category multiplier (0.8-1.5)
- `confidence` = Detection confidence (0.0-1.0)

## Risk Level Thresholds

| Level | Score Range | Description |
|-------|:-----------:|-------------|
| `safe` | 0-9 | No suspicious indicators |
| `low` | 10-24 | Minor anomalies, likely benign |
| `medium` | 25-49 | Multiple suspicious signals |
| `high` | 50-79 | Strong phishing indicators |
| `critical` | 80-100 | Confirmed malicious |
