# Evaluation results

Date: 2027-01-01T09:06:39.512Z  
Test set: 40 labeled emails (20 phishing, 20 legitimate)  
VirusTotal: off  
Model answers: saved, 2026-12-27  
Flagged = verdict SUSPICIOUS or MALICIOUS

| Metric | rules | rules+nb | rules+nb+llm |
|---|---|---|---|
| Detection rate (recall) | 40.0% | 75.0% | 100.0% |
| Detection rate, 95% CI | 21.9% - 61.3% | 53.1% - 88.8% | 83.9% - 100.0% |
| Missed phishing (FN) | 12 | 5 | 0 |
| False alarms (FP) | 2 | 2 | 1 |
| False positive rate | 10.0% | 10.0% | 5.0% |
| False positive rate, 95% CI | 2.8% - 30.1% | 2.8% - 30.1% | 0.9% - 23.6% |
| Precision | 80.0% | 88.2% | 95.2% |
| Accuracy | 65.0% | 82.5% | 97.5% |
| F1 | 0.533 | 0.811 | 0.976 |
| Avg latency (ms) | 1 | 1 | 1699 |
| p95 latency (ms) | 4 | 2 | 2234 |

## Misclassified emails

- **rules**: P01, P02, P04, P05, P06, P07, P09, P10, P11, P12, P13, P14, L10, L20
- **rules+nb**: P01, P05, P06, P11, P14, L10, L20
- **rules+nb+llm**: L10
