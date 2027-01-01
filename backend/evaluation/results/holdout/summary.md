# Evaluation results

Date: 2027-01-01T09:06:42.920Z  
Test set: 60 labeled emails (30 phishing, 30 legitimate)  
VirusTotal: off  
Model answers: saved, 2026-12-27  
Flagged = verdict SUSPICIOUS or MALICIOUS

| Metric | rules | rules+nb | rules+nb+llm |
|---|---|---|---|
| Detection rate (recall) | 16.7% | 53.3% | 100.0% |
| Detection rate, 95% CI | 7.3% - 33.6% | 36.1% - 69.8% | 88.6% - 100.0% |
| Missed phishing (FN) | 25 | 14 | 0 |
| False alarms (FP) | 0 | 0 | 1 |
| False positive rate | 0.0% | 0.0% | 3.3% |
| False positive rate, 95% CI | 0.0% - 11.4% | 0.0% - 11.4% | 0.6% - 16.7% |
| Precision | 100.0% | 100.0% | 96.8% |
| Accuracy | 58.3% | 76.7% | 98.3% |
| F1 | 0.286 | 0.696 | 0.984 |
| Avg latency (ms) | 1 | 1 | 2033 |
| p95 latency (ms) | 7 | 5 | 3410 |

## Misclassified emails

- **rules**: HP01, HP02, HP03, HP04, HP05, HP06, HP07, HP08, HP09, HP10, HP11, HP12, HP14, HP15, HP16, HP17, HP19, HP20, HP21, HP22, HP24, HP25, HP26, HP27, HP28
- **rules+nb**: HP01, HP03, HP05, HP06, HP07, HP08, HP10, HP11, HP12, HP15, HP16, HP19, HP22, HP25
- **rules+nb+llm**: HL18
