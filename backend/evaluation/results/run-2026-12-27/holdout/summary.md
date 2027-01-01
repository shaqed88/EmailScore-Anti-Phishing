# Evaluation results

Date: 2026-12-27T13:13:47.948Z  
Test set: 60 labeled emails (30 phishing, 30 legitimate)  
VirusTotal: off  
Flagged = verdict SUSPICIOUS or MALICIOUS

| Metric | rules | rules+nb | rules+nb+llm |
|---|---|---|---|
| Detection rate (recall) | 10.0% | 46.7% | 100.0% |
| Detection rate, 95% CI | 3.5% - 25.6% | 30.2% - 63.9% | 88.6% - 100.0% |
| Missed phishing (FN) | 27 | 16 | 0 |
| False alarms (FP) | 0 | 0 | 1 |
| False positive rate | 0.0% | 0.0% | 3.3% |
| False positive rate, 95% CI | 0.0% - 11.4% | 0.0% - 11.4% | 0.6% - 16.7% |
| Precision | 100.0% | 100.0% | 96.8% |
| Accuracy | 55.0% | 73.3% | 98.3% |
| F1 | 0.182 | 0.636 | 0.984 |
| Avg latency (ms) | 0 | 0 | 2033 |
| p95 latency (ms) | 1 | 1 | 3410 |

## Misclassified emails

- **rules**: HP01, HP02, HP03, HP04, HP05, HP06, HP07, HP08, HP09, HP10, HP11, HP12, HP13, HP14, HP15, HP16, HP17, HP19, HP20, HP21, HP22, HP24, HP25, HP26, HP27, HP28, HP29
- **rules+nb**: HP01, HP03, HP05, HP06, HP07, HP08, HP10, HP11, HP12, HP13, HP15, HP16, HP19, HP22, HP25, HP26
- **rules+nb+llm**: HL18
