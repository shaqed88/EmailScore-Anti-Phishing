# Evaluation results

Date: 2027-01-01T11:32:45.411Z  
Test set: 200 labeled emails (100 phishing, 100 legitimate)  
VirusTotal: off  
Model answers: new  
Flagged = verdict SUSPICIOUS or MALICIOUS

| Metric | rules | rules+nb | rules+nb+llm |
|---|---|---|---|
| Detection rate (recall) | 22.0% | 50.0% | 99.0% |
| Detection rate, 95% CI | 15.0% - 31.1% | 40.4% - 59.6% | 94.6% - 99.8% |
| Missed phishing (FN) | 78 | 50 | 1 |
| False alarms (FP) | 1 | 2 | 2 |
| False positive rate | 1.0% | 2.0% | 2.0% |
| False positive rate, 95% CI | 0.2% - 5.4% | 0.6% - 7.0% | 0.6% - 7.0% |
| Precision | 95.7% | 96.2% | 98.0% |
| Accuracy | 60.5% | 74.0% | 98.5% |
| F1 | 0.358 | 0.658 | 0.985 |
| Avg latency (ms) | 1 | 1 | 2119 |
| p95 latency (ms) | 2 | 4 | 3636 |
| Detected, real messages | 16/60 | 30/60 | 59/60 |
| False alarms, real messages | 1/60 | 2/60 | 2/60 |
| Detected, written messages | 6/40 | 20/40 | 40/40 |
| False alarms, written messages | 0/40 | 0/40 | 0/40 |

## Misclassified emails

- **rules**: RP9085, RP9111, RP9328, RP9443, RP9533, RP9553, RP9623, RP9856, RP9873, RP9887, RP9951, RP10011, RP10018, RP10028, RP10033, RP10089, RP10163, RP10282, RP10292, RP10318, RP10418, RP10589, RP10990, RP11235, RP11240, RP11272, RP11320, RP11336, RP11359, RP11512, RP11562, RP11674, RP11901, RP11954, RP12079, RP12258, RP12527, RP12737, RP13105, RP13118, RP13137, RP13153, RP13266, RP14146, RL7dd2d1, XP01, XP02, XP03, XP04, XP05, XP06, XP07, XP08, XP09, XP11, XP12, XP13, XP14, XP15, XP16, XP17, XP18, XP20, XP21, XP22, XP24, XP25, XP26, XP27, XP28, XP29, XP31, XP32, XP34, XP35, XP36, XP37, XP38, XP39
- **rules+nb**: RP9085, RP9111, RP9443, RP9533, RP9553, RP9856, RP9873, RP9951, RP10018, RP10033, RP10163, RP10282, RP10292, RP10318, RP10589, RP11235, RP11272, RP11320, RP11336, RP11359, RP11512, RP11562, RP11674, RP11901, RP11954, RP12737, RP13105, RP13153, RP13266, RP14146, RL6fe2df, RL7dd2d1, XP02, XP03, XP04, XP11, XP12, XP14, XP15, XP17, XP20, XP21, XP22, XP24, XP26, XP27, XP28, XP31, XP34, XP37, XP38, XP39
- **rules+nb+llm**: RP11336, RL9dfb84, RL58c82a
