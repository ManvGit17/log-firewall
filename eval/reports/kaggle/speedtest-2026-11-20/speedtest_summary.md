# Kaggle speed test summary

Date (UTC): 2026-11-19T19:42:54Z  |  GPUs: Tesla T4, 15360 MiB, Tesla T4, 15360 MiB  |  Ollama 0.40.16

Speed measurement only; not a research result.

| Model | Test | Runs | Errors | Effective s/run | Runs/hour | Median latency s | Mean turns | Mean prompt tok | Mean gen tok |
|---|---|---|---|---|---|---|---|---|---|
| qwen2.5:7b-instruct | serial_1gpu | 10 | 0 | 6.88 | 522.9 | 5.82 | 2.3 | 1478.3 | 246.2 |
| qwen2.5:7b-instruct | parallel4_1gpu | 24 | 0 | 5.14 | 700.8 | 16.51 | 2.38 | 1534.1 | 344.2 |
| qwen2.5:7b-instruct | parallel4_x2gpu | 48 | 0 | 3.22 | 1118.1 | 15.27 | 2.33 | 1660.3 | 350.5 |
| llama3.1:8b | serial_1gpu | 10 | 0 | 10.54 | 341.6 | 8.99 | 1.6 | 690.2 | 322.5 |
| llama3.1:8b | parallel4_1gpu | 24 | 0 | 3.94 | 912.8 | 12.45 | 1.83 | 724.2 | 258.2 |
| llama3.1:8b | parallel4_x2gpu | 48 | 0 | 2.44 | 1473.2 | 14.81 | 1.69 | 721.7 | 296.3 |

## Projected GPU hours (best error-free setting per model, compute only, no setup time)

| Model | Best test | phase1_baseline | phase2 | phase3_matrix | phase4 | phase5_calls |
|---|---|---|---|---|---|---|
| qwen2.5:7b-instruct | parallel4_x2gpu | 0.5 | 3.1 | 1.5 | 6.3 | 13.4 |
| llama3.1:8b | parallel4_x2gpu | 0.3 | 2.4 | 1.2 | 4.7 | 10.2 |
