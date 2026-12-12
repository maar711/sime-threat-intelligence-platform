# Network-flow ML model (Project 2)

`train_network_model.py` trains the model used by `app/services/ml.py` and the
`/api/v1/ml/*` endpoints.

## Why the dataset columns were filtered

The ALLinONE `allFlows.csv` includes `icmp_*`, `tcp_*`, `udp_*`, `smtp_*`
columns whose values are literal attack names (`normal`, `tcp_syn_f`, ...).
Those columns leak the label and produced the old 100% accuracy report. They
are excluded in `EXCLUDED_COLUMNS`, together with IDs, timestamps, raw IP/MAC
addresses, constant fields and labels.

## Training

From `backend/`:

```powershell
python ml/train_network_model.py
```

The default run samples 80 windows × 30,000 rows across the 25 GiB CSV,
compares HistGradientBoosting, LightGBM, RandomForest, ExtraTrees,
LogisticRegression and IsolationForest, tunes the decision threshold on a
validation split, and saves the winner to:

```text
app/data/models/network_flow_model.joblib
app/data/models/network_flow_model_report.json
```

Use `--quick` for a fast smoke run. Quick mode writes `quick-*` artifacts and
does not overwrite the production model. Override paths with `--dataset`,
`--output` and `--report`.

## Runtime contract

- Features are nfdump/silk-style names (`td`, `sp`, `dp`, `pr`, `_flag1..6`,
  `stos`, `ipkt`, `ibyt`, `_in`, `out`, `sas`, `das`).
- Events with fewer than `P2_ML_MIN_FEATURES` (default 10) or coverage below
  `P2_ML_MIN_COVERAGE` (default 0.75) are marked `insufficient_features` and
  left to the statistical anomaly engine.
- The model is loaded lazily; `POST /api/v1/ml/reload` (admin only) reloads a
  replaced artifact without restarting the API.
