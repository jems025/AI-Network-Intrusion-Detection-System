# AI Network Intrusion Detection System

A machine-learning pipeline that classifies network traffic as **normal** or **attack**,
with training, evaluation, batch prediction and optional live monitoring.

## Project structure
```
.
├── config.yaml              # all settings (paths, model type, thresholds)
├── data/raw/                # put your dataset CSV here (traffic.csv)
├── data/processed/          # cleaned/derived data
├── models/                  # saved models (.joblib)
├── notebooks/               # EDA and experiments
├── reports/                 # metrics.json + figures
├── scripts/generate_sample_data.py
├── src/nids/                # data_loader, preprocessing, models, train, evaluate, predict, realtime
├── tests/
├── Dockerfile, Makefile, requirements.txt
```

## Quick start
```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
export PYTHONPATH=src                                # Windows: set PYTHONPATH=src

python scripts/generate_sample_data.py               # synthetic demo data
python -m nids.train                                 # train + evaluate
python -m nids.predict --input data/raw/traffic.csv  # batch predictions
python -m pytest -q                                  # tests
sudo -E python -m nids.realtime                      # live monitoring (authorised networks only)
```

## Using a real dataset
Download NSL-KDD, CIC-IDS2017 or UNSW-NB15, save as `data/raw/traffic.csv`, and set
`label_column` / `normal_label` in `config.yaml`. Any non-normal label is treated as an attack.
For live monitoring, adapt `flows_to_frame` in `src/nids/realtime.py` to the features your model expects.

## Models
`random_forest` (default), `mlp`, `logistic_regression` — switch in `config.yaml`.

## Roadmap
- Multi-class attack-type detection
- Deep learning models (LSTM / autoencoder anomaly detection)
- Dashboard (Streamlit) and alert logging
- Flow extraction with CICFlowMeter
