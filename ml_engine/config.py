from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA_RAW = ROOT / "data" / "raw" / "traffic.csv"
MODEL_PATH = ROOT / "models" / "nids_model.joblib"
REPORTS = ROOT / "reports"

LABEL_COLUMN = "label"
NORMAL_LABEL = "normal"          # every other label is treated as malicious

# Shared feature schema: the monitoring module produces exactly these features.
CATEGORICAL = ["protocol_type"]
NUMERIC = ["duration", "src_bytes", "dst_bytes", "packet_count", "syn_count", "avg_packet_size"]
FEATURES = CATEGORICAL + NUMERIC

RANDOM_STATE = 42
TEST_SIZE = 0.2
