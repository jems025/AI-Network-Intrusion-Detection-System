export PYTHONPATH := src

data:
	python scripts/generate_sample_data.py
train:
	python -m nids.train
test:
	python -m pytest -q
predict:
	python -m nids.predict --input data/raw/traffic.csv --output reports/predictions.csv
live:
	python -m nids.realtime
