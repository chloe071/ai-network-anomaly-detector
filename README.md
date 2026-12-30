# AI Network Anomaly Detector

![tests](https://github.com/chloe071/ai-network-anomaly-detector/actions/workflows/tests.yml/badge.svg)

An AI-powered network anomaly detection dashboard built with Flask, Tailwind, Chart.js, and an Isolation Forest model. The app simulates network traffic, runs the model to flag suspicious flows, visualizes anomalies in a SOC-style dashboard, and logs detections to SQLite with severity and tags.

## Features

### AI anomaly detection
- Isolation Forest model trained on simulated flows by `train_model.py`
- Live traffic simulator feeds flows into the model to compute anomaly scores
- The same model scores uploaded CSV files and JSON flows sent to an API endpoint

### SOC-style dashboard
- Dark UI built with Tailwind CSS
- Cards for total packets, anomalies, and top source IPs
- Chart.js visualizations: packet length and anomaly scores over time
- Recent anomalies table with source/destination IPs, ports, length, score, severity, tag, and time

### Alert severity and tagging
- **Severity** (low, medium, high) based on port and packet length
- **Tag** such as "Unusual packet size" or "Unusual source port"
- Anomalies saved to SQLite via Flask-SQLAlchemy

### Extensible pipeline
- **CSV upload** runs the same detection pipeline on a file
- **`/api/detect`** accepts JSON flows so other tools and scripts can integrate

## Tech Stack

| Layer | Tools |
|---|---|
| Backend | Python, Flask, Flask-SQLAlchemy (SQLite) |
| ML | scikit-learn (Isolation Forest), joblib, pandas, NumPy |
| Frontend | Tailwind CSS (Play CDN), Chart.js, vanilla JavaScript |
| Data | Simulated flows |
| Testing | pytest, GitHub Actions |

## Architecture

```text
Training (train_model.py)           App runtime (Flask)
─────────────────────────           ───────────────────
Simulate 5,000 flows                Simulate traffic / upload CSV / POST JSON
Train Isolation Forest       ──►    Score packet length and ports
Test on 5,000 new flows             Add severity + tag
Export flow_model.joblib            Log anomalies to SQLite
                                    Serve dashboard + JSON API
```

## Quick Demo

```bash
git clone https://github.com/chloe071/ai-network-anomaly-detector.git
cd ai-network-anomaly-detector
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

On Windows, use `python -m venv venv` for the third line. Open http://127.0.0.1:5003. The trained model is included, and the database is created on first run. Page styles and charts load from the internet.

1. Click **Capture Traffic (10s)** and wait for "Capture finished".
2. Click **Detect Anomalies**. Expect roughly 10 of 100 flows, because about 10% are generated as unusual.
3. Point out the large packets and odd ports in the table, with their severity and tag.
4. Choose `example_flows.csv` and click **Run Detection on CSV**: it finds 2 anomalies in 8 rows, the two packets over 500 bytes.

## How to Use

### Live simulated traffic
1. Click **Capture Traffic (10s)** to simulate a short burst of traffic.
2. Click **Detect Anomalies** to score the flows and save anomalies to SQLite.
3. Click **Refresh Dashboard** to update stats and charts.

### Uploading a CSV
Use a CSV with these columns (see [`example_flows.csv`](example_flows.csv)):

```csv
src_ip,dst_ip,src_port,dst_port,length,timestamp
192.168.1.10,10.0.0.1,9999,80,520.5,1765749000.0
192.168.1.11,10.0.0.1,80,443,95.0,1765749001.0
```

Under **Import flows CSV**, choose the file and click **Run Detection on CSV**. Uploads are limited to 5 MB and 10,000 rows.

### API: `/api/detect`

```bash
curl -X POST http://127.0.0.1:5003/api/detect \
  -H "Content-Type: application/json" \
  -d @example_flows.json
```

Request body format (see [`example_flows.json`](example_flows.json)):

```json
{
  "flows": [
    {"src_ip": "192.168.1.10", "dst_ip": "10.0.0.1", "src_port": 9999,
     "dst_port": 80, "length": 520.5, "timestamp": 1765749000.0}
  ]
}
```

The response includes `total_flows`, `total_anomalies`, and the anomalous flows with scores. Invalid input (missing fields, non-numeric values, more than 10,000 flows) returns a `400` error.

## Model Training

```bash
python train_model.py
```

This trains an Isolation Forest (200 trees, `contamination=0.1`) on 5,000 simulated flows without using their labels, then tests it on 5,000 new ones. Result: 100% precision and 98% recall **on simulated traffic**, where the unusual flows are easy to separate. It is not a measure of real-world accuracy.

scikit-learn is pinned to 1.7.2 because saved models only load reliably in the version that created them. To upgrade, change the pin and run `train_model.py` again.

### Earlier NSL-KDD model

The first version used a model trained in Google Colab on NSL-KDD, kept in [`nsl_kdd_model/`](nsl_kdd_model/). NSL-KDD records describe connections (duration, bytes, connection counts), which simulated flows don't have, so packet length and ports were being fed into unrelated columns and almost every flow was flagged. The app now uses a model trained on the same fields it scores.

## Running Tests

```bash
pip install pytest
pytest -q
```

Tests cover the model, capture and dashboard, JSON API, CSV upload, and input validation. They run automatically on every push.

## Limitations

- **Simple features:** the model only sees packet length and ports. Any source port other than 80 or 443 looks unusual to it, so ordinary client traffic from a real network would be flagged.
- **Traffic is simulated**, not captured from a real interface.
- **No authentication** — intended for local use only.

## Possible Extensions

- Use real PCAP data converted to CSV for realistic flows
- Train and test on real flow data, such as CIC-IDS2017
- Add a `/history` page with filters by time range, source IP, and severity
- Add authentication and role-based access
- Try other models (e.g., autoencoders) or ensemble scoring

## Fix Log

- Fixed the CSV upload route, which was broken by a typo (`request.file` → `request.files`).
- `python app.py` now actually starts the server.
- Added input validation and size limits to the upload and API routes.
- Replaced the mismatched NSL-KDD model, so normal traffic is no longer flagged.
- Pinned scikit-learn; newer versions could not load the saved model and the app failed to start.
- The dashboard and Detect button now use the same model, so their numbers match.
- CSV values are shown as plain text, which prevents script injection.
- Added a `requirements.txt`, example input files, and automated tests.

## Why This Project

A portfolio piece demonstrating practical AI in cybersecurity, full-stack skills (Flask backend, modern frontend, data persistence), and the ability to train and deploy ML models with basic alerting logic.
