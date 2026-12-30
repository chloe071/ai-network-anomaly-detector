from flask import Flask, render_template, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask import request
import pandas as pd
import numpy as np
import threading
import time
import os
import joblib

from traffic import FEATURES, make_flow

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
flow_model = joblib.load(os.path.join(BASE_DIR, "flow_model.joblib"))

REQUIRED_COLS = {'src_ip', 'dst_ip', 'src_port', 'dst_port', 'length', 'timestamp'}
MAX_FLOWS = 10_000


def score_flows(df):
    """Score flows with the Isolation Forest and label the unusual ones."""
    features = df[FEATURES].apply(pd.to_numeric).astype(float)
    if not np.isfinite(features.to_numpy()).all():
        raise ValueError("Flow values must be finite numbers")
    df = df.assign(**{name: features[name] for name in FEATURES})
    df['is_anomaly'] = (flow_model.predict(features) == -1)
    df['anomaly_score'] = -flow_model.decision_function(features)  # above 0 = anomaly
    df['severity'] = df.apply(classify_severity, axis=1)
    df['tag'] = df.apply(classify_tag, axis=1)
    return df

def anomaly_records(df, limit=None):
    """Most unusual flows first, ready for JSON (blank cells become null)."""
    rows = df[df['is_anomaly']].sort_values('anomaly_score', ascending=False)
    rows = rows if limit is None else rows.head(limit)
    rows = rows.astype(object)
    return rows.where(rows.notna(), None).to_dict('records')

# ----------------------
# Flask + DB setup
# ----------------------
app = Flask(__name__)

# SQLite DB in project root (anomaly.db)
app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get('DATABASE_URL', 'sqlite:///anomaly.db')
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024  # 5 MB upload limit
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

# ----------------------
# Database models
# ----------------------
class Capture(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    started_at = db.Column(db.Float, nullable=False)
    packet_count = db.Column(db.Integer, nullable=False)

class AnomalyEvent(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    capture_id = db.Column(db.Integer, db.ForeignKey('capture.id'), nullable=False)
    src_ip = db.Column(db.String(64), nullable=False)
    dst_ip = db.Column(db.String(64), nullable=False)
    src_port = db.Column(db.Integer, nullable=False)
    dst_port = db.Column(db.Integer, nullable=False)
    length = db.Column(db.Float, nullable=False)
    anomaly_score = db.Column(db.Float, nullable=False)
    timestamp = db.Column(db.Float, nullable=False)
    severity = db.Column(db.String(16), nullable=False)   # new
    tag = db.Column(db.String(64), nullable=False)        # new

    capture = db.relationship('Capture', backref=db.backref('anomalies', lazy=True))

with app.app_context():
    db.create_all()

# ----------------------
# In‑memory capture state
# ----------------------
packets = []
capture_active = False
capture_lock = threading.Lock()

def simulate_capture():
    """
    Simulate ~10 seconds of mixed normal/anomalous packets
    and persist a Capture row when done.
    """
    global packets, capture_active
    packets = []
    start_ts = time.time()
    rng = np.random.default_rng()
    try:
        for _ in range(100):
            time.sleep(0.1)  # ~10 seconds total
            flow, _ = make_flow(rng)
            packets.append(flow)

        with app.app_context():
            db.session.add(Capture(started_at=start_ts, packet_count=len(packets)))
            db.session.commit()
    finally:
        capture_active = False

def capture_problem():
    """Explain why results aren't available yet, or return None."""
    if capture_active:
        return f'Capture still running: {len(packets)} of 100 packets so far.'
    if len(packets) < 10:
        return 'Click Capture Traffic first.'
    return None

#Severity and tag anomalies
def classify_severity(row):
    odd_port = row['src_port'] not in (80, 443)
    big_packet = row['length'] > 300
    if odd_port and big_packet:
        return "high"
    if odd_port or big_packet:
        return "medium"
    return "low"

def classify_tag(row):
    if row['length'] > 300:
        return "Unusual packet size"
    if row['src_port'] not in (80, 443):
        return "Unusual source port"
    return "General anomaly"

# ----------------------
# Routes
# ---------------------- 

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/start_capture')
def start_capture():
    """
    Start simulated capture in a background thread.
    """
    global capture_active
    with capture_lock:
        if capture_active:
            return jsonify({'status': 'A capture is already running.'}), 409
        capture_active = True
    t = threading.Thread(target=simulate_capture, daemon=True)
    t.start()
    return jsonify({'status': 'Capturing traffic for ~10 seconds...'})

@app.route('/detect')
def detect():
    """
    Use Isolation Forest to score current packets,
    return top anomalies as JSON, and log them to SQLite with severity + tag.
    """
    problem = capture_problem()
    if problem:
        return jsonify({'error': problem})

    # Current capture as DataFrame
    df = pd.DataFrame(packets)

    df = score_flows(df)

    # Save to SQLite. Clicking Detect twice replaces the rows for this capture.
    cap = Capture.query.order_by(Capture.id.desc()).first()
    if cap:
        AnomalyEvent.query.filter_by(capture_id=cap.id).delete()
        for row in anomaly_records(df):
            row.pop('is_anomaly')
            db.session.add(AnomalyEvent(capture_id=cap.id, **row))
        db.session.commit()

    return jsonify({
        'anomalies': anomaly_records(df, limit=50),
        'total_anomalies': int(df['is_anomaly'].sum()),
        'total_packets': int(len(df))
    })

@app.route('/dashboard')
def dashboard():
    """
    Return stats + time‑series data for Chart.js.
    """
    problem = capture_problem()
    if problem:
        return jsonify({'error': problem})

    df = score_flows(pd.DataFrame(packets))

    stats = {
        'total_packets': int(len(df)),
        'anomalies': int(df['is_anomaly'].sum()),
        'top_src_ips': df['src_ip'].value_counts().head(5).to_dict()
    }

    return jsonify({
        'stats': stats,
        'lengths': df['length'].tolist(),
        'scores': df['anomaly_score'].tolist(),
        'timestamps': df['timestamp'].tolist()
    })

#CSV upload + detection
@app.route('/upload_csv', methods=['POST'])
def upload_csv():
    """
    Accept a CSV of flows, run the same Isolation Forest detector,
    and return anomalies as JSON.
    Expected columns: src_ip,dst_ip,src_port,dst_port,length,timestamp
    """
    file = request.files.get('file')
    if file is None or file.filename == '':
        return jsonify({'error': 'No CSV file uploaded'}), 400

    try:
        df = pd.read_csv(file)
    except Exception:
        return jsonify({'error': 'Failed to read CSV file'}), 400

    if not REQUIRED_COLS.issubset(df.columns):
        return jsonify({'error': f'CSV missing required columns: {sorted(REQUIRED_COLS)}'}), 400
    if df.empty:
        return jsonify({'error': 'CSV has no rows'}), 400
    if len(df) > MAX_FLOWS:
        return jsonify({'error': f'CSV has more than {MAX_FLOWS} rows'}), 400

    try:
        df = score_flows(df)
    except (ValueError, TypeError):
        return jsonify({'error': 'length, src_port, and dst_port must be numeric'}), 400

    return jsonify({
        'total_rows': int(len(df)),
        'total_anomalies': int(df['is_anomaly'].sum()),
        'anomalies': anomaly_records(df, limit=50)  # limit payload size
    })

@app.route('/api/detect', methods=['POST'])
def api_detect():
    """
    API endpoint: accept JSON list of flows and return anomalies.
    Body format:
    {
      "flows": [
        {"src_ip": "...", "dst_ip": "...", "src_port": 80, "dst_port": 443,
         "length": 123.4, "timestamp": 1765740000.0},
        ...
      ]
    }
    """
    data = request.get_json(silent=True)
    if not data or 'flows' not in data:
        return jsonify({'error': 'JSON body must contain "flows" list'}), 400
    
    flows = data['flows']
    if not isinstance(flows, list) or not flows:
        return jsonify({'error': '"flows" must be a non-empty list'}), 400
    
    if len(flows) > MAX_FLOWS:
        return jsonify({'error': f'At most {MAX_FLOWS} flows per request'}), 400
    if not all(isinstance(f, dict) for f in flows):
        return jsonify({'error': 'Each flow must be a JSON object'}), 400

    df = pd.DataFrame(flows)
    if not REQUIRED_COLS.issubset(df.columns):
        return jsonify({'error': f'Each flow must include: {sorted(REQUIRED_COLS)}'}), 400

    try:
        df = score_flows(df)
    except (ValueError, TypeError):
        return jsonify({'error': 'length, src_port, and dst_port must be numeric'}), 400


    return jsonify({
        'total_flows': int(len(df)),
        'total_anomalies': int(df['is_anomaly'].sum()),
        'anomalies': anomaly_records(df)
    })

# ----------------------
# Main
# ----------------------
if __name__ == '__main__':
    app.run(port=int(os.environ.get('PORT', 5003)), debug=os.environ.get('FLASK_DEBUG') == '1')
