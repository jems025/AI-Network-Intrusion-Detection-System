"""Flask backend: auth, REST API, AI integration, MySQL storage, reports.
Run:  python -m backend.app      (from the project root)"""
import csv
import hmac
import io
import json
from datetime import timedelta
from functools import wraps

from flask import (Flask, Response, jsonify, redirect, render_template, request,
                   session, url_for)
from sqlalchemy import func
from werkzeug.security import check_password_hash, generate_password_hash

from ml_engine.detector import Detector

from .config import ROOT, Config
from .models import Alert, AttackLog, MonitorStatus, User, db, utcnow


def create_app(test_config=None):
    app = Flask(__name__, template_folder=str(ROOT / "frontend" / "templates"),
                static_folder=str(ROOT / "frontend" / "static"))
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)
    db.init_app(app)

    with app.app_context():
        db.create_all()
        if not User.query.filter_by(username=app.config["ADMIN_USER"]).first():
            db.session.add(User(username=app.config["ADMIN_USER"],
                                password_hash=generate_password_hash(app.config["ADMIN_PASSWORD"])))
        if not db.session.get(MonitorStatus, 1):
            db.session.add(MonitorStatus(id=1))
        db.session.commit()

    # ---------- helpers ----------
    def get_detector():
        if app.config.get("DETECTOR") is None:
            try:
                app.config["DETECTOR"] = Detector()
            except FileNotFoundError:
                return None
        return app.config["DETECTOR"]

    def login_required(view):
        @wraps(view)
        def wrapper(*a, **k):
            if "user" not in session:
                if request.path.startswith("/api/"):
                    return jsonify(error="authentication required"), 401
                return redirect(url_for("login"))
            return view(*a, **k)
        return wrapper

    def api_key_required(view):
        @wraps(view)
        def wrapper(*a, **k):
            sent = request.headers.get("X-API-Key", "")
            if not hmac.compare_digest(sent, app.config["API_KEY"]):
                return jsonify(error="invalid API key"), 401
            return view(*a, **k)
        return wrapper

    def touch_status(interface=None, status="running"):
        st = db.session.get(MonitorStatus, 1)
        st.last_heartbeat, st.status = utcnow(), status
        if interface:
            st.interface = interface
        return st

    # ---------- auth & pages ----------
    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = None
        if request.method == "POST":
            user = User.query.filter_by(username=request.form.get("username", "").strip()).first()
            if user and check_password_hash(user.password_hash, request.form.get("password", "")):
                session.clear()
                session["user"] = user.username
                return redirect(url_for("dashboard"))
            error = "Invalid username or password"
        return render_template("login.html", error=error)

    @app.route("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/")
    @login_required
    def dashboard():
        return render_template("dashboard.html", user=session["user"])

    @app.route("/history")
    @login_required
    def history():
        return render_template("history.html", user=session["user"])

    # ---------- monitoring agent API (API key) ----------
    @app.post("/api/ingest")
    @api_key_required
    def ingest():
        data = request.get_json(silent=True) or {}
        flows = data.get("flows", [])
        if not isinstance(flows, list) or not all(
                isinstance(f, dict) and isinstance(f.get("features"), dict) for f in flows):
            return jsonify(error="'flows' must be a list of {src_ip, dst_ip, features}"), 400
        detector = get_detector()
        if detector is None:
            return jsonify(error="AI model not trained. Run: python -m ml_engine.train"), 503
        st = touch_status(data.get("interface"))
        attacks = 0
        if flows:
            try:
                results = detector.predict([f["features"] for f in flows])
            except ValueError as e:
                db.session.rollback()
                return jsonify(error=str(e)), 400
            for flow, res in zip(flows, results):
                if not res["is_attack"]:
                    continue
                attacks += 1
                log = AttackLog(src_ip=flow.get("src_ip"), dst_ip=flow.get("dst_ip"),
                                protocol=flow["features"].get("protocol_type"),
                                attack_type=res["attack_type"], probability=res["probability"],
                                severity=res["severity"], features=json.dumps(flow["features"]))
                db.session.add(log)
                db.session.add(Alert(attack_log=log, severity=res["severity"],
                                     message=f"{res['attack_type']} from {flow.get('src_ip')} "
                                             f"(confidence {res['probability']:.0%})"))
            st.total_flows += len(flows)
            st.total_attacks += attacks
        db.session.commit()
        return jsonify(processed=len(flows), attacks=attacks)

    @app.post("/api/heartbeat")
    @api_key_required
    def heartbeat():
        data = request.get_json(silent=True) or {}
        touch_status(data.get("interface"), str(data.get("status", "running"))[:255])
        db.session.commit()
        return jsonify(ok=True)

    # ---------- dashboard API (admin session) ----------
    @app.get("/api/stats")
    @login_required
    def stats():
        st = db.session.get(MonitorStatus, 1)
        age = (utcnow() - st.last_heartbeat).total_seconds() if st.last_heartbeat else None
        online = age is not None and age <= app.config["MONITOR_TIMEOUT"] \
            and not str(st.status).startswith("error")

        now = utcnow().replace(minute=0, second=0, microsecond=0)
        hours = [now - timedelta(hours=i) for i in range(23, -1, -1)]
        counts = {h: 0 for h in hours}
        for (ts,) in db.session.query(AttackLog.timestamp).filter(AttackLog.timestamp >= hours[0]):
            key = ts.replace(minute=0, second=0, microsecond=0)
            if key in counts:
                counts[key] += 1
        types = db.session.query(AttackLog.attack_type, func.count()) \
            .group_by(AttackLog.attack_type).all()
        recent = Alert.query.order_by(Alert.id.desc()).limit(10).all()
        return jsonify(
            monitor={"online": online, "status": st.status, "interface": st.interface,
                     "last_heartbeat": st.last_heartbeat.strftime("%H:%M:%S") if st.last_heartbeat else None},
            total_flows=st.total_flows, total_attacks=AttackLog.query.count(),
            attacks_24h=sum(counts.values()),
            unacknowledged=Alert.query.filter_by(acknowledged=False).count(),
            timeline={"labels": [h.strftime("%H:00") for h in hours], "values": list(counts.values())},
            types={"labels": [t or "unknown" for t, _ in types], "values": [c for _, c in types]},
            recent_alerts=[a.to_dict() for a in recent])

    @app.post("/api/alerts/<int:alert_id>/ack")
    @login_required
    def ack_alert(alert_id):
        alert = db.get_or_404(Alert, alert_id)
        alert.acknowledged = True
        db.session.commit()
        return jsonify(ok=True)

    @app.get("/api/attacks")
    @login_required
    def attacks():
        q = AttackLog.query
        if request.args.get("severity"):
            q = q.filter(AttackLog.severity == request.args["severity"])
        if request.args.get("q"):
            like = f"%{request.args['q'].strip()}%"
            q = q.filter(AttackLog.src_ip.ilike(like) | AttackLog.dst_ip.ilike(like)
                         | AttackLog.attack_type.ilike(like))
        page = q.order_by(AttackLog.id.desc()).paginate(
            page=request.args.get("page", 1, type=int),
            per_page=min(request.args.get("per_page", 15, type=int), 100), error_out=False)
        return jsonify(items=[a.to_dict() for a in page.items], page=page.page,
                       pages=page.pages or 1, total=page.total)

    # ---------- reports ----------
    @app.route("/report")
    @login_required
    def report():
        days = request.args.get("days", 7, type=int)
        since = utcnow() - timedelta(days=days)
        base = AttackLog.query.filter(AttackLog.timestamp >= since)
        grouped = lambda col: db.session.query(col, func.count()).filter(
            AttackLog.timestamp >= since).group_by(col).order_by(func.count().desc())
        return render_template(
            "report.html", days=days, generated=utcnow().strftime("%Y-%m-%d %H:%M UTC"),
            total=base.count(), by_type=grouped(AttackLog.attack_type).all(),
            by_severity=grouped(AttackLog.severity).all(),
            top_sources=grouped(AttackLog.src_ip).limit(10).all(),
            latest=base.order_by(AttackLog.id.desc()).limit(50).all())

    @app.route("/report/csv")
    @login_required
    def report_csv():
        days = request.args.get("days", 7, type=int)
        rows = AttackLog.query.filter(AttackLog.timestamp >= utcnow() - timedelta(days=days)) \
            .order_by(AttackLog.id.desc()).all()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "timestamp_utc", "src_ip", "dst_ip", "protocol", "attack_type",
                    "severity", "probability"])
        for r in rows:
            w.writerow([r.id, r.timestamp, r.src_ip, r.dst_ip, r.protocol, r.attack_type,
                        r.severity, r.probability])
        return Response(buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=attack_report.csv"})

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=False)
