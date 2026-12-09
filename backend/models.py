import json
from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow)


class AttackLog(db.Model):
    __tablename__ = "attack_logs"
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=utcnow, index=True)
    src_ip = db.Column(db.String(64), index=True)
    dst_ip = db.Column(db.String(64))
    protocol = db.Column(db.String(16))
    attack_type = db.Column(db.String(64), index=True)
    probability = db.Column(db.Float)
    severity = db.Column(db.String(16), index=True)
    features = db.Column(db.Text)            # JSON of the flow features

    def to_dict(self):
        return {"id": self.id, "timestamp": self.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                "src_ip": self.src_ip, "dst_ip": self.dst_ip, "protocol": self.protocol,
                "attack_type": self.attack_type, "probability": self.probability,
                "severity": self.severity, "features": json.loads(self.features or "{}")}


class Alert(db.Model):
    __tablename__ = "alerts"
    id = db.Column(db.Integer, primary_key=True)
    attack_log_id = db.Column(db.Integer, db.ForeignKey("attack_logs.id"), nullable=False)
    severity = db.Column(db.String(16))
    message = db.Column(db.String(255))
    acknowledged = db.Column(db.Boolean, default=False, index=True)
    created_at = db.Column(db.DateTime, default=utcnow, index=True)
    attack_log = db.relationship("AttackLog", backref="alerts")

    def to_dict(self):
        return {"id": self.id, "severity": self.severity, "message": self.message,
                "acknowledged": self.acknowledged, "src_ip": self.attack_log.src_ip,
                "created_at": self.created_at.strftime("%Y-%m-%d %H:%M:%S")}


class MonitorStatus(db.Model):
    __tablename__ = "monitor_status"
    id = db.Column(db.Integer, primary_key=True)
    interface = db.Column(db.String(128))
    status = db.Column(db.String(255), default="never connected")
    last_heartbeat = db.Column(db.DateTime)
    total_flows = db.Column(db.Integer, default=0)
    total_attacks = db.Column(db.Integer, default=0)
