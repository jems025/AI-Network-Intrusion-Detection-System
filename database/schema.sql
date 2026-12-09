-- MySQL schema (SQLAlchemy also creates these automatically on first run).
-- Run:  mysql -u root -p < database/schema.sql
CREATE DATABASE IF NOT EXISTS nids_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'nids_user'@'localhost' IDENTIFIED BY 'nids_password';  -- change this!
GRANT ALL PRIVILEGES ON nids_db.* TO 'nids_user'@'localhost';
USE nids_db;

CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(64) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS attack_logs (
  id INT AUTO_INCREMENT PRIMARY KEY,
  timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
  src_ip VARCHAR(64), dst_ip VARCHAR(64), protocol VARCHAR(16),
  attack_type VARCHAR(64), probability FLOAT, severity VARCHAR(16),
  features TEXT,
  INDEX idx_ts (timestamp), INDEX idx_src (src_ip),
  INDEX idx_type (attack_type), INDEX idx_sev (severity)
);

CREATE TABLE IF NOT EXISTS alerts (
  id INT AUTO_INCREMENT PRIMARY KEY,
  attack_log_id INT NOT NULL,
  severity VARCHAR(16), message VARCHAR(255),
  acknowledged BOOLEAN DEFAULT FALSE,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_ack (acknowledged), INDEX idx_created (created_at),
  FOREIGN KEY (attack_log_id) REFERENCES attack_logs(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS monitor_status (
  id INT PRIMARY KEY,
  interface VARCHAR(128), status VARCHAR(255) DEFAULT 'never connected',
  last_heartbeat DATETIME, total_flows INT DEFAULT 0, total_attacks INT DEFAULT 0
);
