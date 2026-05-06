-- IDS 数据库表结构 (MySQL版本)

-- 创建数据库（如果不存在）
CREATE DATABASE IF NOT EXISTS ids_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE ids_db;

-- 1. 警报记录表
CREATE TABLE IF NOT EXISTS alerts (
    id INT PRIMARY KEY AUTO_INCREMENT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    source_ip VARCHAR(45) NOT NULL,
    target_ip VARCHAR(45),
    attack_type VARCHAR(50) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    confidence DECIMAL(3,2),
    details TEXT,
    request_method VARCHAR(10),
    request_url VARCHAR(500),
    request_headers TEXT,
    request_body TEXT,
    response_status INT,
    response_headers TEXT,
    response_body TEXT,
    blocked TINYINT(1) DEFAULT 0,
    site_id INT,
    INDEX idx_alerts_timestamp (timestamp),
    INDEX idx_alerts_source_ip (source_ip),
    INDEX idx_alerts_attack_type (attack_type),
    INDEX idx_alerts_site_id (site_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 2. 规则表
CREATE TABLE IF NOT EXISTS rules (
    id INT PRIMARY KEY AUTO_INCREMENT,
    name VARCHAR(100) NOT NULL UNIQUE,
    type VARCHAR(20) NOT NULL,
    pattern TEXT NOT NULL,
    enabled TINYINT(1) DEFAULT 1,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 3. 封禁IP表
CREATE TABLE IF NOT EXISTS blocked_ips (
    id INT PRIMARY KEY AUTO_INCREMENT,
    ip VARCHAR(45) NOT NULL UNIQUE,
    blocked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME NOT NULL,
    reason TEXT,
    alert_count INT DEFAULT 0,
    INDEX idx_blocked_ips_ip (ip),
    INDEX idx_blocked_ips_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 4. 统计表
CREATE TABLE IF NOT EXISTS statistics (
    id INT PRIMARY KEY AUTO_INCREMENT,
    date DATE NOT NULL,
    total_requests INT DEFAULT 0,
    total_attacks INT DEFAULT 0,
    sql_injection INT DEFAULT 0,
    xss INT DEFAULT 0,
    ddos INT DEFAULT 0,
    brute_force INT DEFAULT 0,
    other_attacks INT DEFAULT 0,
    blocked_ips INT DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 5. 用户表
CREATE TABLE IF NOT EXISTS users (
    id INT PRIMARY KEY AUTO_INCREMENT,
    username VARCHAR(50) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    email VARCHAR(100),
    role VARCHAR(20) NOT NULL DEFAULT 'viewer',
    is_active TINYINT(1) DEFAULT 1,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    last_login DATETIME,
    INDEX idx_users_username (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 6. 网站管理表
CREATE TABLE IF NOT EXISTS sites (
    id INT PRIMARY KEY AUTO_INCREMENT,
    name VARCHAR(100) NOT NULL,
    domain VARCHAR(255) NOT NULL,
    port INT NOT NULL DEFAULT 80,
    listen_port INT NOT NULL UNIQUE,
    backend_url VARCHAR(500) NOT NULL,
    enabled TINYINT(1) DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_sites_domain (domain),
    INDEX idx_sites_enabled (enabled)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 7. 网站配置表
CREATE TABLE IF NOT EXISTS site_configs (
    id INT PRIMARY KEY AUTO_INCREMENT,
    site_id INT NOT NULL,
    config_key VARCHAR(100) NOT NULL,
    config_value TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_site_configs_site_id (site_id),
    INDEX idx_site_configs_key (config_key),
    UNIQUE KEY uk_site_config (site_id, config_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 8. 操作审计日志表
CREATE TABLE IF NOT EXISTS audit_logs (
    id INT PRIMARY KEY AUTO_INCREMENT,
    user_id INT,
    action VARCHAR(50) NOT NULL,
    resource VARCHAR(255),
    details TEXT,
    ip_address VARCHAR(45),
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_audit_logs_user_id (user_id),
    INDEX idx_audit_logs_timestamp (timestamp),
    INDEX idx_audit_logs_action (action)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 启用外键检查
SET FOREIGN_KEY_CHECKS = 1;
