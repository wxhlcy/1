# -*- coding: utf-8 -*-
"""
IDS 配置文件
"""

import os

# 基础路径
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# 代理配置
PROXY_CONFIG = {
    'listen_host': '127.0.0.1',
    'listen_port': 8080,  # IDS监听端口
    'web_port': 5000,
    # 要防护的后端网站地址
    'backend_url': 'http://192.168.1.1:80',  # 你的真实网站地址（还是80端口）
}

# 数据库配置 - 支持MySQL和SQLite
DATABASE = {
    'type': 'sqlite',  # 'mysql' 或 'sqlite'
    'mysql': {
        'host': '127.0.0.1',
        'port': 3306,
        'user': 'root',
        'password': 'root',
        'database': 'ids_db',
        'charset': 'utf8mb4',
    },
    'sqlite': {
        'path': os.path.join(BASE_DIR, 'database', 'ids.db'),
    }
}

# 规则配置
RULES = {
    'default_rules': os.path.join(BASE_DIR, 'rules', 'default_rules.yaml'),
    'custom_rules': os.path.join(BASE_DIR, 'rules', 'custom_rules.yaml'),
}

# 检测配置
DETECTION = {
    'enabled_analyzers': ['sql_injection', 'xss', 'command_injection', 'ml_detection'],
    'confidence_threshold': 0.6,  # 降低阈值以捕获更多攻击
    'use_ml': True,  # 是否使用机器学习检测
    'ml_model_path': os.path.join(BASE_DIR, 'models', 'ids_random_forest.joblib'),
    'ml_model_type': 'random_forest',  # 'random_forest', 'xgboost', 'mlp'
    'ml_confidence_threshold': 0.6,
}

# IP封禁配置
IP_BLOCKER = {
    'auto_block': False,
    'block_duration': 3600,
    'threshold': 50,
    'blocklist_file': os.path.join(BASE_DIR, 'database', 'blocklist.txt'),
}

# 日志配置
LOGGING = {
    'level': 'INFO',
    'log_file': os.path.join(BASE_DIR, 'ids.log'),
}

# Web界面配置
WEB = {
    'secret_key': 'your-secret-key-change-this-in-production',
    'debug': False,
    'pagination_per_page': 50,
    'session_lifetime': 604800,  # 7天（秒）
}

# 用户认证配置
AUTH = {
    'default_admin': {
        'username': 'admin',
        'password': 'admin123',
        'email': 'admin@localhost',
        'role': 'admin'
    },
    'min_password_length': 6,
    'max_login_attempts': 5,
    'lockout_duration': 900  # 15分钟
}
