# -*- coding: utf-8 -*-
"""
数据库管理模块 - 支持MySQL和SQLite
"""

import sqlite3
import json
import hashlib
from datetime import datetime, timedelta
from contextlib import contextmanager
from config import DATABASE
from werkzeug.security import check_password_hash, generate_password_hash

try:
    import pymysql
    MYSQL_AVAILABLE = True
except ImportError:
    MYSQL_AVAILABLE = False


class DatabaseManager:
    """数据库管理器"""

    def __init__(self, db_config=None):
        self.db_type = DATABASE.get('type', 'sqlite')

        if self.db_type == 'mysql':
            self._init_mysql(db_config)
        else:
            self._init_sqlite()

        self._init_database()

    def _init_mysql(self, db_config=None):
        """初始化MySQL连接配置"""
        if not MYSQL_AVAILABLE:
            raise ImportError("pymysql is required for MySQL support. Install with: pip install pymysql")

        config = db_config or DATABASE['mysql']
        self.mysql_config = config
        self.mysql_schema_path = None

    def _init_sqlite(self):
        """初始化SQLite配置"""
        self.sqlite_path = DATABASE['sqlite']['path']

    @contextmanager
    def get_connection(self):
        """获取数据库连接（上下文管理器）"""
        if self.db_type == 'mysql':
            conn = pymysql.connect(
                host=self.mysql_config['host'],
                port=self.mysql_config['port'],
                user=self.mysql_config['user'],
                password=self.mysql_config['password'],
                database=self.mysql_config['database'],
                charset=self.mysql_config['charset'],
                cursorclass=pymysql.cursors.DictCursor
            )
        else:
            conn = sqlite3.connect(self.sqlite_path)
            conn.row_factory = sqlite3.Row

        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _now(self):
        """获取当前时间（适配不同数据库）"""
        return datetime.now()

    def _get_date_filter(self):
        """获取日期过滤语句（适配不同数据库）"""
        if self.db_type == 'mysql':
            return "DATE(timestamp) = CURDATE()"
        else:
            return "DATE(timestamp) = DATE('now', 'localtime')"

    def _get_datetime_filter(self):
        """获取日期时间过滤语句（适配不同数据库）"""
        if self.db_type == 'mysql':
            return "expires_at > NOW()"
        else:
            return "expires_at > datetime('now')"

    def _init_database(self):
        """初始化数据库表"""
        if self.db_type == 'mysql':
            self._init_mysql_database()
        else:
            self._init_sqlite_database()

    def _init_sqlite_database(self):
        """初始化SQLite数据库"""
        schema_path = __file__.replace('db_manager.py', 'schema.sql')
        with open(schema_path, 'r', encoding='utf-8') as f:
            schema = f.read()

        with self.get_connection() as conn:
            self._migrate_sqlite_existing_tables(conn)
            conn.executescript(schema)
            self._ensure_alert_columns(conn)

    def _migrate_sqlite_existing_tables(self, conn):
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'alerts'")
        if cursor.fetchone():
            self._ensure_alert_columns(conn)

    def _ensure_alert_columns(self, conn):
        """补齐旧数据库缺失的告警字段"""
        cursor = conn.cursor()

        if self.db_type == 'mysql':
            cursor.execute("SHOW COLUMNS FROM alerts")
            existing_columns = set()
            for row in cursor.fetchall():
                existing_columns.add(row['Field'] if isinstance(row, dict) else row[0])
            column_defs = {
                'site_id': 'INT',
                'response_status': 'INT',
                'response_headers': 'TEXT',
                'response_body': 'TEXT',
            }
            for column, definition in column_defs.items():
                if column not in existing_columns:
                    cursor.execute(f"ALTER TABLE alerts ADD COLUMN {column} {definition}")
        else:
            cursor.execute("PRAGMA table_info(alerts)")
            existing_columns = {row['name'] for row in cursor.fetchall()}
            column_defs = {
                'site_id': 'INTEGER',
                'response_status': 'INTEGER',
                'response_headers': 'TEXT',
                'response_body': 'TEXT',
            }
            for column, definition in column_defs.items():
                if column not in existing_columns:
                    cursor.execute(f"ALTER TABLE alerts ADD COLUMN {column} {definition}")

    def _init_mysql_database(self):
        """初始化MySQL数据库"""
        import pymysql.err
        import subprocess
        import os

        # 首先检查数据库和表是否已存在
        try:
            with pymysql.connect(
                host=self.mysql_config['host'],
                port=self.mysql_config['port'],
                user=self.mysql_config['user'],
                password=self.mysql_config['password'],
                charset=self.mysql_config['charset']
            ) as conn:
                with conn.cursor() as cursor:
                    # 检查数据库是否存在
                    cursor.execute(f"SHOW DATABASES LIKE '{self.mysql_config['database']}'")
                    if cursor.fetchone():
                        # 数据库存在，检查关键表是否存在
                        conn.select_db(self.mysql_config['database'])
                        cursor.execute("SHOW TABLES LIKE 'users'")
                        if cursor.fetchone():
                            # users表已存在，说明已经初始化过了，只补齐可能缺失的新增字段
                            print("[OK] 数据库已初始化，检查字段兼容性")
                            self._ensure_alert_columns(conn)
                            return
        except Exception as e:
            print(f"[WARNING] 检查数据库状态失败: {e}")

        schema_path = __file__.replace('db_manager.py', 'mysql_schema.sql')

        # 方法1: 尝试用 mysql 命令导入（最可靠）
        try:
            mysql_cmd = [
                'mysql',
                f'-h{self.mysql_config["host"]}',
                f'-P{self.mysql_config["port"]}',
                f'-u{self.mysql_config["user"]}',
                f'-p{self.mysql_config["password"]}',
                schema_path
            ]
            result = subprocess.run(mysql_cmd, capture_output=True, text=True)
            if result.returncode == 0:
                print("[OK] 数据库初始化成功")
                return
        except FileNotFoundError:
            pass  # mysql 命令不存在，尝试方法2
        except Exception as e:
            print(f"[WARNING] MySQL命令导入失败: {e}")

        # 方法2: 用 Python 执行 SQL
        try:
            # 先创建数据库
            with pymysql.connect(
                host=self.mysql_config['host'],
                port=self.mysql_config['port'],
                user=self.mysql_config['user'],
                password=self.mysql_config['password'],
                charset=self.mysql_config['charset']
            ) as conn:
                with conn.cursor() as cursor:
                    cursor.execute(f"CREATE DATABASE IF NOT EXISTS {self.mysql_config['database']} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")

            # 连接到数据库执行所有语句
            with pymysql.connect(
                host=self.mysql_config['host'],
                port=self.mysql_config['port'],
                user=self.mysql_config['user'],
                password=self.mysql_config['password'],
                database=self.mysql_config['database'],
                charset=self.mysql_config['charset']
            ) as conn:
                with conn.cursor() as cursor:
                    # 读取整个SQL文件并逐条执行
                    with open(schema_path, 'r', encoding='utf-8') as f:
                        sql = f.read()

                    # 分割SQL语句
                    statements = []
                    current = []
                    for line in sql.split('\n'):
                        line = line.strip()
                        if not line or line.startswith('--'):
                            continue
                        current.append(line)
                        if line.endswith(';'):
                            statement = ' '.join(current)
                            statements.append(statement)
                            current = []

                    # 执行每条语句
                    for statement in statements:
                        if statement:
                            try:
                                cursor.execute(statement)
                            except pymysql.err.OperationalError as e:
                                if e.args[0] == 1050:  # 表已存在
                                    continue
                                elif e.args[0] == 1061:  # 键已存在
                                    continue
                                print(f"[WARNING] SQL执行失败: {e}")
                                print(f"  语句: {statement[:100]}...")
                            except Exception as e:
                                print(f"[WARNING] SQL执行失败: {e}")
                                print(f"  语句: {statement[:100]}...")

                    self._ensure_alert_columns(conn)

            print("[OK] 数据库初始化成功")
        except Exception as e:
            print(f"[ERROR] 数据库初始化失败: {e}")

    def insert_alert(self, alert_data):
        """插入警报记录"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                headers_json = json.dumps(alert_data.get('request_headers', {}))
                response_headers_json = json.dumps(alert_data.get('response_headers', {}))
                blocked = 1 if alert_data.get('blocked', False) else 0
            else:
                headers_json = json.dumps(alert_data.get('request_headers', {}))
                response_headers_json = json.dumps(alert_data.get('response_headers', {}))
                blocked = alert_data.get('blocked', False)

            placeholder = '%s' if self.db_type == 'mysql' else '?'
            cursor.execute(f"""
                INSERT INTO alerts (
                    source_ip, target_ip, attack_type, severity,
                    confidence, details, request_method, request_url,
                    request_headers, request_body, blocked,
                    response_status, response_headers, response_body
                ) VALUES ({', '.join([placeholder] * 14)})
            """, (
                alert_data.get('source_ip'),
                alert_data.get('target_ip'),
                alert_data.get('attack_type'),
                alert_data.get('severity'),
                alert_data.get('confidence'),
                alert_data.get('details'),
                alert_data.get('request_method'),
                alert_data.get('request_url'),
                headers_json,
                alert_data.get('request_body'),
                blocked,
                alert_data.get('response_status'),
                response_headers_json,
                alert_data.get('response_body', '')
            ))
            return cursor.lastrowid

    def get_recent_alerts(self, limit=50, severity=None, attack_type=None):
        """获取最近的警报记录"""
        param_placeholder = '%s' if self.db_type == 'mysql' else '?'
        query = f"SELECT * FROM alerts WHERE 1=1"
        params = []

        if severity:
            query += f" AND severity = {param_placeholder}"
            params.append(severity)

        if attack_type:
            query += f" AND attack_type = {param_placeholder}"
            params.append(attack_type)

        query += f" ORDER BY timestamp DESC LIMIT {param_placeholder}"
        params.append(limit)

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            if self.db_type == 'mysql':
                return cursor.fetchall()
            return [dict(row) for row in cursor.fetchall()]

    def delete_alert(self, alert_id):
        """删除警报"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("DELETE FROM alerts WHERE id = %s", (alert_id,))
            else:
                cursor.execute("DELETE FROM alerts WHERE id = ?", (alert_id,))

            return cursor.rowcount > 0

    def update_alerts_block_status_by_ip(self, ip, blocked):
        """更新指定IP关联警报的封禁状态"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            blocked_value = 1 if blocked else 0

            if self.db_type == 'mysql':
                cursor.execute("UPDATE alerts SET blocked = %s WHERE source_ip = %s", (blocked_value, ip))
            else:
                cursor.execute("UPDATE alerts SET blocked = ? WHERE source_ip = ?", (blocked_value, ip))

            return cursor.rowcount

    def block_ip(self, ip, reason=None, duration_hours=1):
        """封禁IP"""
        expires_at = datetime.now() + timedelta(hours=duration_hours)

        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                # MySQL语法
                cursor.execute("SELECT id FROM blocked_ips WHERE ip = %s", (ip,))
            else:
                cursor.execute("SELECT id FROM blocked_ips WHERE ip = ?", (ip,))

            existing = cursor.fetchone()

            if existing:
                if self.db_type == 'mysql':
                    cursor.execute("""
                        UPDATE blocked_ips
                        SET expires_at = %s, alert_count = alert_count + 1, reason = %s
                        WHERE ip = %s
                    """, (expires_at, reason, ip))
                else:
                    cursor.execute("""
                        UPDATE blocked_ips
                        SET expires_at = ?, alert_count = alert_count + 1, reason = ?
                        WHERE ip = ?
                    """, (expires_at, reason, ip))
            else:
                if self.db_type == 'mysql':
                    cursor.execute("""
                        INSERT INTO blocked_ips (ip, expires_at, reason)
                        VALUES (%s, %s, %s)
                    """, (ip, expires_at, reason))
                else:
                    cursor.execute("""
                        INSERT INTO blocked_ips (ip, expires_at, reason)
                        VALUES (?, ?, ?)
                    """, (ip, expires_at, reason))

            if self.db_type == 'mysql':
                cursor.execute("UPDATE alerts SET blocked = %s WHERE source_ip = %s", (1, ip))
            else:
                cursor.execute("UPDATE alerts SET blocked = ? WHERE source_ip = ?", (1, ip))

        return True

    def is_ip_blocked(self, ip):
        """检查IP是否被封禁"""
        now = self._now()

        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("""
                    SELECT id FROM blocked_ips
                    WHERE ip = %s AND expires_at > %s
                """, (ip, now))
            else:
                cursor.execute("""
                    SELECT id FROM blocked_ips
                    WHERE ip = ? AND expires_at > ?
                """, (ip, now))

            return cursor.fetchone() is not None

    def unblock_ip(self, ip):
        """解封IP"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("DELETE FROM blocked_ips WHERE ip = %s", (ip,))
            else:
                cursor.execute("DELETE FROM blocked_ips WHERE ip = ?", (ip,))

            deleted = cursor.rowcount > 0
            if deleted:
                if self.db_type == 'mysql':
                    cursor.execute("UPDATE alerts SET blocked = %s WHERE source_ip = %s", (0, ip))
                else:
                    cursor.execute("UPDATE alerts SET blocked = ? WHERE source_ip = ?", (0, ip))

            return deleted

    def get_blocked_ips(self):
        """获取所有被封禁的IP"""
        datetime_filter = self._get_datetime_filter()

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(f"""
                SELECT * FROM blocked_ips
                WHERE {datetime_filter}
                ORDER BY blocked_at DESC
            """)

            if self.db_type == 'mysql':
                return cursor.fetchall()
            return [dict(row) for row in cursor.fetchall()]

    def cleanup_expired_blocks(self):
        """清理过期的封禁记录"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("DELETE FROM blocked_ips WHERE expires_at <= NOW()")
            else:
                cursor.execute("DELETE FROM blocked_ips WHERE expires_at <= datetime('now')")

            return cursor.rowcount

    def get_statistics(self, days=7):
        """获取统计数据"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            # 总警报数
            cursor.execute("SELECT COUNT(*) as count FROM alerts")
            result = cursor.fetchone()
            total_alerts = result['count'] if isinstance(result, dict) else result[0]

            # 按类型统计
            cursor.execute("""
                SELECT attack_type, COUNT(*) as count
                FROM alerts
                GROUP BY attack_type
            """)
            by_type = {row['attack_type']: row['count'] for row in cursor.fetchall()}

            # 今日攻击数
            cursor.execute(f"SELECT COUNT(*) as count FROM alerts WHERE {self._get_date_filter()}")
            result = cursor.fetchone()
            today_alerts = result['count'] if isinstance(result, dict) else result[0]

            # 当前封禁IP数
            cursor.execute(f"SELECT COUNT(*) as count FROM blocked_ips WHERE {self._get_datetime_filter()}")
            result = cursor.fetchone()
            blocked_count = result['count'] if isinstance(result, dict) else result[0]

            if self.db_type == 'mysql':
                cursor.execute("""
                    SELECT DATE_FORMAT(timestamp, '%%Y-%%m-%%d %%H:00') as hour, COUNT(*) as count
                    FROM alerts
                    WHERE timestamp >= DATE_SUB(NOW(), INTERVAL 23 HOUR)
                    GROUP BY hour
                    ORDER BY hour
                """)
            else:
                cursor.execute("""
                    SELECT strftime('%Y-%m-%d %H:00', timestamp) as hour, COUNT(*) as count
                    FROM alerts
                    WHERE timestamp >= datetime('now', '-23 hours', 'localtime')
                    GROUP BY hour
                    ORDER BY hour
                """)
            trend_rows = cursor.fetchall()
            trend_counts = {row['hour']: row['count'] for row in trend_rows}
            current_hour = datetime.now().replace(minute=0, second=0, microsecond=0)
            trend = []
            for i in range(23, -1, -1):
                hour = current_hour - timedelta(hours=i)
                key = hour.strftime('%Y-%m-%d %H:00')
                trend.append({
                    'label': hour.strftime('%H:00'),
                    'count': trend_counts.get(key, 0)
                })

            return {
                'total_alerts': total_alerts,
                'today_alerts': today_alerts,
                'by_type': by_type,
                'blocked_count': blocked_count,
                'trend': trend
            }

    def get_alerts_by_ip(self, ip, limit=10):
        """获取特定IP的警报记录"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("""
                    SELECT * FROM alerts
                    WHERE source_ip = %s
                    ORDER BY timestamp DESC
                    LIMIT %s
                """, (ip, limit))
                return cursor.fetchall()
            else:
                cursor.execute("""
                    SELECT * FROM alerts
                    WHERE source_ip = ?
                    ORDER BY timestamp DESC
                    LIMIT ?
                """, (ip, limit))
                return [dict(row) for row in cursor.fetchall()]

    def insert_rule(self, name, rule_type, pattern, enabled=True):
        """插入检测规则"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                enabled_val = 1 if enabled else 0
                cursor.execute("""
                    INSERT INTO rules (name, type, pattern, enabled)
                    VALUES (%s, %s, %s, %s)
                """, (name, rule_type, pattern, enabled_val))
            else:
                cursor.execute("""
                    INSERT INTO rules (name, type, pattern, enabled)
                    VALUES (?, ?, ?, ?)
                """, (name, rule_type, pattern, 1 if enabled else 0))

            return cursor.lastrowid

    def get_rules(self, enabled_only=True):
        """获取所有规则"""
        query = "SELECT * FROM rules"
        if enabled_only:
            query += " WHERE enabled = 1"

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query + " ORDER BY id")

            if self.db_type == 'mysql':
                return cursor.fetchall()
            return [dict(row) for row in cursor.fetchall()]

    def update_rule_status(self, rule_id, enabled):
        """更新规则状态"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("""
                    UPDATE rules SET enabled = %s WHERE id = %s
                """, (1 if enabled else 0, rule_id))
            else:
                cursor.execute("""
                    UPDATE rules SET enabled = ? WHERE id = ?
                """, (1 if enabled else 0, rule_id))

            return cursor.rowcount > 0

    def delete_rule(self, rule_id):
        """删除规则"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("DELETE FROM rules WHERE id = %s", (rule_id,))
            else:
                cursor.execute("DELETE FROM rules WHERE id = ?", (rule_id,))

            return cursor.rowcount > 0

    def _hash_password(self, password: str) -> str:
        """生成安全密码哈希"""
        return generate_password_hash(password)

    def _verify_password_hash(self, stored_hash: str, password: str) -> bool:
        """兼容新哈希和旧 SHA256 哈希"""
        if not stored_hash:
            return False
        if stored_hash == hashlib.sha256(password.encode()).hexdigest():
            return True
        try:
            return check_password_hash(stored_hash, password)
        except ValueError:
            return False

    def _upgrade_user_password_hash(self, user_id: int, password: str):
        """旧 SHA256 登录成功后升级为安全哈希"""
        new_hash = self._hash_password(password)
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if self.db_type == 'mysql':
                cursor.execute("UPDATE users SET password_hash = %s WHERE id = %s", (new_hash, user_id))
            else:
                cursor.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, user_id))

    # ========== 用户管理 ==========

    def create_user(self, username: str, password: str, email: str = None,
                    role: str = 'viewer') -> int:
        """创建用户"""
        password_hash = self._hash_password(password)

        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("""
                    INSERT INTO users (username, password_hash, email, role)
                    VALUES (%s, %s, %s, %s)
                """, (username, password_hash, email, role))
            else:
                cursor.execute("""
                    INSERT INTO users (username, password_hash, email, role)
                    VALUES (?, ?, ?, ?)
                """, (username, password_hash, email, role))

            return cursor.lastrowid

    def verify_user(self, username: str, password: str) -> dict:
        """验证用户登录"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("""
                    SELECT * FROM users WHERE username = %s AND is_active = 1
                """, (username,))
            else:
                cursor.execute("""
                    SELECT * FROM users WHERE username = ? AND is_active = 1
                """, (username,))

            result = cursor.fetchone()
            user = dict(result) if result else None

        if not user or not self._verify_password_hash(user.get('password_hash'), password):
            return None

        if user['password_hash'] == hashlib.sha256(password.encode()).hexdigest():
            self._upgrade_user_password_hash(user['id'], password)
            user['password_hash'] = self._hash_password(password)

        return user

    def get_user(self, user_id: int) -> dict:
        """获取用户信息"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
            else:
                cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))

            result = cursor.fetchone()
            return dict(result) if result else None

    def get_user_by_username(self, username: str) -> dict:
        """根据用户名获取用户"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("SELECT * FROM users WHERE username = %s", (username,))
            else:
                cursor.execute("SELECT * FROM users WHERE username = ?", (username,))

            result = cursor.fetchone()
            return dict(result) if result else None

    def get_all_users(self) -> list:
        """获取所有用户"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM users ORDER BY created_at DESC")

            if self.db_type == 'mysql':
                return cursor.fetchall()
            return [dict(row) for row in cursor.fetchall()]

    def update_user(self, user_id: int, **kwargs) -> bool:
        """更新用户信息"""
        allowed_fields = ['email', 'role', 'is_active', 'password']
        updates = []
        params = []

        for field, value in kwargs.items():
            if field in allowed_fields:
                if field == 'password':
                    value = self._hash_password(value)
                    field = 'password_hash'
                updates.append(f"{field} = %s" if self.db_type == 'mysql' else f"{field} = ?")
                params.append(value)

        if not updates:
            return False

        params.append(user_id)
        query = f"UPDATE users SET {', '.join(updates)} WHERE id = %s" if self.db_type == 'mysql' else f"UPDATE users SET {', '.join(updates)} WHERE id = ?"

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            return cursor.rowcount > 0

    def update_last_login(self, user_id: int):
        """更新用户最后登录时间"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("UPDATE users SET last_login = NOW() WHERE id = %s", (user_id,))
            else:
                cursor.execute("UPDATE users SET last_login = datetime('now') WHERE id = ?", (user_id,))

    def delete_user(self, user_id: int) -> bool:
        """删除用户"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("DELETE FROM users WHERE id = %s", (user_id,))
            else:
                cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))

            return cursor.rowcount > 0

    # ========== 网站管理 ==========

    def create_site(self, name: str, domain: str, port: int, listen_port: int,
                    backend_url: str) -> int:
        """创建网站"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("""
                    INSERT INTO sites (name, domain, port, listen_port, backend_url)
                    VALUES (%s, %s, %s, %s, %s)
                """, (name, domain, port, listen_port, backend_url))
            else:
                cursor.execute("""
                    INSERT INTO sites (name, domain, port, listen_port, backend_url)
                    VALUES (?, ?, ?, ?, ?)
                """, (name, domain, port, listen_port, backend_url))

            return cursor.lastrowid

    def get_sites(self, enabled_only: bool = False) -> list:
        """获取网站列表"""
        query = "SELECT * FROM sites"
        if enabled_only:
            query += " WHERE enabled = 1"
        query += " ORDER BY created_at DESC"

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query)

            if self.db_type == 'mysql':
                return cursor.fetchall()
            return [dict(row) for row in cursor.fetchall()]

    def get_site(self, site_id: int) -> dict:
        """获取单个网站信息"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("SELECT * FROM sites WHERE id = %s", (site_id,))
            else:
                cursor.execute("SELECT * FROM sites WHERE id = ?", (site_id,))

            result = cursor.fetchone()
            return dict(result) if result else None

    def get_site_by_port(self, listen_port: int) -> dict:
        """根据监听端口获取网站"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("SELECT * FROM sites WHERE listen_port = %s", (listen_port,))
            else:
                cursor.execute("SELECT * FROM sites WHERE listen_port = ?", (listen_port,))

            result = cursor.fetchone()
            return dict(result) if result else None

    def update_site(self, site_id: int, **kwargs) -> bool:
        """更新网站信息"""
        allowed_fields = ['name', 'domain', 'port', 'listen_port', 'backend_url', 'enabled']
        updates = []
        params = []

        for field, value in kwargs.items():
            if field in allowed_fields:
                updates.append(f"{field} = %s" if self.db_type == 'mysql' else f"{field} = ?")
                params.append(value)

        if not updates:
            return False

        params.append(site_id)
        now_func = 'NOW()' if self.db_type == 'mysql' else "datetime('now')"
        query = f"UPDATE sites SET {', '.join(updates)}, updated_at = {now_func} WHERE id = %s" if self.db_type == 'mysql' else f"UPDATE sites SET {', '.join(updates)}, updated_at = datetime('now') WHERE id = ?"

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            return cursor.rowcount > 0

    def delete_site(self, site_id: int) -> bool:
        """删除网站"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("DELETE FROM sites WHERE id = %s", (site_id,))
            else:
                cursor.execute("DELETE FROM sites WHERE id = ?", (site_id,))

            return cursor.rowcount > 0

    # ========== 网站配置管理 ==========

    def set_site_config(self, site_id: int, config_key: str, config_value: str) -> bool:
        """设置网站配置"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("""
                    INSERT INTO site_configs (site_id, config_key, config_value)
                    VALUES (%s, %s, %s)
                    ON DUPLICATE KEY UPDATE config_value = %s, updated_at = NOW()
                """, (site_id, config_key, config_value, config_value))
            else:
                cursor.execute("""
                    INSERT INTO site_configs (site_id, config_key, config_value)
                    VALUES (?, ?, ?)
                    ON CONFLICT(site_id, config_key) DO UPDATE SET
                    config_value = excluded.config_value, updated_at = datetime('now')
                """, (site_id, config_key, config_value))

            return cursor.rowcount > 0

    def get_site_config(self, site_id: int, config_key: str) -> str:
        """获取网站配置"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("""
                    SELECT config_value FROM site_configs
                    WHERE site_id = %s AND config_key = %s
                """, (site_id, config_key))
            else:
                cursor.execute("""
                    SELECT config_value FROM site_configs
                    WHERE site_id = ? AND config_key = ?
                """, (site_id, config_key))

            result = cursor.fetchone()
            return result['config_value'] if result else None

    def get_all_site_configs(self, site_id: int) -> dict:
        """获取网站所有配置"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("""
                    SELECT config_key, config_value FROM site_configs
                    WHERE site_id = %s
                """, (site_id,))
            else:
                cursor.execute("""
                    SELECT config_key, config_value FROM site_configs
                    WHERE site_id = ?
                """, (site_id,))

            results = cursor.fetchall()
            return {row['config_key']: row['config_value'] for row in results}

    def delete_site_config(self, site_id: int, config_key: str) -> bool:
        """删除网站配置"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("""
                    DELETE FROM site_configs WHERE site_id = %s AND config_key = %s
                """, (site_id, config_key))
            else:
                cursor.execute("""
                    DELETE FROM site_configs WHERE site_id = ? AND config_key = ?
                """, (site_id, config_key))

            return cursor.rowcount > 0

    # ========== 审计日志 ==========

    def add_audit_log(self, user_id: int, action: str, resource: str = None,
                      details: str = None, ip_address: str = None) -> int:
        """添加审计日志"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            if self.db_type == 'mysql':
                cursor.execute("""
                    INSERT INTO audit_logs (user_id, action, resource, details, ip_address)
                    VALUES (%s, %s, %s, %s, %s)
                """, (user_id, action, resource, details, ip_address))
            else:
                cursor.execute("""
                    INSERT INTO audit_logs (user_id, action, resource, details, ip_address)
                    VALUES (?, ?, ?, ?, ?)
                """, (user_id, action, resource, details, ip_address))

            return cursor.lastrowid

    def get_audit_logs(self, limit: int = 100, user_id: int = None,
                       action: str = None) -> list:
        """获取审计日志"""
        query = "SELECT * FROM audit_logs WHERE 1=1"
        params = []

        if user_id:
            query += " AND user_id = %s" if self.db_type == 'mysql' else " AND user_id = ?"
            params.append(user_id)

        if action:
            query += " AND action = %s" if self.db_type == 'mysql' else " AND action = ?"
            params.append(action)

        query += " ORDER BY timestamp DESC"
        query += " LIMIT %s" if self.db_type == 'mysql' else " LIMIT ?"
        params.append(limit)

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)

            if self.db_type == 'mysql':
                return cursor.fetchall()
            return [dict(row) for row in cursor.fetchall()]

    # ========== 统计增强 ==========

    def get_site_statistics(self, site_id: int, days: int = 7) -> dict:
        """获取网站统计信息"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            # 总警报数
            if self.db_type == 'mysql':
                cursor.execute("SELECT COUNT(*) as count FROM alerts WHERE site_id = %s", (site_id,))
            else:
                cursor.execute("SELECT COUNT(*) as count FROM alerts WHERE site_id = ?", (site_id,))

            result = cursor.fetchone()
            total_alerts = result['count'] if isinstance(result, dict) else result[0]

            # 按类型统计
            if self.db_type == 'mysql':
                cursor.execute("""
                    SELECT attack_type, COUNT(*) as count FROM alerts
                    WHERE site_id = %s GROUP BY attack_type
                """, (site_id,))
            else:
                cursor.execute("""
                    SELECT attack_type, COUNT(*) as count FROM alerts
                    WHERE site_id = ? GROUP BY attack_type
                """, (site_id,))

            by_type = {row['attack_type']: row['count'] for row in cursor.fetchall()}

            # 今日攻击数
            if self.db_type == 'mysql':
                cursor.execute(f"""
                    SELECT COUNT(*) as count FROM alerts
                    WHERE site_id = %s AND DATE(timestamp) = CURDATE()
                """, (site_id,))
            else:
                cursor.execute(f"""
                    SELECT COUNT(*) as count FROM alerts
                    WHERE site_id = ? AND DATE(timestamp) = DATE('now', 'localtime')
                """, (site_id,))

            result = cursor.fetchone()
            today_alerts = result['count'] if isinstance(result, dict) else result[0]

            return {
                'total_alerts': total_alerts,
                'today_alerts': today_alerts,
                'by_type': by_type
            }


