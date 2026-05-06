# -*- coding: utf-8 -*-
"""
Flask Web应用 - 入侵检测系统可视化界面
"""

import sys
import os

# 添加项目根目录到路径
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, render_template, request, jsonify, session, redirect, url_for, flash
from database.db_manager import DatabaseManager
from ip_blocker import IPBlocker
from detection.engine import DetectionEngine
from config import WEB, DATABASE, PROXY_CONFIG
from auth import AuthManager, login_required
from auth.decorators import api_login_required
from site_manager import SiteManager
from config_manager import ConfigManager
from config import AUTH
from functools import wraps
from datetime import datetime
import hashlib
import json
from decimal import Decimal


class CustomJSONEncoder:
    """自定义 JSON 编码器，正确处理 datetime 和 Decimal"""

    def __call__(self, obj):
        if isinstance(obj, datetime):
            # 返回 ISO 8601 格式
            return obj.strftime('%Y-%m-%dT%H:%M:%S')
        elif isinstance(obj, Decimal):
            return float(obj)
        raise TypeError(f"Object of type {type(obj)} is not JSON serializable")

app = Flask(__name__)
app.secret_key = WEB['secret_key']
app.debug = WEB['debug']

# Flask 2.3+ 方式设置 JSON 编码器
app.json.default = CustomJSONEncoder()

# Session 配置
app.config['PERMANENT_SESSION_LIFETIME'] = WEB.get('session_lifetime', 604800)  # 7天
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'  # 允许跨子域
app.config['SESSION_COOKIE_HTTPONLY'] = True

# 初始化组件
db_manager = DatabaseManager()
ip_blocker = IPBlocker(db_manager)
detection_engine = DetectionEngine(db_manager)
auth_manager = AuthManager(db_manager)
site_manager = SiteManager(db_manager)
config_manager = ConfigManager(db_manager)


@app.route('/')
@login_required
def index():
    """首页"""
    statistics = db_manager.get_statistics()
    block_stats = ip_blocker.get_statistics()

    return render_template('index.html',
                         statistics=statistics,
                         block_stats=block_stats)


@app.route('/alerts')
@login_required
def alerts():
    """警报页面"""
    page = request.args.get('page', 1, type=int)
    per_page = WEB['pagination_per_page']
    severity = request.args.get('severity')
    attack_type = request.args.get('attack_type')

    alerts = db_manager.get_recent_alerts(limit=per_page * page,
                                         severity=severity,
                                         attack_type=attack_type)

    return render_template('alerts.html',
                         alerts=alerts[:per_page],
                         severity=severity,
                         attack_type=attack_type)


@app.route('/rules')
@login_required
def rules():
    """规则管理页面"""
    rules = db_manager.get_rules(enabled_only=False)

    return render_template('rules.html', rules=rules)


@app.route('/blocked')
@login_required
def blocked():
    """封禁IP页面"""
    blocked_ips = ip_blocker.get_blocked_ips()

    return render_template('blocked.html', blocked_ips=blocked_ips)


@app.route('/login')
def login():
    """登录页面"""
    return render_template('login.html')


@app.route('/logout')
def logout():
    """登出"""
    if 'user_id' in session:
        auth_manager.logout(session['user_id'], request.remote_addr)
    return redirect(url_for('login'))


@app.route('/sites')
@login_required
def sites():
    """网站管理页面"""
    sites = site_manager.get_all_sites_status()
    return render_template('sites.html', sites=sites)


@app.route('/sites/<int:site_id>/config')
@login_required
def site_config(site_id):
    """网站配置页面"""
    site = db_manager.get_site(site_id)
    configs = db_manager.get_all_site_configs(site_id)
    return render_template('site_config.html', site=site, configs=configs)


@app.route('/settings')
@login_required
def settings():
    """系统设置页面"""
    detection_config = config_manager.get_detection_config()
    blocking_config = config_manager.get_blocking_config()
    notification_config = config_manager.get_notification_config()
    monitoring_config = config_manager.get_monitoring_config()

    return render_template('settings.html',
                         detection_config=detection_config,
                         blocking_config=blocking_config,
                         notification_config=notification_config,
                         monitoring_config=monitoring_config)


# API路由

@app.route('/api/statistics')
@api_login_required
def api_statistics():
    """获取统计信息API"""
    statistics = db_manager.get_statistics()
    block_stats = ip_blocker.get_statistics()

    return jsonify({
        'success': True,
        'data': {
            'statistics': statistics,
            'block_stats': block_stats
        }
    })


@app.route('/api/alerts', methods=['GET'])
@api_login_required
def api_get_alerts():
    """获取警报列表API"""
    limit = request.args.get('limit', 50, type=int)
    severity = request.args.get('severity')
    attack_type = request.args.get('attack_type')

    alerts = db_manager.get_recent_alerts(limit=limit,
                                          severity=severity,
                                          attack_type=attack_type)

    return jsonify({
        'success': True,
        'data': alerts
    })


@app.route('/api/alerts/<int:alert_id>', methods=['GET'])
@api_login_required
def api_get_alert(alert_id):
    """获取单个警报详情API"""
    param_placeholder = '%s' if db_manager.db_type == 'mysql' else '?'
    query = f"SELECT * FROM alerts WHERE id = {param_placeholder}"

    with db_manager.get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(query, (alert_id,))
        alert = cursor.fetchone()

        if not alert:
            return jsonify({'success': False, 'message': '警报不存在'}), 404

        alert = dict(alert)

        block_query = f"""
            SELECT reason, blocked_at, expires_at
            FROM blocked_ips
            WHERE ip = {param_placeholder}
            ORDER BY blocked_at DESC
            LIMIT 1
        """
        cursor.execute(block_query, (alert.get('source_ip'),))
        block_info = cursor.fetchone()
        alert['blocked_reason'] = None
        alert['blocked_at'] = None
        alert['blocked_expires_at'] = None
        if block_info:
            block_info = dict(block_info)
            alert['blocked_reason'] = block_info.get('reason')
            alert['blocked_at'] = block_info.get('blocked_at')
            alert['blocked_expires_at'] = block_info.get('expires_at')

        # 解析 JSON 字段
        if alert.get('request_headers'):
            try:
                if isinstance(alert['request_headers'], str):
                    alert['request_headers'] = json.loads(alert['request_headers'])
            except:
                alert['request_headers'] = {}

        if alert.get('response_headers'):
            try:
                if isinstance(alert['response_headers'], str):
                    alert['response_headers'] = json.loads(alert['response_headers'])
            except:
                alert['response_headers'] = {}

        return jsonify({
            'success': True,
            'data': alert
        })


@app.route('/api/alerts/<int:alert_id>', methods=['DELETE'])
@api_login_required
def api_delete_alert(alert_id):
    """删除警报API"""
    success = db_manager.delete_alert(alert_id)

    if success:
        return jsonify({
            'success': True,
            'message': 'Alert deleted successfully'
        })
    else:
        return jsonify({
            'success': False,
            'message': 'Alert not found'
        }), 404


@app.route('/api/rules', methods=['GET'])
@api_login_required
def api_get_rules():
    """获取规则列表API"""
    enabled_only = request.args.get('enabled_only', 'true').lower() == 'true'
    rules = db_manager.get_rules(enabled_only=enabled_only)

    return jsonify({
        'success': True,
        'data': rules
    })


@app.route('/api/rules', methods=['POST'])
@api_login_required
def api_add_rule():
    """添加规则API"""
    data = request.get_json()

    if not data or 'name' not in data or 'type' not in data or 'pattern' not in data:
        return jsonify({
            'success': False,
            'message': 'Missing required fields: name, type, pattern'
        }), 400

    try:
        rule_id = db_manager.insert_rule(
            name=data['name'],
            rule_type=data['type'],
            pattern=data['pattern'],
            enabled=data.get('enabled', True)
        )

        return jsonify({
            'success': True,
            'message': 'Rule added successfully',
            'data': {'id': rule_id}
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'message': str(e)
        }), 500


@app.route('/api/rules/<int:rule_id>', methods=['PUT'])
@api_login_required
def api_update_rule(rule_id):
    """更新规则API"""
    data = request.get_json()

    if 'enabled' in data:
        success = db_manager.update_rule_status(rule_id, data['enabled'])
        if success:
            return jsonify({
                'success': True,
                'message': 'Rule updated successfully'
            })
        else:
            return jsonify({
                'success': False,
                'message': 'Rule not found'
            }), 404

    return jsonify({
        'success': False,
        'message': 'No updates provided'
    }), 400


@app.route('/api/rules/<int:rule_id>', methods=['DELETE'])
@api_login_required
def api_delete_rule(rule_id):
    """删除规则API"""
    success = db_manager.delete_rule(rule_id)

    if success:
        return jsonify({
            'success': True,
            'message': 'Rule deleted successfully'
        })
    else:
        return jsonify({
            'success': False,
            'message': 'Rule not found'
        }), 404


@app.route('/api/blocked', methods=['GET'])
@api_login_required
def api_get_blocked():
    """获取封禁IP列表API"""
    blocked_ips = ip_blocker.get_blocked_ips()

    return jsonify({
        'success': True,
        'data': blocked_ips
    })


@app.route('/api/blocked/<ip>', methods=['DELETE'])
@api_login_required
def api_unblock_ip(ip):
    """解封IP API"""
    success = ip_blocker.unblock_ip(ip)

    if success:
        return jsonify({
            'success': True,
            'message': f'IP {ip} unblocked successfully'
        })
    else:
        return jsonify({
            'success': False,
            'message': 'IP not found or already unblocked'
        }), 404


@app.route('/api/blocked/<ip>', methods=['POST'])
@api_login_required
def api_block_ip(ip):
    """封禁IP API"""
    data = request.get_json() or {}
    reason = data.get('reason', 'Manual block')
    duration_hours = data.get('duration_hours', 1)

    success = ip_blocker.block_ip(ip, reason, duration_hours)

    if success:
        return jsonify({
            'success': True,
            'message': f'IP {ip} blocked successfully'
        })
    else:
        return jsonify({
            'success': False,
            'message': 'Failed to block IP'
        }), 500


@app.route('/api/blocked/cleanup', methods=['POST'])
@api_login_required
def api_cleanup_blocked():
    """清理过期封禁API"""
    count = ip_blocker.cleanup_expired_blocks()

    return jsonify({
        'success': True,
        'message': f'Cleaned up {count} expired blocks'
    })


@app.route('/api/alerts/by-ip/<ip>', methods=['GET'])
@api_login_required
def api_alerts_by_ip(ip):
    """获取特定IP的警报API"""
    limit = request.args.get('limit', 10, type=int)
    alerts = db_manager.get_alerts_by_ip(ip, limit)

    return jsonify({
        'success': True,
        'data': alerts
    })


@app.route('/api/analyze', methods=['POST'])
@api_login_required
def api_analyze():
    """分析请求API"""
    data = request.get_json()

    if not data:
        return jsonify({
            'success': False,
            'message': 'No request data provided'
        }), 400

    try:
        alerts = detection_engine.analyze_request(data)

        # 记录到数据库
        for alert in alerts:
            db_manager.insert_alert(alert)

            # 检查是否需要封禁IP
            if alert.get('blocked', False):
                ip_blocker.record_attack(alert['source_ip'], alert['attack_type'])

        return jsonify({
            'success': True,
            'data': {
                'alerts': alerts,
                'alert_count': len(alerts)
            }
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'message': str(e)
        }), 500


# ========== 认证API ==========

@app.route('/api/auth/login', methods=['POST'])
def api_login():
    """用户登录API"""
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')

    print(f"[LOGIN] Login attempt for username: {username}")

    if not username or not password:
        return jsonify({
            'success': False,
            'message': '用户名和密码不能为空'
        }), 400

    success, message, user = auth_manager.login(username, password, request.remote_addr)

    if success:
        print(f"[LOGIN] Login successful - user_id: {user['id']}, session: {dict(session)}")
        return jsonify({
            'success': True,
            'message': message,
            'data': {
                'user': {
                    'id': user['id'],
                    'username': user['username'],
                    'email': user.get('email'),
                    'role': user['role']
                }
            }
        })
    else:
        print(f"[LOGIN] Login failed: {message}")
        return jsonify({
            'success': False,
            'message': message
        }), 401


@app.route('/api/auth/logout', methods=['POST'])
def api_logout():
    """用户登出API"""
    if 'user_id' in session:
        auth_manager.logout(session['user_id'], request.remote_addr)
    return jsonify({
        'success': True,
        'message': '登出成功'
    })


@app.route('/api/auth/current', methods=['GET'])
def api_current_user():
    """获取当前登录用户API"""
    print(f"[AUTH] /api/auth/current called - session: {dict(session)}")
    user = auth_manager.get_current_user()

    if user:
        print(f"[AUTH] /api/auth/current - user found: {user['username']}")
        return jsonify({
            'success': True,
            'data': {
                'id': user['id'],
                'username': user['username'],
                'email': user.get('email'),
                'role': user['role']
            }
        })
    else:
        print(f"[AUTH] /api/auth/current - no user found")
        return jsonify({
            'success': False,
            'message': '未登录'
        }), 401


# ========== 网站管理API ==========

@app.route('/api/sites', methods=['GET'])
@api_login_required
def api_get_sites():
    """获取网站列表API"""
    enabled_only = request.args.get('enabled_only', 'false').lower() == 'true'
    sites = site_manager.get_all_sites_status() if not enabled_only else [s for s in site_manager.get_all_sites_status() if s.get('enabled')]

    return jsonify({
        'success': True,
        'data': sites
    })


@app.route('/api/sites', methods=['POST'])
@api_login_required
def api_create_site():
    """创建网站API"""
    data = request.get_json()

    required_fields = ['name', 'domain', 'listen_port', 'backend_url']
    for field in required_fields:
        if field not in data:
            return jsonify({
                'success': False,
                'message': f'缺少必填字段: {field}'
            }), 400

    success, message, site_id = site_manager.create_site(
        name=data['name'],
        domain=data['domain'],
        port=data.get('port', 80),
        listen_port=data['listen_port'],
        backend_url=data['backend_url']
    )

    if success:
        return jsonify({
            'success': True,
            'message': message,
            'data': {'id': site_id}
        })
    else:
        return jsonify({
            'success': False,
            'message': message
        }), 400


@app.route('/api/sites/<int:site_id>', methods=['GET'])
@api_login_required
def api_get_site(site_id):
    """获取单个网站信息API"""
    status = site_manager.get_site_status(site_id)

    if status:
        return jsonify({
            'success': True,
            'data': status
        })
    else:
        return jsonify({
            'success': False,
            'message': '网站不存在'
        }), 404


@app.route('/api/sites/<int:site_id>', methods=['PUT'])
@api_login_required
def api_update_site(site_id):
    """更新网站信息API"""
    data = request.get_json()

    success, message = site_manager.update_site(site_id, **data)

    if success:
        return jsonify({
            'success': True,
            'message': message
        })
    else:
        return jsonify({
            'success': False,
            'message': message
        }), 400


@app.route('/api/sites/<int:site_id>', methods=['DELETE'])
@api_login_required
def api_delete_site(site_id):
    """删除网站API"""
    success, message = site_manager.delete_site(site_id)

    if success:
        return jsonify({
            'success': True,
            'message': message
        })
    else:
        return jsonify({
            'success': False,
            'message': message
        }), 400


@app.route('/api/sites/<int:site_id>/start', methods=['POST'])
@api_login_required
def api_start_site(site_id):
    """启动网站防护API"""
    try:
        success, message = site_manager.start_site(site_id)

        if success:
            return jsonify({
                'success': True,
                'message': message
            })
        else:
            return jsonify({
                'success': False,
                'message': message
            }), 400
    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({
            'success': False,
            'message': f'启动失败: {str(e)}'
        }), 500


@app.route('/api/sites/<int:site_id>/stop', methods=['POST'])
@api_login_required
def api_stop_site(site_id):
    """停止网站防护API"""
    try:
        success, message = site_manager.stop_site(site_id)

        if success:
            return jsonify({
                'success': True,
                'message': message
            })
        else:
            return jsonify({
                'success': False,
                'message': message
            }), 400
    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({
            'success': False,
            'message': f'停止失败: {str(e)}'
        }), 500


@app.route('/api/sites/<int:site_id>/config', methods=['GET'])
@api_login_required
def api_get_site_config(site_id):
    """获取网站配置API"""
    configs = db_manager.get_all_site_configs(site_id)

    return jsonify({
        'success': True,
        'data': configs
    })


@app.route('/api/sites/<int:site_id>/config', methods=['POST'])
@api_login_required
def api_set_site_config(site_id):
    """设置网站配置API"""
    data = request.get_json()

    for key, value in data.items():
        db_manager.set_site_config(site_id, key, value)

    return jsonify({
        'success': True,
        'message': '配置更新成功'
    })


# ========== 系统设置API ==========

@app.route('/api/settings/detection', methods=['GET'])
@api_login_required
def api_get_detection_settings():
    """获取检测配置API"""
    config = config_manager.get_detection_config()

    return jsonify({
        'success': True,
        'data': config
    })


@app.route('/api/settings/detection', methods=['PUT'])
@api_login_required
def api_update_detection_settings():
    """更新检测配置API"""
    data = request.get_json()
    success, message = config_manager.update_detection_config(**data)

    if success:
        return jsonify({
            'success': True,
            'message': message
        })
    else:
        return jsonify({
            'success': False,
            'message': message
        }), 500


@app.route('/api/settings/blocking', methods=['GET'])
@api_login_required
def api_get_blocking_settings():
    """获取封禁配置API"""
    config = config_manager.get_blocking_config()

    return jsonify({
        'success': True,
        'data': config
    })


@app.route('/api/settings/blocking', methods=['PUT'])
@api_login_required
def api_update_blocking_settings():
    """更新封禁配置API"""
    data = request.get_json()
    success, message = config_manager.update_blocking_config(**data)

    if success:
        return jsonify({
            'success': True,
            'message': message
        })
    else:
        return jsonify({
            'success': False,
            'message': message
        }), 500


@app.route('/api/settings/notifications', methods=['GET'])
@api_login_required
def api_get_notification_settings():
    """获取通知配置API"""
    config = config_manager.get_notification_config()

    return jsonify({
        'success': True,
        'data': config
    })


@app.route('/api/settings/notifications', methods=['PUT'])
@api_login_required
def api_update_notification_settings():
    """更新通知配置API"""
    data = request.get_json()
    success, message = config_manager.update_notification_config(**data)

    if success:
        return jsonify({
            'success': True,
            'message': message
        })
    else:
        return jsonify({
            'success': False,
            'message': message
        }), 500


# ========== 监控API ==========

@app.route('/api/monitor/traffic', methods=['GET'])
@api_login_required
def api_monitor_traffic():
    """获取实时流量数据API"""
    # 获取最近5分钟的警报
    from datetime import timedelta
    five_minutes_ago = datetime.now() - timedelta(minutes=5)

    # 简化实现，实际应使用更精确的统计
    recent_alerts = db_manager.get_recent_alerts(limit=100)

    traffic_data = {
        'total_requests': len(recent_alerts) * 10,  # 模拟数据
        'blocked_requests': len([a for a in recent_alerts if a.get('blocked')]),
        'attack_count': len(recent_alerts),
        'by_type': {}
    }

    for alert in recent_alerts:
        attack_type = alert.get('attack_type', 'unknown')
        traffic_data['by_type'][attack_type] = traffic_data['by_type'].get(attack_type, 0) + 1

    return jsonify({
        'success': True,
        'data': traffic_data
    })


@app.route('/api/monitor/attacks', methods=['GET'])
@api_login_required
def api_monitor_attacks():
    """获取实时攻击数据API"""
    alerts = db_manager.get_recent_alerts(limit=20)

    return jsonify({
        'success': True,
        'data': alerts
    })


@app.route('/api/monitor/status', methods=['GET'])
@api_login_required
def api_monitor_status():
    """获取系统状态API"""
    from ids_service import IDSService

    ids_service = IDSService()
    ids_status = ids_service.get_service_status()

    statistics = db_manager.get_statistics()
    block_stats = ip_blocker.get_statistics()

    return jsonify({
        'success': True,
        'data': {
            'ids': ids_status,
            'statistics': statistics,
            'block_stats': block_stats,
            'timestamp': datetime.now().isoformat()
        }
    })


def start_default_ids_site():
    site = db_manager.get_site_by_port(PROXY_CONFIG.get('listen_port', 8080))
    if not site:
        return

    success, message = site_manager.start_site(site['id'])
    print(f"[IDS] 默认防护站点启动: {message}")


def run_web_server():
    """运行Web服务器"""
    host = '0.0.0.0'
    port = WEB.get('web_port', 5000)

    print(f"Starting IDS Web Server on http://{host}:{port}")
    print(f"Database type: {DATABASE.get('type', 'sqlite')}")

    if DATABASE.get('type') == 'mysql':
        print(f"MySQL Host: {DATABASE['mysql']['host']}:{DATABASE['mysql']['port']}")
        print(f"MySQL Database: {DATABASE['mysql']['database']}")

    app.run(host=host, port=port, debug=WEB['debug'])


def init_default_user():
    """初始化默认管理员用户"""
    existing_user = db_manager.get_user_by_username(AUTH['default_admin']['username'])

    if not existing_user:
        try:
            user_id = db_manager.create_user(
                username=AUTH['default_admin']['username'],
                password=AUTH['default_admin']['password'],
                email=AUTH['default_admin']['email'],
                role=AUTH['default_admin']['role']
            )
            print(f"[OK] 默认管理员用户已创建: {AUTH['default_admin']['username']}")
        except Exception as e:
            print(f"[ERROR] 创建默认用户失败: {e}")


if __name__ == '__main__':
    # 初始化默认用户
    init_default_user()
    start_default_ids_site()
    run_web_server()
