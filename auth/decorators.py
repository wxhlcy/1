# -*- coding: utf-8 -*-
"""
权限装饰器
"""

from functools import wraps
from flask import redirect, url_for, session, flash, request, jsonify
from auth.auth_manager import AuthManager


def login_required(f):
    """登录验证装饰器"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login', next=request.url))
        return f(*args, **kwargs)
    return decorated_function


def api_login_required(f):
    """API登录验证装饰器 - 返回JSON而不是重定向"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            print(f"[AUTH] api_login_required failed - session: {dict(session)}")
            return jsonify({
                'success': False,
                'message': '未登录，请先登录'
            }), 401
        print(f"[AUTH] api_login_required passed - user_id: {session.get('user_id')}, username: {session.get('username')}")
        return f(*args, **kwargs)
    return decorated_function


def admin_required(f):
    """管理员权限验证装饰器"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login', next=request.url))

        if session.get('role') != 'admin':
            flash('需要管理员权限', 'error')
            return redirect(url_for('index'))

        return f(*args, **kwargs)
    return decorated_function


def role_required(role: str):
    """指定角色权限验证装饰器"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if 'user_id' not in session:
                return redirect(url_for('login', next=request.url))

            user_role = session.get('role', 'viewer')

            # 角色权限等级: admin > editor > viewer
            role_hierarchy = {
                'admin': 3,
                'editor': 2,
                'viewer': 1
            }

            if role_hierarchy.get(user_role, 0) < role_hierarchy.get(role, 0):
                flash(f'需要 {role} 或更高权限', 'error')
                return redirect(url_for('index'))

            return f(*args, **kwargs)
        return decorated_function
    return decorator
