# -*- coding: utf-8 -*-
"""
认证管理器
"""

from flask import session
from database.db_manager import DatabaseManager
from datetime import timedelta


class AuthManager:
    """认证管理器"""

    def __init__(self, db_manager=None):
        self.db = db_manager or DatabaseManager()
        self.session_duration = timedelta(days=7)

    def login(self, username: str, password: str, ip_address: str = None) -> tuple:
        """
        用户登录

        Returns:
            (success: bool, message: str, user: dict or None)
        """
        user = self.db.verify_user(username, password)

        if not user:
            return False, '用户名或密码错误', None

        if not user.get('is_active'):
            return False, '账号已被禁用', None

        # 更新最后登录时间
        self.db.update_last_login(user['id'])

        # 记录登录日志
        self.db.add_audit_log(
            user_id=user['id'],
            action='login',
            details=f'用户 {username} 登录成功',
            ip_address=ip_address
        )

        # 设置session
        session['user_id'] = user['id']
        session['username'] = user['username']
        session['role'] = user['role']
        session.permanent = True

        return True, '登录成功', user

    def logout(self, user_id: int, ip_address: str = None):
        """用户登出"""
        user = self.db.get_user(user_id)

        if user:
            # 记录登出日志
            self.db.add_audit_log(
                user_id=user_id,
                action='logout',
                details=f'用户 {user["username"]} 登出',
                ip_address=ip_address
            )

        # 清除session
        session.clear()

    def get_current_user(self) -> dict:
        """获取当前登录用户"""
        if 'user_id' not in session:
            return None

        user = self.db.get_user(session['user_id'])

        if not user or not user.get('is_active'):
            session.clear()
            return None

        return user

    def is_logged_in(self) -> bool:
        """检查是否已登录"""
        return 'user_id' in session

    def has_role(self, role: str) -> bool:
        """检查用户是否有指定角色"""
        if not self.is_logged_in():
            return False

        user_role = session.get('role', 'viewer')

        # 角色权限等级: admin > editor > viewer
        role_hierarchy = {
            'admin': 3,
            'editor': 2,
            'viewer': 1
        }

        return role_hierarchy.get(user_role, 0) >= role_hierarchy.get(role, 0)

    def is_admin(self) -> bool:
        """检查是否是管理员"""
        return session.get('role') == 'admin'

    def change_password(self, user_id: int, old_password: str,
                       new_password: str) -> tuple:
        """
        修改密码

        Returns:
            (success: bool, message: str)
        """
        user = self.db.get_user(user_id)

        if not user:
            return False, '用户不存在'

        # 验证旧密码
        import hashlib
        old_hash = hashlib.sha256(old_password.encode()).hexdigest()

        if user['password_hash'] != old_hash:
            return False, '旧密码错误'

        # 更新新密码
        self.db.update_user(user_id, password=new_password)

        # 记录操作日志
        self.db.add_audit_log(
            user_id=user_id,
            action='change_password',
            details='用户修改密码'
        )

        return True, '密码修改成功'
