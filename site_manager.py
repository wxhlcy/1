# -*- coding: utf-8 -*-
"""
网站管理模块
"""

import sys
from typing import Dict, List, Optional
from database.db_manager import DatabaseManager
from config import PROXY_CONFIG
import socket
import subprocess


class SiteManager:
    """网站管理器"""

    def __init__(self, db_manager=None):
        self.db = db_manager or DatabaseManager()
        self._ensure_default_site()

    def _ensure_default_site(self):
        listen_port = PROXY_CONFIG.get('listen_port', 8080)
        if self.db.get_site_by_port(listen_port):
            return

        backend_url = PROXY_CONFIG.get('backend_url', 'http://127.0.0.1:80')
        try:
            self.db.create_site(
                name='默认防护站点',
                domain='default.local',
                port=80,
                listen_port=listen_port,
                backend_url=backend_url
            )
        except Exception as e:
            print(f"[WARN] Failed to create default site: {e}")

    def create_site(self, name: str, domain: str, port: int,
                   listen_port: int, backend_url: str) -> tuple:
        """
        创建网站

        Returns:
            (success: bool, message: str, site_id: int or None)
        """
        # 检查端口是否可用
        if not self._is_port_available(listen_port):
            return False, f'端口 {listen_port} 已被占用', None

        # 验证后端URL
        if not self._validate_backend_url(backend_url):
            return False, '后端URL格式无效', None

        # 创建网站
        try:
            site_id = self.db.create_site(
                name=name,
                domain=domain,
                port=port,
                listen_port=listen_port,
                backend_url=backend_url
            )

            # 记录审计日志（不阻塞主流程）
            try:
                self.db.add_audit_log(
                    user_id=None,  # API调用可能没有user_id
                    action='create_site',
                    resource=f'site:{site_id}',
                    details=f'创建网站: {name}'
                )
            except Exception as audit_error:
                print(f"[WARN] Failed to log audit: {audit_error}")

            return True, '网站创建成功', site_id
        except Exception as e:
            import traceback
            traceback.print_exc()
            return False, f'创建失败: {str(e)}', None

    def update_site(self, site_id: int, **kwargs) -> tuple:
        """
        更新网站信息

        Returns:
            (success: bool, message: str)
        """
        site = self.db.get_site(site_id)

        if not site:
            return False, '网站不存在'

        # 如果更新监听端口，检查新端口是否可用
        if 'listen_port' in kwargs and kwargs['listen_port'] != site['listen_port']:
            if not self._is_port_available(kwargs['listen_port']):
                return False, f'端口 {kwargs["listen_port"]} 已被占用', None

        # 验证后端URL
        if 'backend_url' in kwargs:
            if not self._validate_backend_url(kwargs['backend_url']):
                return False, '后端URL格式无效', None

        # 更新网站
        try:
            self.db.update_site(site_id, **kwargs)

            # 记录审计日志
            self.db.add_audit_log(
                user_id=None,
                action='update_site',
                resource=f'site:{site_id}',
                details=f'更新网站: {site["name"]}'
            )

            return True, '网站更新成功'
        except Exception as e:
            return False, f'更新失败: {str(e)}'

    def delete_site(self, site_id: int) -> tuple:
        """
        删除网站

        Returns:
            (success: bool, message: str)
        """
        site = self.db.get_site(site_id)

        if not site:
            return False, '网站不存在'

        # 如果网站正在运行，先停止
        if site['enabled']:
            self.stop_site(site_id)

        # 删除网站
        try:
            self.db.delete_site(site_id)

            # 记录审计日志
            self.db.add_audit_log(
                user_id=None,
                action='delete_site',
                resource=f'site:{site_id}',
                details=f'删除网站: {site["name"]}'
            )

            return True, '网站删除成功'
        except Exception as e:
            return False, f'删除失败: {str(e)}'

    def start_site(self, site_id: int) -> tuple:
        """
        启动网站防护

        Returns:
            (success: bool, message: str)
        """
        try:
            site = self.db.get_site(site_id)

            if not site:
                return False, '网站不存在'

            # 检查端口是否已经在监听（手动启动的情况）
            if self._is_port_in_use(site['listen_port']):
                # 端口已在监听，标记为已运行
                self.db.update_site(site_id, enabled=True)
                return True, 'IDS检测服务已在运行中'

            # 启动IDS检测服务
            from ids_service import IDSService
            ids_service = IDSService()

            success, message = ids_service.start_site(site_id)

            if success:
                # 更新网站状态
                self.db.update_site(site_id, enabled=True)

                # 记录审计日志（不阻塞主流程）
                try:
                    self.db.add_audit_log(
                        user_id=None,
                        action='start_site',
                        resource=f'site:{site_id}',
                        details=f'启动网站防护: {site["name"]}'
                    )
                except Exception as audit_error:
                    print(f"[WARN] Failed to log audit: {audit_error}")

            return success, message
        except Exception as e:
            import traceback
            traceback.print_exc()
            return False, f'启动失败: {str(e)}'

    def stop_site(self, site_id: int) -> tuple:
        """
        停止网站防护

        Returns:
            (success: bool, message: str)
        """
        try:
            site = self.db.get_site(site_id)

            if not site:
                return False, '网站不存在'

            # 停止IDS检测服务
            from ids_service import IDSService
            ids_service = IDSService()

            success, message = ids_service.stop_site(site_id)

            # 如果 IDS 检测服务停止失败但端口还在监听，尝试手动杀掉进程
            if not success and self._is_port_in_use(site['listen_port']):
                try:
                    # Windows: 找到占用端口的进程并杀掉
                    if sys.platform == 'win32':
                        result = subprocess.run(
                            f'netstat -ano | findstr :{site["listen_port"]}',
                            shell=True,
                            capture_output=True,
                            text=True,
                            timeout=5
                        )
                        if result.stdout:
                            for line in result.stdout.split('\n'):
                                if f':{site["listen_port"]}' in line and 'LISTENING' in line:
                                    parts = line.strip().split()
                                    if len(parts) >= 5:
                                        pid = parts[-1]
                                        try:
                                            subprocess.run(
                                                ['taskkill', '/F', '/PID', str(pid)],
                                                capture_output=True,
                                                timeout=5
                                            )
                                        except:
                                            pass
                    else:
                        # Linux/Mac: 使用 lsof 或 fuser
                        subprocess.run(
                            ['fuser', '-k', f'{site["listen_port"]}/tcp'],
                            capture_output=True,
                            timeout=5
                        )
                    success = True
                    message = '已强制停止 IDS 检测进程'
                except Exception as e:
                    print(f"Failed to kill process: {e}")

            if success:
                # 更新网站状态
                self.db.update_site(site_id, enabled=False)

                # 记录审计日志（不阻塞主流程）
                try:
                    self.db.add_audit_log(
                        user_id=None,
                        action='stop_site',
                        resource=f'site:{site_id}',
                        details=f'停止网站防护: {site["name"]}'
                    )
                except Exception as audit_error:
                    print(f"[WARN] Failed to log audit: {audit_error}")

            return success, message
        except Exception as e:
            import traceback
            traceback.print_exc()
            return False, f'停止失败: {str(e)}'

    def get_site_status(self, site_id: int) -> dict:
        """获取网站状态"""
        site = self.db.get_site(site_id)

        if not site:
            return None

        # 检查端口是否在监听
        is_listening = self._is_port_in_use(site['listen_port'])

        # 获取统计信息
        stats = self.db.get_site_statistics(site_id)

        return {
            'id': site['id'],
            'name': site['name'],
            'domain': site['domain'],
            'enabled': site['enabled'],
            'listening': is_listening,
            'statistics': stats
        }

    def _is_port_available(self, port: int) -> bool:
        """检查端口是否可用"""
        return not self._is_port_in_use(port)

    def _is_port_in_use(self, port: int) -> bool:
        """检查端口是否被占用"""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(('0.0.0.0', port))
                return False
        except OSError:
            return True

    def _validate_backend_url(self, url: str) -> bool:
        """验证后端URL格式"""
        if not url or not isinstance(url, str):
            return False

        if not (url.startswith('http://') or url.startswith('https://')):
            return False

        return True

    def get_all_sites_status(self) -> list:
        """获取所有网站状态"""
        sites = self.db.get_sites()
        return [self.get_site_status(site['id']) for site in sites]
