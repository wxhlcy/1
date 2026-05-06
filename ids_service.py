# -*- coding: utf-8 -*-
"""
IDS服务管理器 - 管理多个检测实例
"""

from typing import Dict, Optional
import threading
import subprocess
import signal
import os
import sys
import time
from database.db_manager import DatabaseManager


class IDSInstance:
    """单个IDS检测实例"""

    def __init__(self, site_id: int, site_config: dict):
        self.site_id = site_id
        self.site_config = site_config
        self.process = None
        self.thread = None
        self.running = False

    def start(self):
        """启动IDS检测实例"""
        if self.running:
            return False, '实例已在运行'

        # 检查端口是否可用
        import socket
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(('0.0.0.0', self.site_config['listen_port']))
        except OSError as e:
            return False, f'端口 {self.site_config["listen_port"]} 已被占用: {str(e)}'

        try:
            # 启动透明IDS检测进程
            cmd = [
                sys.executable,
                'transparent_ids.py',
                '--listen', '0.0.0.0',
                '--port', str(self.site_config['listen_port']),
                '--backend-host', self._get_backend_host(self.site_config['backend_url']),
                '--backend-port', str(self._get_backend_port(self.site_config['backend_url']))
            ]

            print(f"[IDS] Starting IDS detection instance for site {self.site_id}: {' '.join(cmd)}")

            # 在Windows上不使用CREATE_NO_WINDOW以便能看到错误输出
            creation_flags = 0  # 不隐藏窗口以便调试

            self.process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                cwd=os.path.dirname(os.path.abspath(__file__)),
                creationflags=creation_flags if sys.platform == 'win32' else 0,
                text=True,
                encoding='utf-8',
                errors='ignore',
                bufsize=1
            )

            if self.process.stdout:
                self.thread = threading.Thread(target=self._drain_process_output, daemon=True)
                self.thread.start()

            # 等待一小段时间检查进程是否成功启动
            import time
            time.sleep(1.0)  # 增加等待时间

            if self.process.poll() is not None:
                # 进程已经退出，说明启动失败
                stdout_output = self.process.stdout.read() if self.process.stdout else ''
                error_msg = stdout_output if stdout_output else '进程启动后立即退出'
                return False, f'IDS检测进程启动失败: {error_msg}'

            self.running = True
            print(f"[IDS] IDS detection instance for site {self.site_id} started successfully")
            return True, 'IDS检测实例启动成功'
        except Exception as e:
            import traceback
            traceback.print_exc()
            return False, f'启动失败: {str(e)}'

    def _drain_process_output(self):
        try:
            for line in self.process.stdout:
                print(line, end='')
        except Exception:
            pass

    def stop(self):
        """停止IDS检测实例"""
        if not self.running:
            return False, '实例未在运行'

        try:
            if self.process:
                print(f"[IDS] Stopping IDS detection instance for site {self.site_id}")
                self.process.terminate()

                # 等待进程退出
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    # 进程没有及时退出，强制终止
                    print(f"[IDS] Force killing IDS detection instance for site {self.site_id}")
                    self.process.kill()
                    self.process.wait(timeout=5)

            self.running = False
            self.process = None
            print(f"[IDS] IDS detection instance for site {self.site_id} stopped")
            return True, 'IDS检测实例已停止'
        except Exception as e:
            import traceback
            traceback.print_exc()
            # 强制终止
            if self.process:
                try:
                    self.process.kill()
                    self.process.wait(timeout=5)
                except:
                    pass

            self.running = False
            self.process = None
            return False, f'停止时出错: {str(e)}'

    def is_running(self) -> bool:
        """检查实例是否在运行"""
        if not self.process:
            return False

        return self.process.poll() is None

    def _get_backend_host(self, url: str) -> str:
        """从URL提取主机"""
        from urllib.parse import urlparse
        parsed = urlparse(url)
        return parsed.hostname or '127.0.0.1'

    def _get_backend_port(self, url: str) -> int:
        """从URL提取端口"""
        from urllib.parse import urlparse
        parsed = urlparse(url)
        return parsed.port or 80


class IDSService:
    """IDS服务管理器"""

    _instance = None
    _lock = threading.Lock()

    def __new__(cls):
        """单例模式"""
        with cls._lock:
            if cls._instance is None:
                cls._instance = super(IDSService, cls).__new__(cls)
                cls._instance._initialized = False
            return cls._instance

    def __init__(self):
        """初始化IDS服务管理器"""
        if self._initialized:
            return

        self.db = DatabaseManager()
        self.instances: Dict[int, IDSInstance] = {}
        self._initialized = True

    def start_site(self, site_id: int) -> tuple:
        """
        启动指定网站的IDS检测实例

        Returns:
            (success: bool, message: str)
        """
        site = self.db.get_site(site_id)

        if not site:
            return False, '网站不存在'

        if site_id in self.instances:
            instance = self.instances[site_id]
            if instance.is_running():
                return False, 'IDS检测实例已在运行'
            instance.stop()

        # 创建新的IDS检测实例
        instance = IDSInstance(site_id, site)
        success, message = instance.start()

        if success:
            self.instances[site_id] = instance

        return success, message

    def stop_site(self, site_id: int) -> tuple:
        """
        停止指定网站的IDS检测实例

        Returns:
            (success: bool, message: str)
        """
        if site_id not in self.instances:
            return False, 'IDS检测实例未在运行'

        instance = self.instances[site_id]
        success, message = instance.stop()

        if success:
            del self.instances[site_id]

        return success, message

    def restart_site(self, site_id: int) -> tuple:
        """
        重启指定网站的IDS检测实例

        Returns:
            (success: bool, message: str)
        """
        # 先停止
        if site_id in self.instances:
            self.stop_site(site_id)

        # 再启动
        return self.start_site(site_id)

    def is_site_running(self, site_id: int) -> bool:
        """检查网站的IDS检测实例是否在运行"""
        if site_id not in self.instances:
            return False

        return self.instances[site_id].is_running()

    def get_all_running_sites(self) -> list:
        """获取所有正在运行的网站ID列表"""
        running = []
        for site_id, instance in self.instances.items():
            if instance.is_running():
                running.append(site_id)
        return running

    def start_all(self) -> tuple:
        """
        启动所有已启用的网站

        Returns:
            (success: bool, message: str, started_count: int)
        """
        sites = self.db.get_sites(enabled_only=True)
        started = 0
        failed = 0

        for site in sites:
            success, message = self.start_site(site['id'])
            if success:
                started += 1
            else:
                failed += 1

        if failed == 0:
            return True, f'成功启动 {started} 个网站', started
        else:
            return False, f'启动 {started} 个成功，{failed} 个失败', started

    def stop_all(self) -> tuple:
        """
        停止所有IDS检测实例

        Returns:
            (success: bool, message: str, stopped_count: int)
        """
        stopped = 0
        failed = 0

        for site_id in list(self.instances.keys()):
            success, message = self.stop_site(site_id)
            if success:
                stopped += 1
            else:
                failed += 1

        if failed == 0:
            return True, f'成功停止 {stopped} 个网站', stopped
        else:
            return False, f'停止 {stopped} 个成功，{failed} 个失败', stopped

    def get_service_status(self) -> dict:
        """获取服务状态"""
        total_sites = len(self.db.get_sites())
        enabled_sites = len(self.db.get_sites(enabled_only=True))
        running_sites = len(self.get_all_running_sites())

        return {
            'total_sites': total_sites,
            'enabled_sites': enabled_sites,
            'running_sites': running_sites,
            'instances': {
                site_id: {
                    'running': instance.is_running(),
                    'site_id': site_id
                }
                for site_id, instance in self.instances.items()
            }
        }
