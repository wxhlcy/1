# -*- coding: utf-8 -*-
"""
配置管理器 - 管理系统配置
"""

import json
import os
from typing import Dict, Any, Optional
from database.db_manager import DatabaseManager


class ConfigManager:
    """配置管理器"""

    # 配置文件路径
    CONFIG_FILE = 'ids_config.json'

    def __init__(self, db_manager=None):
        self.db = db_manager or DatabaseManager()
        self.config_file = os.path.join(os.path.dirname(__file__), self.CONFIG_FILE)
        self._config = self._load_config()

    def _load_config(self) -> Dict:
        """加载配置文件"""
        if not os.path.exists(self.config_file):
            # 创建默认配置
            default_config = {
                'detection': {
                    'confidence_threshold': 0.7,
                    'enabled_analyzers': [
                        'sql_injection',
                        'xss',
                        'ddos',
                        'brute_force',
                        'path_traversal',
                        'command_injection'
                    ]
                },
                'blocking': {
                    'auto_block': True,
                    'block_duration': 3600,
                    'threshold': 5
                },
                'notifications': {
                    'enabled': False,
                    'email': '',
                    'webhook_url': ''
                },
                'monitoring': {
                    'log_level': 'INFO',
                    'max_log_size_mb': 100,
                    'log_retention_days': 30
                }
            }
            self._save_config(default_config)
            return default_config

        try:
            with open(self.config_file, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception:
            return self._load_config()  # 递归调用创建默认配置

    def _save_config(self, config: Dict) -> bool:
        """保存配置文件"""
        try:
            with open(self.config_file, 'w', encoding='utf-8') as f:
                json.dump(config, f, indent=2, ensure_ascii=False)
            return True
        except Exception:
            return False

    def get_detection_config(self) -> Dict:
        """获取检测配置"""
        return self._config.get('detection', {})

    def update_detection_config(self, **kwargs) -> tuple:
        """
        更新检测配置

        Returns:
            (success: bool, message: str)
        """
        if 'detection' not in self._config:
            self._config['detection'] = {}

        self._config['detection'].update(kwargs)

        if self._save_config(self._config):
            return True, '检测配置更新成功'
        return False, '配置保存失败'

    def get_blocking_config(self) -> Dict:
        """获取封禁配置"""
        return self._config.get('blocking', {})

    def update_blocking_config(self, **kwargs) -> tuple:
        """
        更新封禁配置

        Returns:
            (success: bool, message: str)
        """
        if 'blocking' not in self._config:
            self._config['blocking'] = {}

        self._config['blocking'].update(kwargs)

        if self._save_config(self._config):
            return True, '封禁配置更新成功'
        return False, '配置保存失败'

    def get_notification_config(self) -> Dict:
        """获取通知配置"""
        return self._config.get('notifications', {})

    def update_notification_config(self, **kwargs) -> tuple:
        """
        更新通知配置

        Returns:
            (success: bool, message: str)
        """
        if 'notifications' not in self._config:
            self._config['notifications'] = {}

        self._config['notifications'].update(kwargs)

        if self._save_config(self._config):
            return True, '通知配置更新成功'
        return False, '配置保存失败'

    def get_monitoring_config(self) -> Dict:
        """获取监控配置"""
        return self._config.get('monitoring', {})

    def update_monitoring_config(self, **kwargs) -> tuple:
        """
        更新监控配置

        Returns:
            (success: bool, message: str)
        """
        if 'monitoring' not in self._config:
            self._config['monitoring'] = {}

        self._config['monitoring'].update(kwargs)

        if self._save_config(self._config):
            return True, '监控配置更新成功'
        return False, '配置保存失败'

    def get_all_config(self) -> Dict:
        """获取所有配置"""
        return self._config

    def reload_config(self) -> bool:
        """重新加载配置"""
        self._config = self._load_config()
        return True

    def reset_config(self) -> tuple:
        """
        重置为默认配置

        Returns:
            (success: bool, message: str)
        """
        # 删除配置文件，下次加载会创建默认配置
        if os.path.exists(self.config_file):
            try:
                os.remove(self.config_file)
            except Exception:
                return False, '配置文件删除失败'

        self._config = self._load_config()
        return True, '配置已重置为默认值'
