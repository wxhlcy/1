# -*- coding: utf-8 -*-
"""
IP封禁模块
"""

from typing import Dict, Any, List
from datetime import datetime, timedelta
from database.db_manager import DatabaseManager
from config import IP_BLOCKER
import os
import json


class IPBlocker:
    """IP封禁管理器"""

    def __init__(self, db_manager: DatabaseManager = None):
        self.db_manager = db_manager or DatabaseManager()
        runtime_config = self._load_blocking_config()
        self.auto_block = runtime_config.get('auto_block', IP_BLOCKER['auto_block'])
        self.block_duration = runtime_config.get('block_duration', IP_BLOCKER.get('block_duration', 3600))
        self.threshold = runtime_config.get('threshold', IP_BLOCKER['threshold'])
        self.attack_counts = {}  # 存储每个IP的攻击次数

    def _load_blocking_config(self) -> Dict[str, Any]:
        config_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ids_config.json')
        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                return json.load(f).get('blocking', {})
        except Exception:
            return {}

    def should_block(self, ip: str) -> bool:
        """
        检查IP是否应该被封禁

        Args:
            ip: IP地址

        Returns:
            True如果IP应该被封禁，False否则
        """
        # 检查数据库中是否已封禁
        return self.db_manager.is_ip_blocked(ip)

    def block_ip(self, ip: str, reason: str = None, duration_hours: int = None) -> bool:
        """
        封禁IP

        Args:
            ip: IP地址
            reason: 封禁原因
            duration_hours: 封禁时长（小时），默认使用配置中的值

        Returns:
            True如果封禁成功，False否则
        """
        if not duration_hours:
            duration_hours = self.block_duration // 3600

        return self.db_manager.block_ip(ip, reason, duration_hours)

    def unblock_ip(self, ip: str) -> bool:
        """
        解封IP

        Args:
            ip: IP地址

        Returns:
            True如果解封成功，False否则
        """
        result = self.db_manager.unblock_ip(ip)

        # 重置攻击计数
        if ip in self.attack_counts:
            del self.attack_counts[ip]

        return result

    def record_attack(self, ip: str, attack_type: str = "Unknown") -> bool:
        """
        记录攻击行为

        Args:
            ip: IP地址
            attack_type: 攻击类型

        Returns:
            True如果触发封禁，False否则
        """
        # 增加攻击计数
        if ip not in self.attack_counts:
            self.attack_counts[ip] = 0
        self.attack_counts[ip] += 1

        # 检查是否达到封禁阈值
        if self.auto_block and self.attack_counts[ip] >= self.threshold:
            reason = f"Multiple {attack_type} attacks ({self.attack_counts[ip]} attempts)"
            return self.block_ip(ip, reason)

        return False

    def get_blocked_ips(self) -> List[Dict[str, Any]]:
        """
        获取所有被封禁的IP

        Returns:
            被封禁的IP列表
        """
        return self.db_manager.get_blocked_ips()

    def cleanup_expired_blocks(self) -> int:
        """
        清理过期的封禁记录

        Returns:
            清理的记录数
        """
        return self.db_manager.cleanup_expired_blocks()

    def get_attack_count(self, ip: str) -> int:
        """
        获取IP的攻击次数

        Args:
            ip: IP地址

        Returns:
            攻击次数
        """
        return self.attack_counts.get(ip, 0)

    def reset_attack_count(self, ip: str):
        """
        重置IP的攻击计数

        Args:
            ip: IP地址
        """
        if ip in self.attack_counts:
            del self.attack_counts[ip]

    def get_blocklist(self) -> List[str]:
        """
        获取封禁列表（仅IP地址）

        Returns:
            被封禁的IP地址列表
        """
        blocked_ips = self.get_blocked_ips()
        return [ip['ip'] for ip in blocked_ips]

    def load_blocklist_from_file(self, filepath: str = None) -> int:
        """
        从文件加载封禁列表

        Args:
            filepath: 文件路径

        Returns:
            加载的IP数量
        """
        if not filepath:
            filepath = IP_BLOCKER['blocklist_file']

        if not os.path.exists(filepath):
            return 0

        count = 0
        with open(filepath, 'r', encoding='utf-8') as f:
            for line in f:
                ip = line.strip()
                if ip and not ip.startswith('#'):
                    if self.block_ip(ip, "Loaded from blocklist file", duration_hours=24*365):
                        count += 1

        return count

    def save_blocklist_to_file(self, filepath: str = None) -> int:
        """
        保存封禁列表到文件

        Args:
            filepath: 文件路径

        Returns:
            保存的IP数量
        """
        if not filepath:
            filepath = IP_BLOCKER['blocklist_file']

        blocked_ips = self.get_blocked_ips()

        with open(filepath, 'w', encoding='utf-8') as f:
            f.write("# IDS Blocked IPs\n")
            f.write(f"# Generated at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")

            for ip_info in blocked_ips:
                f.write(f"# {ip_info.get('reason', 'No reason')}\n")
                f.write(f"# Expires: {ip_info.get('expires_at', 'Unknown')}\n")
                f.write(f"{ip_info['ip']}\n\n")

        return len(blocked_ips)

    def get_statistics(self) -> Dict[str, Any]:
        """
        获取封禁统计信息

        Returns:
            统计信息字典
        """
        blocked_ips = self.get_blocked_ips()
        total_attacks = sum(self.attack_counts.values())

        # 统计即将过期的封禁
        soon_to_expire = 0
        one_hour_later = datetime.now() + timedelta(hours=1)
        for ip_info in blocked_ips:
            if isinstance(ip_info.get('expires_at'), str):
                expires = datetime.fromisoformat(ip_info['expires_at'].replace('Z', '+00:00'))
            else:
                expires = ip_info['expires_at']

            if expires < one_hour_later:
                soon_to_expire += 1

        return {
            'total_blocked': len(blocked_ips),
            'total_attacks': total_attacks,
            'unique_attackers': len(self.attack_counts),
            'soon_to_expire': soon_to_expire,
            'auto_block_enabled': self.auto_block
        }
