# -*- coding: utf-8 -*-
"""
暴力破解检测分析器
"""

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, Any, List
import threading


class BruteForceAnalyzer:
    """暴力破解检测分析器"""

    def __init__(self):
        # 存储每个IP和URL的失败尝试
        self.failed_attempts = defaultdict(list)
        self.success_attempts = defaultdict(list)
        self.lock = threading.Lock()

        # 暴力破解检测阈值
        self.thresholds = {
            'max_failed_attempts': 5,           # 最大失败尝试次数
            'max_failed_per_minute': 3,         # 每分钟最大失败次数
            'max_failed_per_hour': 10,          # 每小时最大失败次数
            'suspicious_path_patterns': [       # 可疑路径模式
                '/login',
                '/admin',
                '/auth',
                '/signin',
                '/user/login',
                '/api/login',
                '/wp-login.php',
                '/administrator',
                '/api/auth',
            ]
        }

        # 清理时间窗口（秒）
        self.max_history = 3600  # 保留1小时的记录

    def analyze(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        分析请求是否为暴力破解

        Args:
            request_data: 请求数据

        Returns:
            检测结果
        """
        ip = request_data.get('client_ip', 'unknown')
        url = request_data.get('url', '')
        status_code = request_data.get('status_code', 200)
        now = datetime.now()

        # 提取路径
        path = self._extract_path(url)

        with self.lock:
            # 记录尝试
            if status_code >= 400:  # 失败请求
                self.failed_attempts[(ip, path)].append({
                    'timestamp': now,
                    'url': url,
                    'method': request_data.get('method', 'GET')
                })
            else:  # 成功请求
                self.success_attempts[(ip, path)].append({
                    'timestamp': now,
                    'url': url,
                    'method': request_data.get('method', 'GET')
                })

            # 检测暴力破解
            result = self._detect_brute_force(ip, path, now, status_code)

            # 清理过期记录
            self._cleanup_old_records(now)

        return result

    def _detect_brute_force(self, ip: str, path: str,
                           now: datetime, status_code: int) -> Dict[str, Any]:
        """检测暴力破解行为"""
        alerts = []
        confidence = 0.0

        key = (ip, path)

        # 检查是否是敏感路径
        if self._is_suspicious_path(path):
            confidence += 0.2

        # 检查失败尝试次数
        if key in self.failed_attempts:
            attempts = self.failed_attempts[key]

            # 总失败次数
            if len(attempts) > self.thresholds['max_failed_attempts']:
                alerts.append(f"总失败次数: {len(attempts)}")
                confidence += 0.3

            # 每分钟失败次数
            minute_ago = now - timedelta(minutes=1)
            minute_attempts = [a for a in attempts if a['timestamp'] > minute_ago]
            if len(minute_attempts) > self.thresholds['max_failed_per_minute']:
                alerts.append(f"每分钟失败: {len(minute_attempts)}")
                confidence += 0.4

            # 每小时失败次数
            hour_ago = now - timedelta(hours=1)
            hour_attempts = [a for a in attempts if a['timestamp'] > hour_ago]
            if len(hour_attempts) > self.thresholds['max_failed_per_hour']:
                alerts.append(f"每小时失败: {len(hour_attempts)}")
                confidence += 0.3

            # 检查是否有成功记录（如果大量失败后有少量成功，可能是破解成功）
            if key in self.success_attempts:
                successes = self.success_attempts[key]
                recent_successes = [s for s in successes if s['timestamp'] > hour_ago]

                if len(attempts) > len(recent_successes) * 5 and len(recent_successes) > 0:
                    alerts.append(f"可能破解成功: {len(attempts)}失败后{len(recent_successes)}次成功")
                    confidence = max(confidence, 0.8)

            # 检查请求间隔（机器人特征）
            if len(attempts) >= 3:
                timestamps = [a['timestamp'] for a in attempts[-10:]]
                intervals = [(timestamps[i+1] - timestamps[i]).total_seconds()
                             for i in range(len(timestamps)-1)]

                # 如果间隔非常一致，可能是自动化工具
                if intervals and max(intervals) - min(intervals) < 0.5:
                    alerts.append("自动化攻击模式: 请求间隔过于一致")
                    confidence += 0.2

        # 检查多个路径的攻击
        ip_attempts = [k for k in self.failed_attempts.keys() if k[0] == ip]
        if len(ip_attempts) > 3:  # 尝试攻击多个路径
            alerts.append(f"多路径攻击: 尝试{len(ip_attempts)}个不同路径")
            confidence += 0.2

        # 计算严重程度
        severity = self._calculate_severity(confidence)

        return {
            'detected': confidence >= 0.5,
            'confidence': confidence,
            'severity': severity,
            'details': '; '.join(alerts) if alerts else 'No brute force patterns detected',
            'failed_attempts': len(self.failed_attempts.get(key, []))
        }

    def _is_suspicious_path(self, path: str) -> bool:
        """检查是否是可疑路径"""
        path_lower = path.lower()
        for pattern in self.thresholds['suspicious_path_patterns']:
            if pattern.lower() in path_lower:
                return True
        return False

    def _extract_path(self, url: str) -> str:
        """提取URL中的路径"""
        if not url:
            return ''

        # 移除查询参数
        if '?' in url:
            url = url.split('?')[0]

        # 移除域名
        if '://' in url:
            url = url.split('://', 1)[1]
            if '/' in url:
                url = url.split('/', 1)[1]
            else:
                return '/'
        elif url.startswith('/'):
            pass  # 已经是路径
        else:
            # 可能是相对路径
            return '/' + url

        return '/' + url if not url.startswith('/') else url

    def _cleanup_old_records(self, now: datetime):
        """清理旧的尝试记录"""
        cutoff = now - timedelta(seconds=self.max_history)

        for key in list(self.failed_attempts.keys()):
            self.failed_attempts[key] = [a for a in self.failed_attempts[key]
                                         if a['timestamp'] > cutoff]
            if not self.failed_attempts[key]:
                del self.failed_attempts[key]

        for key in list(self.success_attempts.keys()):
            self.success_attempts[key] = [a for a in self.success_attempts[key]
                                         if a['timestamp'] > cutoff]
            if not self.success_attempts[key]:
                del self.success_attempts[key]

    def _calculate_severity(self, confidence: float) -> str:
        """根据置信度计算严重程度"""
        if confidence >= 0.8:
            return 'critical'
        elif confidence >= 0.6:
            return 'high'
        elif confidence >= 0.4:
            return 'medium'
        else:
            return 'low'

    def reset_ip(self, ip: str):
        """重置特定IP的记录"""
        with self.lock:
            keys_to_delete = [k for k in self.failed_attempts.keys() if k[0] == ip]
            for key in keys_to_delete:
                del self.failed_attempts[key]

            keys_to_delete = [k for k in self.success_attempts.keys() if k[0] == ip]
            for key in keys_to_delete:
                del self.success_attempts[key]
