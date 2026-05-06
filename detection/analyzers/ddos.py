# -*- coding: utf-8 -*-
"""
DDoS（分布式拒绝服务）检测分析器
"""

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, Any, List
import os
import threading


class DdosAnalyzer:
    """DDoS检测分析器"""

    def __init__(self):
        # 存储每个IP的请求记录
        self.ip_requests = defaultdict(list)
        self.lock = threading.Lock()

        # DDoS检测阈值
        self.thresholds = {
            'requests_per_second': 30,     # 每秒请求阈值
            'requests_per_minute': 300,    # 每分钟请求阈值
            'requests_per_hour': 3000,     # 每小时请求阈值
            'unique_paths_per_minute': 120, # 每分钟不同路径阈值
            'concurrent_connections': 50   # 并发连接数阈值
        }

        # 清理时间窗口（秒）
        self.cleanup_interval = 300
        self.max_history = 3600  # 保留1小时的记录

    def analyze(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        分析请求是否为DDoS攻击

        Args:
            request_data: 请求数据

        Returns:
            检测结果
        """
        ip = request_data.get('client_ip', 'unknown')
        url = request_data.get('url', '')
        method = request_data.get('method', 'GET')
        now = datetime.now()

        with self.lock:
            request_entry = {
                'timestamp': now,
                'url': url,
                'method': method,
                'is_static': self._is_static_resource(url)
            }
            self.ip_requests[ip].append(request_entry)

            if request_entry['is_static']:
                result = {'detected': False, 'confidence': 0.0}
            else:
                # 检测DDoS
                result = self._detect_ddos(ip, now)

            # 清理过期记录
            self._cleanup_old_records(now)

        return result

    def _detect_ddos(self, ip: str, now: datetime) -> Dict[str, Any]:
        """检测特定IP的DDoS行为"""
        if ip not in self.ip_requests:
            return {'detected': False, 'confidence': 0.0}

        requests = self.ip_requests[ip]
        if not requests:
            return {'detected': False, 'confidence': 0.0}

        dynamic_requests = [r for r in requests if not r.get('is_static')]
        if not dynamic_requests:
            return {'detected': False, 'confidence': 0.0}

        alerts = []
        confidence = 0.0

        # 计算不同时间窗口内的请求数
        time_windows = [
            ('second', timedelta(seconds=1), self.thresholds['requests_per_second']),
            ('minute', timedelta(minutes=1), self.thresholds['requests_per_minute']),
            ('hour', timedelta(hours=1), self.thresholds['requests_per_hour'])
        ]

        for window_name, window_delta, threshold in time_windows:
            window_requests = [r for r in dynamic_requests if r['timestamp'] > now - window_delta]
            count = len(window_requests)

            if count > threshold:
                alerts.append(f"{count} 请求/{window_name} (阈值: {threshold})")
                confidence = max(confidence, 0.3 + (count / threshold) * 0.2)

        # 检查路径多样性
        minute_ago = now - timedelta(minutes=1)
        minute_requests = [r for r in dynamic_requests if r['timestamp'] > minute_ago]
        unique_paths = len(set(r['url'].split('?')[0] for r in minute_requests))

        if unique_paths > self.thresholds['unique_paths_per_minute']:
            alerts.append(f"爬虫行为: {unique_paths} 不同路径/分钟")
            confidence = max(confidence, 0.4)

        # 检查请求模式（简单）
        if len(dynamic_requests) > 50:
            # 检查是否在短时间内发送大量相同请求
            recent_requests = dynamic_requests[-50:]
            unique_urls = set(r['url'] for r in recent_requests)
            if len(unique_urls) == 1:
                alerts.append("重复请求: 单一URL被频繁请求")
                confidence = max(confidence, 0.5)

        # 检查连接频率
        if self._check_connection_rate(ip, now):
            alerts.append("连接频率异常")
            confidence = max(confidence, 0.4)

        # 计算严重程度
        severity = self._calculate_severity(confidence)

        return {
            'detected': len(alerts) > 0,
            'confidence': confidence,
            'severity': severity,
            'details': '; '.join(alerts) if alerts else 'No DDoS patterns detected',
            'request_count': len(requests)
        }

    def _is_static_resource(self, url: str) -> bool:
        path = url.split('?', 1)[0].lower()
        _, ext = os.path.splitext(path)
        return ext in {
            '.css', '.js', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico',
            '.webp', '.woff', '.woff2', '.ttf', '.eot', '.map', '.mp4', '.webm'
        }

    def _check_connection_rate(self, ip: str, now: datetime) -> bool:
        """检查连接速率"""
        if ip not in self.ip_requests:
            return False

        # 检查10秒内的连接数
        requests = [r for r in self.ip_requests[ip]
                    if r['timestamp'] > now - timedelta(seconds=10) and not r.get('is_static')]

        # 如果在10秒内有超过50个请求，认为是异常
        return len(requests) > 50

    def _cleanup_old_records(self, now: datetime):
        """清理旧的请求记录"""
        cutoff = now - timedelta(seconds=self.max_history)

        for ip in list(self.ip_requests.keys()):
            # 保留最近的记录
            self.ip_requests[ip] = [r for r in self.ip_requests[ip] if r['timestamp'] > cutoff]

            # 如果没有记录了，删除该IP的条目
            if not self.ip_requests[ip]:
                del self.ip_requests[ip]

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

    def get_ip_request_count(self, ip: str) -> int:
        """获取特定IP的请求计数"""
        with self.lock:
            return len(self.ip_requests.get(ip, []))

    def get_top_attackers(self, limit: int = 10) -> List[tuple]:
        """获取攻击次数最多的IP"""
        with self.lock:
            sorted_ips = sorted(self.ip_requests.items(),
                               key=lambda x: len(x[1]),
                               reverse=True)
            return [(ip, len(reqs)) for ip, reqs in sorted_ips[:limit]]

    def reset_ip(self, ip: str):
        """重置特定IP的记录"""
        with self.lock:
            if ip in self.ip_requests:
                del self.ip_requests[ip]
