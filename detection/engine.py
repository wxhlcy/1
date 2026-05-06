# -*- coding: utf-8 -*-
"""
检测引擎 - 核心检测模块
"""

import re
import importlib
import os
import json
import time
from typing import List, Dict, Any, Optional
from importlib import reload
from config import DETECTION


class DetectionEngine:
    """检测引擎"""

    def __init__(self, db_manager=None):
        self.db_manager = db_manager
        self.analyzers = {}
        self._last_config_reload = 0
        self._config_reload_interval = 2
        self._load_analyzers()
        self._load_custom_rules()

    def _load_analyzers(self):
        """加载分析器"""
        analyzers_dir = os.path.dirname(__file__)

        for analyzer_name in DETECTION['enabled_analyzers']:
            try:
                module_path = f"detection.analyzers.{analyzer_name}"
                module = importlib.import_module(module_path)
                analyzer_class = getattr(module, f"{analyzer_name.title().replace('_', '')}Analyzer")
                self.analyzers[analyzer_name] = analyzer_class()
            except (ImportError, AttributeError) as e:
                print(f"Warning: Failed to load analyzer {analyzer_name}: {e}")

    def _load_custom_rules(self):
        """加载自定义规则"""
        # TODO: 从数据库或配置文件加载自定义规则
        pass

    def analyze_request(self, request_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        分析请求

        Args:
            request_data: 请求数据，包含 method, url, headers, body, client_ip 等

        Returns:
            检测结果列表
        """
        # 动态重新加载配置和检测器
        now = time.monotonic()
        if now - self._last_config_reload >= self._config_reload_interval:
            self._reload_config()
            self._last_config_reload = now

        alerts = []

        for analyzer_name, analyzer in self.analyzers.items():
            try:
                result = analyzer.analyze(request_data)

                if result and result['detected']:
                    alert = self._create_alert(request_data, analyzer_name, result)
                    alerts.append(alert)

                    # 如果置信度超过阈值且启用了自动封禁
                    if result.get('confidence', 0) >= DETECTION['confidence_threshold']:
                        self._handle_alert(alert)

            except Exception as e:
                print(f"Error in analyzer {analyzer_name}: {e}")

        return alerts

    def _reload_config(self):
        """动态重新加载配置"""
        global DETECTION
        try:
            import config
            reload(config)
            from config import DETECTION
            runtime_detection = self._load_runtime_detection_config()
            if runtime_detection:
                DETECTION.update(runtime_detection)
            # 重新加载检测器（如果配置改变）
            current_analyzers = set(DETECTION.get('enabled_analyzers', []))
            loaded_analyzers = set(self.analyzers.keys())

            # 加载新启用的分析器
            for analyzer_name in current_analyzers - loaded_analyzers:
                try:
                    module_path = f"detection.analyzers.{analyzer_name}"
                    module = importlib.import_module(module_path)
                    analyzer_class = getattr(module, f"{analyzer_name.title().replace('_', '')}Analyzer")
                    self.analyzers[analyzer_name] = analyzer_class()
                    print(f"[IDS] Enabled analyzer: {analyzer_name}")
                except (ImportError, AttributeError) as e:
                    print(f"Warning: Failed to load analyzer {analyzer_name}: {e}")

            # 移除已禁用的分析器
            for analyzer_name in loaded_analyzers - current_analyzers:
                if analyzer_name in self.analyzers:
                    del self.analyzers[analyzer_name]
                    print(f"[IDS] Disabled analyzer: {analyzer_name}")

        except Exception as e:
            print(f"Error reloading config: {e}")

    def _load_runtime_detection_config(self) -> Dict[str, Any]:
        config_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'ids_config.json')
        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                return json.load(f).get('detection', {})
        except Exception:
            return {}

    def _create_alert(self, request_data: Dict[str, Any],
                      attack_type: str, detection_result: Dict[str, Any]) -> Dict[str, Any]:
        """创建警报记录"""
        return {
            'source_ip': request_data.get('client_ip', 'unknown'),
            'target_ip': request_data.get('host', 'unknown'),
            'attack_type': attack_type,
            'severity': detection_result.get('severity', 'medium'),
            'confidence': detection_result.get('confidence', 0.5),
            'details': detection_result.get('details', ''),
            'request_method': request_data.get('method'),
            'request_url': request_data.get('url'),
            'request_headers': request_data.get('headers', {}),
            'request_body': request_data.get('body', ''),
            'blocked': False
        }

    def _handle_alert(self, alert: Dict[str, Any]):
        """处理警报"""
        # TODO: 触发IP封禁等响应机制
        pass

    def add_custom_rule(self, rule: Dict[str, Any]):
        """添加自定义规则"""
        # TODO: 实现自定义规则添加逻辑
        pass

    def remove_custom_rule(self, rule_id: int):
        """移除自定义规则"""
        # TODO: 实现自定义规则移除逻辑
        pass

    def get_statistics(self) -> Dict[str, Any]:
        """获取检测统计信息"""
        # TODO: 实现统计信息收集
        return {
            'total_requests': 0,
            'total_attacks': 0,
            'by_type': {},
            'blocked_ips': 0
        }
