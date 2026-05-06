# -*- coding: utf-8 -*-
"""
机器学习检测分析器 - 基于ML的智能检测
"""

from typing import Dict, Any
from ml_detection import MLEngine, EnsembleDetector


class MlDetectionAnalyzer:
    """机器学习检测分析器"""

    def __init__(self, model_path: str = None):
        """
        初始化ML检测分析器

        Args:
            model_path: 模型文件路径
        """
        self.ensemble = EnsembleDetector(ml_model_path=model_path)

    def analyze(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        分析请求

        Args:
            request_data: 请求数据

        Returns:
            检测结果
        """
        # 使用集成检测器
        result = self.ensemble.analyze(request_data)

        # 转换为标准格式
        return {
            'detected': result.get('detected', False),
            'confidence': result.get('confidence', 0.0),
            'severity': result.get('severity', 'medium'),
            'details': result.get('details', 'ML detection'),
            'attack_type': 'ml_detected',
            'method': 'ml',
            'detected_by': result.get('detected_by', []),
            'features': result.get('features', {})
        }
