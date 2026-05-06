# -*- coding: utf-8 -*-
"""
集成检测器 - 融合规则检测和机器学习检测
"""

from typing import Dict, Any, List, Optional
from datetime import datetime
import json

from .feature_extractor import FeatureExtractor
from .ml_engine import MLEngine, AnomalyDetector


class EnsembleDetector:
    """集成检测器 - 融合多种检测方法"""

    def __init__(self, ml_model_path: Optional[str] = None,
                 use_anomaly_detection: bool = False):
        """
        初始化集成检测器

        Args:
            ml_model_path: ML模型路径
            use_anomaly_detection: 是否使用异常检测
        """
        self.feature_extractor = FeatureExtractor()
        self.ml_engine = MLEngine(model_path=ml_model_path)
        self.use_anomaly_detection = use_anomaly_detection

        if use_anomaly_detection:
            self.anomaly_detector = AnomalyDetector()
        else:
            self.anomaly_detector = None

        # 权重配置
        self.weights = {
            'rule': 0.6,
            'ml': 0.3,
            'anomaly': 0.1
        }

        # 阈值配置
        self.confidence_threshold = 0.5

    def analyze(self, request_data: Dict[str, Any], rule_results: List[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        集成分析请求

        Args:
            request_data: 请求数据
            rule_results: 规则检测结果（如果已有）

        Returns:
            融合检测结果
        """
        # 收集各检测器结果
        results = {
            'timestamp': datetime.now().isoformat(),
            'method': 'ensemble',
            'components': {}
        }

        # 1. 规则检测结果
        rule_detected = False
        rule_confidence = 0.0
        rule_details = []

        if rule_results:
            for result in rule_results:
                if result.get('detected'):
                    rule_detected = True
                    rule_confidence = max(rule_confidence, result.get('confidence', 0.5))
                    rule_details.append(result.get('details', ''))

        results['components']['rule'] = {
            'detected': rule_detected,
            'confidence': rule_confidence,
            'details': rule_details
        }

        # 2. ML检测结果
        ml_result = self.ml_engine.predict(request_data)
        results['components']['ml'] = ml_result

        # 3. 异常检测结果（可选）
        if self.use_anomaly_detection and self.anomaly_detector:
            anomaly_result = self.anomaly_detector.predict(request_data)
            results['components']['anomaly'] = anomaly_result

        # 4. 融合决策
        ensemble_result = self._fuse_results(results['components'])
        results.update(ensemble_result)

        # 5. 添加特征信息
        features = self.feature_extractor.extract_features(request_data)
        results['features'] = features

        return results

    def _fuse_results(self, components: Dict[str, Any]) -> Dict[str, Any]:
        """
        融合多个检测器的结果

        Args:
            components: 各组件检测结果

        Returns:
            融合后的结果
        """
        weighted_confidence = 0.0
        total_weight = 0.0
        detected_components = []
        attack_types = []

        # 规则检测
        if 'rule' in components and components['rule'].get('detected'):
            weighted_confidence += components['rule']['confidence'] * self.weights['rule']
            total_weight += self.weights['rule']
            detected_components.append('rule')

        # ML检测
        if 'ml' in components and components['ml'].get('detected'):
            weighted_confidence += components['ml']['confidence'] * self.weights['ml']
            total_weight += self.weights['ml']
            detected_components.append('ml')
            attack_types.append('ml_detected')

        # 异常检测
        if 'anomaly' in components and components['anomaly'].get('detected'):
            weighted_confidence += components['anomaly']['confidence'] * self.weights['anomaly']
            total_weight += self.weights['anomaly']
            detected_components.append('anomaly')
            attack_types.append('anomaly')

        # 计算综合置信度
        if total_weight > 0:
            final_confidence = weighted_confidence / total_weight
        else:
            final_confidence = 0.0

        # 综合判定
        detected = final_confidence >= self.confidence_threshold

        # 计算严重程度
        severity = self._calculate_severity(final_confidence, detected_components)

        return {
            'detected': detected,
            'confidence': float(final_confidence),
            'severity': severity,
            'detected_by': detected_components,
            'attack_types': attack_types,
            'details': f"Detected by: {', '.join(detected_components)}"
        }

    def _calculate_severity(self, confidence: float, components: List[str]) -> str:
        """根据置信度和检测组件计算严重程度"""
        if 'rule' in components and confidence >= 0.8:
            return 'critical'
        elif 'ml' in components and confidence >= 0.9:
            return 'critical'
        elif confidence >= 0.7:
            return 'high'
        elif confidence >= 0.5:
            return 'medium'
        else:
            return 'low'

    def set_weights(self, rule: float = 0.6, ml: float = 0.3, anomaly: float = 0.1):
        """
        设置各检测器的权重

        Args:
            rule: 规则检测权重
            ml: ML检测权重
            anomaly: 异常检测权重
        """
        total = rule + ml + anomaly
        if total > 0:
            self.weights = {
                'rule': rule / total,
                'ml': ml / total,
                'anomaly': anomaly / total
            }

    def set_threshold(self, threshold: float):
        """设置置信度阈值"""
        self.confidence_threshold = max(0.0, min(1.0, threshold))

    def get_feature_explanations(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        获取特征解释（用于调试和解释）

        Args:
            request_data: 请求数据

        Returns:
            特征解释
        """
        features = self.feature_extractor.extract_features(request_data)

        explanations = []

        # SQL注入相关特征
        if features['sql_keyword_count'] > 0:
            explanations.append({
                'type': 'sql_injection',
                'value': features['sql_keyword_count'],
                'message': f"检测到{features['sql_keyword_count']}个SQL关键词"
            })

        # XSS相关特征
        if features['xss_keyword_count'] > 0:
            explanations.append({
                'type': 'xss',
                'value': features['xss_keyword_count'],
                'message': f"检测到{features['xss_keyword_count']}个XSS关键词"
            })

        # 路径遍历相关特征
        if features['has_traversal']:
            explanations.append({
                'type': 'path_traversal',
                'value': 1,
                'message': "检测到路径遍历模式"
            })

        # 命令注入相关特征
        if features['command_keyword_count'] > 0:
            explanations.append({
                'type': 'command_injection',
                'value': features['command_keyword_count'],
                'message': f"检测到{features['command_keyword_count']}个命令注入关键词"
            })

        # 异常特征
        if features['content_entropy'] > 4.5:
            explanations.append({
                'type': 'high_entropy',
                'value': features['content_entropy'],
                'message': f"内容熵值异常高({features['content_entropy']:.2f})，可能包含加密或编码内容"
            })

        # URL编码特征
        if features['url_encoding_ratio'] > 0.3:
            explanations.append({
                'type': 'high_encoding',
                'value': features['url_encoding_ratio'],
                'message': f"URL编码比例高({features['url_encoding_ratio']:.2%})，可能是编码绕过攻击"
            })

        return {
            'features': features,
            'explanations': explanations,
            'summary': f"发现{len(explanations)}个可疑特征"
        }


class AdaptiveThreshold:
    """自适应阈值 - 根据历史数据动态调整阈值"""

    def __init__(self, window_size: int = 100, initial_threshold: float = 0.6):
        """
        初始化自适应阈值

        Args:
            window_size: 滑动窗口大小
            initial_threshold: 初始阈值
        """
        self.window_size = window_size
        self.current_threshold = initial_threshold
        self.history = []

    def update(self, confidence: float, label: int):
        """
        根据新的预测结果更新阈值

        Args:
            confidence: 预测置信度
            label: 真实标签 (0=正常, 1=攻击)
        """
        self.history.append({
            'confidence': confidence,
            'label': label,
            'timestamp': datetime.now().isoformat()
        })

        # 保持窗口大小
        if len(self.history) > self.window_size:
            self.history.pop(0)

        # 如果有足够的历史数据，计算新阈值
        if len(self.history) >= self.window_size // 2:
            self._recalculate_threshold()

    def _recalculate_threshold(self):
        """重新计算阈值"""
        # 分离正常和攻击样本
        normal_confs = [h['confidence'] for h in self.history if h['label'] == 0]
        attack_confs = [h['confidence'] for h in self.history if h['label'] == 1]

        if not normal_confs or not attack_confs:
            return

        # 计算分界点（找到最佳阈值）
        normal_mean = sum(normal_confs) / len(normal_confs)
        attack_mean = sum(attack_confs) / len(attack_confs)

        # 新阈值是两者中点
        new_threshold = (normal_mean + attack_mean) / 2

        # 平滑更新
        self.current_threshold = 0.7 * self.current_threshold + 0.3 * new_threshold

    def get_threshold(self) -> float:
        """获取当前阈值"""
        return self.current_threshold

    def get_statistics(self) -> Dict[str, Any]:
        """获取统计信息"""
        if not self.history:
            return {
                'current_threshold': self.current_threshold,
                'sample_count': 0
            }

        normal_count = sum(1 for h in self.history if h['label'] == 0)
        attack_count = sum(1 for h in self.history if h['label'] == 1)

        return {
            'current_threshold': self.current_threshold,
            'sample_count': len(self.history),
            'normal_samples': normal_count,
            'attack_samples': attack_count,
            'threshold_range': [min(h['confidence'] for h in self.history),
                               max(h['confidence'] for h in self.history)]
        }
