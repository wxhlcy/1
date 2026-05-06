# -*- coding: utf-8 -*-
"""
ML推理引擎 - 加载训练好的模型进行实时检测
"""

import os
import joblib
import numpy as np
from typing import Dict, Any, List, Optional
from datetime import datetime
import json

try:
    from sklearn.ensemble import RandomForestClassifier, IsolationForest
    from sklearn.preprocessing import StandardScaler
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False

try:
    import xgboost as xgb
    XGBOOST_AVAILABLE = True
except ImportError:
    XGBOOST_AVAILABLE = False

from .feature_extractor import FeatureExtractor


class MLEngine:
    """机器学习推理引擎"""

    def __init__(self, model_type: str = 'random_forest', model_path: Optional[str] = None):
        """
        初始化ML引擎

        Args:
            model_type: 模型类型 ('random_forest', 'xgboost', 'isolation_forest')
            model_path: 模型文件路径
        """
        self.model_type = model_type
        self.model_path = model_path
        self.model = None
        self.scaler = None
        self.feature_extractor = FeatureExtractor()
        self.feature_names = self.feature_extractor.get_feature_names()
        self.model_loaded = False
        self.confidence_threshold = 0.6
        self.load_model()

    def load_model(self):
        """加载模型"""
        if not SKLEARN_AVAILABLE:
            print("[WARNING] scikit-learn not available, ML engine disabled")
            return

        if self.model_path and os.path.exists(self.model_path):
            try:
                model_data = joblib.load(self.model_path)
                self.model = model_data.get('model')
                self.scaler = model_data.get('scaler')
                self.feature_names = model_data.get('feature_names', self.feature_names)
                self.model_loaded = True
                print(f"[ML] Model loaded: {self.model_path}")
            except Exception as e:
                print(f"[ERROR] Failed to load model: {e}")
        else:
            print(f"[INFO] Model not found at {self.model_path}, using default model")
            # 创建默认模型
            self._create_default_model()

    def _create_default_model(self):
        """创建默认模型"""
        try:
            self.model = RandomForestClassifier(
                n_estimators=50,
                max_depth=10,
                random_state=42
            )
            self.scaler = StandardScaler()
            self.model_loaded = True
            print("[ML] Default model created (untrained)")
        except Exception as e:
            print(f"[ERROR] Failed to create default model: {e}")

    def predict(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        预测请求是否为攻击

        Args:
            request_data: 请求数据

        Returns:
            预测结果
        """
        if not self.model_loaded:
            return {
                'detected': False,
                'confidence': 0.0,
                'method': 'ml',
                'model_type': self.model_type,
                'message': 'Model not loaded'
            }

        try:
            # 提取特征
            features = self.feature_extractor.extract_features(request_data)
            feature_vector = np.array([list(features.values())])

            # 标准化
            if self.scaler:
                feature_vector = self.scaler.transform(feature_vector)

            # 预测
            if self.model_type == 'isolation_forest':
                # 异常检测模型
                prediction = self.model.predict(feature_vector)[0]
                score = self.model.score_samples(feature_vector)[0]
                confidence = abs(score)  # 异常分数绝对值作为置信度
                detected = prediction == -1  # -1表示异常
            else:
                # 分类模型
                prediction = self.model.predict(feature_vector)[0]
                proba = self.model.predict_proba(feature_vector)[0]
                confidence = max(proba)
                detected = prediction == 1

            # 置信度过滤
            if confidence < self.confidence_threshold:
                detected = False

            # 获取重要特征
            feature_importance = self._get_feature_importance(features)

            return {
                'detected': detected,
                'confidence': float(confidence),
                'prediction': int(prediction),
                'method': 'ml',
                'model_type': self.model_type,
                'top_features': feature_importance,
                'timestamp': datetime.now().isoformat()
            }

        except Exception as e:
            print(f"[ERROR] Prediction failed: {e}")
            return {
                'detected': False,
                'confidence': 0.0,
                'method': 'ml',
                'error': str(e)
            }

    def _get_feature_importance(self, features: Dict[str, Any], top_n: int = 5) -> List[Dict[str, Any]]:
        """获取最重要的特征"""
        if hasattr(self.model, 'feature_importances_'):
            importances = self.model.feature_importances_
            indices = np.argsort(importances)[::-1][:top_n]

            top_features = []
            for idx in indices:
                top_features.append({
                    'name': self.feature_names[idx],
                    'value': float(features[self.feature_names[idx]]),
                    'importance': float(importances[idx])
                })
            return top_features

        return []

    def batch_predict(self, requests: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        批量预测

        Args:
            requests: 请求数据列表

        Returns:
            预测结果列表
        """
        if not self.model_loaded:
            return [{
                'detected': False,
                'confidence': 0.0,
                'message': 'Model not loaded'
            }] * len(requests)

        try:
            # 批量提取特征
            features_list = []
            for req in requests:
                features = self.feature_extractor.extract_features(req)
                features_list.append(list(features.values()))

            feature_matrix = np.array(features_list)

            # 标准化
            if self.scaler:
                feature_matrix = self.scaler.transform(feature_matrix)

            # 批量预测
            predictions = self.model.predict(feature_matrix)

            if hasattr(self.model, 'predict_proba'):
                probas = self.model.predict_proba(feature_matrix)
                confidences = np.max(probas, axis=1)
            else:
                confidences = np.ones(len(requests)) * 0.5

            results = []
            for i, (pred, conf) in enumerate(zip(predictions, confidences)):
                results.append({
                    'detected': bool(pred == 1),
                    'confidence': float(conf),
                    'prediction': int(pred)
                })

            return results

        except Exception as e:
            print(f"[ERROR] Batch prediction failed: {e}")
            return [{
                'detected': False,
                'confidence': 0.0,
                'error': str(e)
            }] * len(requests)

    def set_threshold(self, threshold: float):
        """设置置信度阈值"""
        self.confidence_threshold = max(0.0, min(1.0, threshold))

    def get_model_info(self) -> Dict[str, Any]:
        """获取模型信息"""
        return {
            'model_type': self.model_type,
            'model_loaded': self.model_loaded,
            'model_path': self.model_path,
            'feature_count': len(self.feature_names),
            'confidence_threshold': self.confidence_threshold
        }


class AnomalyDetector:
    """异常检测器（使用无监督学习）"""

    def __init__(self, contamination: float = 0.1):
        """
        初始化异常检测器

        Args:
            contamination: 异常样本比例估计
        """
        self.contamination = contamination
        self.model = None
        self.scaler = None
        self.feature_extractor = FeatureExtractor()
        self.trained = False

    def train(self, normal_requests: List[Dict[str, Any]]):
        """
        使用正常流量训练异常检测器

        Args:
            normal_requests: 正常请求数据
        """
        try:
            # 提取特征
            features = []
            for req in normal_requests:
                feat = self.feature_extractor.extract_features(req)
                features.append(list(feat.values()))

            X = np.array(features)

            # 标准化
            self.scaler = StandardScaler()
            X_scaled = self.scaler.fit_transform(X)

            # 训练Isolation Forest
            self.model = IsolationForest(
                contamination=self.contamination,
                random_state=42
            )
            self.model.fit(X_scaled)

            self.trained = True
            print(f"[Anomaly] Trained on {len(normal_requests)} normal requests")

        except Exception as e:
            print(f"[ERROR] Anomaly detector training failed: {e}")

    def predict(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        预测请求是否异常

        Args:
            request_data: 请求数据

        Returns:
            预测结果
        """
        if not self.trained:
            return {
                'detected': False,
                'confidence': 0.0,
                'anomaly_score': 0.0,
                'message': 'Model not trained'
            }

        try:
            # 提取特征
            features = self.feature_extractor.extract_features(request_data)
            feature_vector = np.array([list(features.values())])

            # 标准化
            X_scaled = self.scaler.transform(feature_vector)

            # 预测
            prediction = self.model.predict(X_scaled)[0]
            score = self.model.score_samples(X_scaled)[0]

            detected = prediction == -1  # -1表示异常
            confidence = abs(score)

            return {
                'detected': detected,
                'confidence': float(confidence),
                'anomaly_score': float(score),
                'method': 'anomaly_detection'
            }

        except Exception as e:
            print(f"[ERROR] Anomaly prediction failed: {e}")
            return {
                'detected': False,
                'confidence': 0.0,
                'error': str(e)
            }
