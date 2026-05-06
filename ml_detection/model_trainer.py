# -*- coding: utf-8 -*-
"""
模型训练器 - 训练和评估机器学习模型
"""

import os
import joblib
import numpy as np
import json
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import (
    classification_report, confusion_matrix, roc_auc_score,
    precision_recall_curve, f1_score, accuracy_score
)

try:
    from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
    from sklearn.svm import SVC
    from sklearn.neural_network import MLPClassifier
    from sklearn.preprocessing import StandardScaler
    from imblearn.over_sampling import SMOTE
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False

try:
    import xgboost as xgb
    XGBOOST_AVAILABLE = True
except ImportError:
    XGBOOST_AVAILABLE = False

from .feature_extractor import FeatureExtractor


class ModelTrainer:
    """模型训练器"""

    def __init__(self, output_dir: str = 'models'):
        """
        初始化训练器

        Args:
            output_dir: 模型输出目录
        """
        self.output_dir = output_dir
        self.feature_extractor = FeatureExtractor()
        self.scaler = StandardScaler()
        os.makedirs(output_dir, exist_ok=True)

    def prepare_dataset(self, requests: List[Dict[str, Any]], labels: List[int]) -> Tuple[np.ndarray, np.ndarray]:
        """
        准备训练数据集

        Args:
            requests: 请求数据列表
            labels: 标签列表 (0=正常, 1=攻击)

        Returns:
            特征矩阵和标签数组
        """
        if len(requests) != len(labels):
            raise ValueError("请求数量和标签数量不匹配")

        # 提取特征
        features = []
        for req in requests:
            feat = self.feature_extractor.extract_features(req)
            features.append(list(feat.values()))

        X = np.array(features)
        y = np.array(labels)

        print(f"[Dataset] Total samples: {len(X)}")
        print(f"[Dataset] Normal samples: {np.sum(y == 0)}")
        print(f"[Dataset] Attack samples: {np.sum(y == 1)}")

        return X, y

    def train_random_forest(self, X_train: np.ndarray, y_train: np.ndarray,
                            n_estimators: int = 100, max_depth: int = 15,
                            random_state: int = 42) -> Any:
        """
        训练随机森林模型

        Args:
            X_train: 训练特征
            y_train: 训练标签
            n_estimators: 树的数量
            max_depth: 最大深度
            random_state: 随机种子

        Returns:
            训练好的模型
        """
        model = RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            random_state=random_state,
            class_weight='balanced',
            n_jobs=-1
        )
        model.fit(X_train, y_train)
        return model

    def train_xgboost(self, X_train: np.ndarray, y_train: np.ndarray,
                     n_estimators: int = 100, max_depth: int = 6,
                     learning_rate: float = 0.1) -> Any:
        """
        训练XGBoost模型

        Args:
            X_train: 训练特征
            y_train: 训练标签
            n_estimators: 迭代次数
            max_depth: 最大深度
            learning_rate: 学习率

        Returns:
            训练好的模型
        """
        if not XGBOOST_AVAILABLE:
            print("[WARNING] XGBoost not available, falling back to Random Forest")
            return self.train_random_forest(X_train, y_train)

        model = xgb.XGBClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            learning_rate=learning_rate,
            random_state=42,
            n_jobs=-1,
            eval_metric='logloss'
        )
        model.fit(X_train, y_train)
        return model

    def train_mlp(self, X_train: np.ndarray, y_train: np.ndarray,
                  hidden_layers: Tuple = (100, 50),
                  max_iter: int = 500) -> Any:
        """
        训练多层感知机模型

        Args:
            X_train: 训练特征
            y_train: 训练标签
            hidden_layers: 隐藏层结构
            max_iter: 最大迭代次数

        Returns:
            训练好的模型
        """
        model = MLPClassifier(
            hidden_layer_sizes=hidden_layers,
            max_iter=max_iter,
            random_state=42,
            early_stopping=True,
            validation_fraction=0.1
        )
        model.fit(X_train, y_train)
        return model

    def train(self, X: np.ndarray, y: np.ndarray, model_type: str = 'random_forest',
              test_size: float = 0.2, balance_data: bool = True) -> Dict[str, Any]:
        """
        训练模型

        Args:
            X: 特征矩阵
            y: 标签数组
            model_type: 模型类型
            test_size: 测试集比例
            balance_data: 是否平衡数据集

        Returns:
            训练结果
        """
        # 划分训练集和测试集
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=42, stratify=y
        )

        # 数据标准化
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)

        # 数据平衡（可选）
        if balance_data:
            smote = SMOTE(random_state=42)
            X_train_balanced, y_train_balanced = smote.fit_resample(X_train_scaled, y_train)
            print(f"[Balance] Before: {len(y_train)} samples")
            print(f"[Balance] After: {len(y_train_balanced)} samples")
        else:
            X_train_balanced, y_train_balanced = X_train_scaled, y_train

        # 选择并训练模型
        if model_type == 'xgboost':
            model = self.train_xgboost(X_train_balanced, y_train_balanced)
        elif model_type == 'mlp':
            model = self.train_mlp(X_train_balanced, y_train_balanced)
        else:  # random_forest
            model = self.train_random_forest(X_train_balanced, y_train_balanced)

        # 评估模型
        results = self._evaluate_model(model, X_train_balanced, X_test_scaled,
                                      y_train_balanced, y_test)

        results['model_type'] = model_type
        results['train_samples'] = len(X_train_balanced)
        results['test_samples'] = len(X_test)

        return results

    def _evaluate_model(self, model: Any, X_train: np.ndarray, X_test: np.ndarray,
                       y_train: np.ndarray, y_test: np.ndarray) -> Dict[str, Any]:
        """评估模型性能"""
        # 训练集预测
        y_train_pred = model.predict(X_train)
        # 测试集预测
        y_test_pred = model.predict(X_test)

        # 获取预测概率（如果支持）
        if hasattr(model, 'predict_proba'):
            y_test_proba = model.predict_proba(X_test)[:, 1]
            auc = roc_auc_score(y_test, y_test_proba)
        else:
            y_test_proba = None
            auc = None

        # 计算指标
        train_accuracy = accuracy_score(y_train, y_train_pred)
        test_accuracy = accuracy_score(y_test, y_test_pred)
        test_f1 = f1_score(y_test, y_test_pred)

        # 混淆矩阵
        cm = confusion_matrix(y_test, y_test_pred)

        # 分类报告
        report = classification_report(y_test, y_test_pred, output_dict=True)

        # 特征重要性
        feature_importance = None
        if hasattr(model, 'feature_importances_'):
            feature_names = self.feature_extractor.get_feature_names()
            importance_dict = dict(zip(feature_names, model.feature_importances_))
            feature_importance = sorted(
                importance_dict.items(),
                key=lambda x: x[1],
                reverse=True
            )[:10]

        return {
            'train_accuracy': train_accuracy,
            'test_accuracy': test_accuracy,
            'test_f1_score': test_f1,
            'test_auc': auc,
            'confusion_matrix': cm.tolist(),
            'classification_report': report,
            'feature_importance': feature_importance,
            'model': model
        }

    def save_model(self, model: Any, model_name: str, results: Dict[str, Any] = None) -> str:
        """
        保存模型

        Args:
            model: 训练好的模型
            model_name: 模型名称
            results: 训练结果

        Returns:
            模型文件路径
        """
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"{model_name}_{timestamp}.joblib"
        filepath = os.path.join(self.output_dir, filename)

        model_data = {
            'model': model,
            'scaler': self.scaler,
            'feature_names': self.feature_extractor.get_feature_names(),
            'model_name': model_name,
            'timestamp': timestamp
        }

        if results:
            # 移除模型对象（已保存在model_data中）
            save_results = {k: v for k, v in results.items() if k != 'model'}
            model_data['results'] = save_results

        joblib.dump(model_data, filepath)
        print(f"[Save] Model saved to: {filepath}")

        # 保存训练报告
        if results:
            report_path = os.path.join(self.output_dir, f"{model_name}_report_{timestamp}.json")
            with open(report_path, 'w') as f:
                json.dump(save_results, f, indent=2, default=str)
            print(f"[Save] Report saved to: {report_path}")

        return filepath

    def load_model(self, filepath: str) -> Dict[str, Any]:
        """
        加载模型

        Args:
            filepath: 模型文件路径

        Returns:
            模型数据
        """
        return joblib.load(filepath)

    def cross_validate(self, X: np.ndarray, y: np.ndarray, model_type: str = 'random_forest',
                      cv: int = 5) -> Dict[str, Any]:
        """
        交叉验证

        Args:
            X: 特征矩阵
            y: 标签数组
            model_type: 模型类型
            cv: 折数

        Returns:
            交叉验证结果
        """
        # 标准化
        X_scaled = self.scaler.fit_transform(X)

        # 创建模型
        if model_type == 'xgboost':
            model = xgb.XGBClassifier(n_estimators=100, random_state=42, eval_metric='logloss')
        else:
            model = RandomForestClassifier(n_estimators=100, random_state=42, class_weight='balanced')

        # 交叉验证
        cv_scores = cross_val_score(model, X_scaled, y, cv=cv, scoring='f1')

        return {
            'mean_f1': cv_scores.mean(),
            'std_f1': cv_scores.std(),
            'scores': cv_scores.tolist()
        }


class DataCollector:
    """数据收集器 - 收集训练数据"""

    def __init__(self, output_file: str = 'training_data.jsonl'):
        """
        初始化数据收集器

        Args:
            output_file: 输出文件路径
        """
        self.output_file = output_file
        self.feature_extractor = FeatureExtractor()

    def collect_request(self, request_data: Dict[str, Any], label: int, attack_type: str = None):
        """
        收集请求数据

        Args:
            request_data: 请求数据
            label: 标签 (0=正常, 1=攻击)
            attack_type: 攻击类型（如果label=1）
        """
        # 提取特征
        features = self.feature_extractor.extract_features(request_data)

        # 保存数据
        record = {
            'request': request_data,
            'features': features,
            'label': label,
            'attack_type': attack_type,
            'timestamp': datetime.now().isoformat()
        }

        with open(self.output_file, 'a', encoding='utf-8') as f:
            f.write(json.dumps(record, ensure_ascii=False) + '\n')

    def load_dataset(self, filepath: str = None) -> Tuple[List[Dict[str, Any]], List[int], List[str]]:
        """
        加载数据集

        Args:
            filepath: 数据文件路径

        Returns:
            请求数据、标签、攻击类型
        """
        filepath = filepath or self.output_file

        requests = []
        labels = []
        attack_types = []

        if not os.path.exists(filepath):
            print(f"[Warning] Dataset file not found: {filepath}")
            return requests, labels, attack_types

        with open(filepath, 'r', encoding='utf-8') as f:
            for line in f:
                record = json.loads(line)
                requests.append(record['request'])
                labels.append(record['label'])
                attack_types.append(record.get('attack_type'))

        print(f"[Dataset] Loaded {len(requests)} samples from {filepath}")

        return requests, labels, attack_types

    def export_csv(self, filepath: str, output_csv: str):
        """
        将数据集导出为CSV格式

        Args:
            filepath: 数据文件路径
            output_csv: 输出CSV路径
        """
        import pandas as pd

        requests, labels, attack_types = self.load_dataset(filepath)

        # 提取特征
        feature_list = []
        for req in requests:
            features = self.feature_extractor.extract_features(req)
            feature_list.append(features)

        # 创建DataFrame
        df = pd.DataFrame(feature_list)
        df['label'] = labels
        df['attack_type'] = attack_types

        # 保存
        df.to_csv(output_csv, index=False)
        print(f"[Export] Dataset exported to: {output_csv}")
