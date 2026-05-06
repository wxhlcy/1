# -*- coding: utf-8 -*-
"""
模型训练脚本 - 训练和评估机器学习模型
"""

import os
import sys
import argparse
import json
from datetime import datetime

# 添加项目路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ml_detection import ModelTrainer, DataCollector


def load_csidr_dataset(dataset_path: str) -> tuple:
    """
    加载CSIC HTTP Dataset（常用的Web安全数据集）

    Args:
        dataset_path: 数据集路径

    Returns:
        请求数据和标签
    """
    # CSIC数据集格式：正常请求和攻击请求分开存储
    # 这里需要根据实际数据集格式进行解析

    requests = []
    labels = []

    # 示例：从JSON文件加载
    if dataset_path.endswith('.json'):
        with open(dataset_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
            for item in data:
                requests.append(item['request'])
                labels.append(item['label'])

    # 示例：从收集的数据文件加载
    elif dataset_path.endswith('.jsonl'):
        collector = DataCollector()
        requests, labels, attack_types = collector.load_dataset(dataset_path)

    print(f"[Dataset] Loaded {len(requests)} samples")

    return requests, labels


def generate_training_samples() -> tuple:
    """
    生成训练样本（用于测试）

    Returns:
        请求数据和标签
    """
    # 正常请求样本
    normal_requests = [
        {
            'method': 'GET',
            'url': 'http://example.com/products',
            'headers': {'User-Agent': 'Mozilla/5.0'},
            'body': '',
            'query': ''
        },
        {
            'method': 'POST',
            'url': 'http://example.com/login',
            'headers': {'User-Agent': 'Mozilla/5.0', 'Content-Type': 'application/json'},
            'body': '{"username":"admin","password":"pass"}',
            'query': ''
        },
        {
            'method': 'GET',
            'url': 'http://example.com/page?id=123',
            'headers': {'User-Agent': 'Mozilla/5.0'},
            'body': '',
            'query': 'id=123'
        }
    ] * 50  # 重复50次

    # SQL注入样本
    sql_injection_requests = [
        {
            'method': 'GET',
            'url': "http://example.com/products?id=1' OR '1'='1",
            'headers': {'User-Agent': 'Mozilla/5.0'},
            'body': '',
            'query': "id=1' OR '1'='1"
        },
        {
            'method': 'GET',
            'url': 'http://example.com/products?id=1 UNION SELECT NULL,NULL,NULL',
            'headers': {'User-Agent': 'Mozilla/5.0'},
            'body': '',
            'query': 'id=1 UNION SELECT NULL,NULL,NULL'
        },
        {
            'method': 'POST',
            'url': 'http://example.com/login',
            'headers': {'User-Agent': 'Mozilla/5.0', 'Content-Type': 'application/x-www-form-urlencoded'},
            'body': "username=admin'--&password=pass",
            'query': ''
        }
    ] * 30

    # XSS样本
    xss_requests = [
        {
            'method': 'GET',
            'url': "http://example.com/search?q=<script>alert('xss')</script>",
            'headers': {'User-Agent': 'Mozilla/5.0'},
            'body': '',
            'query': "q=<script>alert('xss')</script>"
        },
        {
            'method': 'POST',
            'url': 'http://example.com/comment',
            'headers': {'User-Agent': 'Mozilla/5.0', 'Content-Type': 'application/json'},
            'body': '{"comment":"<img src=x onerror=alert(1)>"}',
            'query': ''
        }
    ] * 30

    # 路径遍历样本
    path_traversal_requests = [
        {
            'method': 'GET',
            'url': 'http://example.com/file?path=../../../etc/passwd',
            'headers': {'User-Agent': 'Mozilla/5.0'},
            'body': '',
            'query': 'path=../../../etc/passwd'
        },
        {
            'method': 'GET',
            'url': 'http://example.com/file?path=..\\..\\..\\windows\\system32',
            'headers': {'User-Agent': 'Mozilla/5.0'},
            'body': '',
            'query': 'path=..\\..\\..\\windows\\system32'
        }
    ] * 25

    # 命令注入样本
    command_injection_requests = [
        {
            'method': 'GET',
            'url': 'http://example.com/ping?ip=127.0.0.1; cat /etc/passwd',
            'headers': {'User-Agent': 'Mozilla/5.0'},
            'body': '',
            'query': 'ip=127.0.0.1; cat /etc/passwd'
        },
        {
            'method': 'POST',
            'url': 'http://example.com/run',
            'headers': {'User-Agent': 'Mozilla/5.0', 'Content-Type': 'application/x-www-form-urlencoded'},
            'body': 'cmd=dir | type config.ini',
            'query': ''
        }
    ] * 25

    # 组合所有样本
    all_requests = normal_requests + sql_injection_requests + xss_requests + \
                   path_traversal_requests + command_injection_requests

    # 生成标签
    normal_count = len(normal_requests)
    total = len(all_requests)
    labels = [0] * normal_count + [1] * (total - normal_count)

    # 打乱数据
    import random
    combined = list(zip(all_requests, labels))
    random.shuffle(combined)
    all_requests, labels = zip(*combined)

    print(f"[Dataset] Generated {len(all_requests)} training samples")
    print(f"  - Normal: {normal_count}")
    print(f"  - Attack: {total - normal_count}")

    return list(all_requests), list(labels)


def main():
    """主函数"""
    parser = argparse.ArgumentParser(description='IDS机器学习模型训练')
    parser.add_argument('--model', '-m', type=str, default='random_forest',
                       choices=['random_forest', 'xgboost', 'mlp'],
                       help='模型类型')
    parser.add_argument('--dataset', '-d', type=str, default=None,
                       help='数据集路径（不指定则使用生成的样本）')
    parser.add_argument('--output', '-o', type=str, default='models',
                       help='模型输出目录')
    parser.add_argument('--test-size', '-t', type=float, default=0.2,
                       help='测试集比例')
    parser.add_argument('--balance', '-b', action='store_true',
                       help='平衡数据集（使用SMOTE）')
    parser.add_argument('--cross-validate', '-cv', action='store_true',
                       help='执行交叉验证')

    args = parser.parse_args()

    print("=" * 60)
    print("           IDS 机器学习模型训练")
    print("=" * 60)
    print()

    # 加载数据集
    if args.dataset and os.path.exists(args.dataset):
        print(f"[Load] Loading dataset from: {args.dataset}")
        requests, labels = load_csidr_dataset(args.dataset)
    else:
        print("[Load] Using generated training samples")
        print("[Note] For production, use real traffic data or public datasets")
        print("      such as CSIC HTTP Dataset, CICIDS2017, etc.")
        requests, labels = generate_training_samples()

    if len(requests) < 10:
        print("[Error] Insufficient training data!")
        return

    print()

    # 创建训练器
    trainer = ModelTrainer(output_dir=args.output)

    # 准备数据集
    print("[Prepare] Preparing dataset...")
    X, y = trainer.prepare_dataset(requests, labels)
    print()

    # 交叉验证（可选）
    if args.cross_validate:
        print("[CV] Performing cross-validation...")
        cv_results = trainer.cross_validate(X, y, model_type=args.model, cv=5)
        print(f"  - Mean F1 Score: {cv_results['mean_f1']:.4f} ± {cv_results['std_f1']:.4f}")
        print()

    # 训练模型
    print(f"[Train] Training {args.model} model...")
    results = trainer.train(
        X, y,
        model_type=args.model,
        test_size=args.test_size,
        balance_data=args.balance
    )
    print()

    # 打印训练结果
    print("=" * 60)
    print("           训练结果")
    print("=" * 60)
    print(f"Model Type:        {results['model_type']}")
    print(f"Training Samples:   {results['train_samples']}")
    print(f"Test Samples:       {results['test_samples']}")
    print()
    print("Performance:")
    print(f"  - Train Accuracy: {results['train_accuracy']:.4f}")
    print(f"  - Test Accuracy:  {results['test_accuracy']:.4f}")
    print(f"  - F1 Score:       {results['test_f1_score']:.4f}")
    if results.get('test_auc'):
        print(f"  - AUC Score:      {results['test_auc']:.4f}")
    print()

    # 混淆矩阵
    print("Confusion Matrix:")
    cm = results['confusion_matrix']
    print(f"  TN: {cm[0][0]:4d} | FP: {cm[0][1]:4d}")
    print(f"  FN: {cm[1][0]:4d} | TP: {cm[1][1]:4d}")
    print()

    # 特征重要性
    if results.get('feature_importance'):
        print("Top 10 Important Features:")
        for i, (name, importance) in enumerate(results['feature_importance'], 1):
            print(f"  {i:2d}. {name:30s} ({importance:.4f})")
    print()

    # 保存模型
    print("=" * 60)
    model_path = trainer.save_model(results['model'], f'ids_{args.model}', results)
    print()

    print("[Success] Model training completed!")
    print(f"[Info] Model saved to: {model_path}")
    print(f"[Info] Update config.py to use the new model")


if __name__ == '__main__':
    main()
