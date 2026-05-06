# -*- coding: utf-8 -*-
"""
训练数据收集脚本 - 从真实流量中收集标注数据
"""

import os
import sys
import argparse
import json
from datetime import datetime

# 添加项目路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ml_detection import DataCollector
from database.db_manager import DatabaseManager


def collect_from_database(output_file: str, limit: int = 1000):
    """
    从数据库收集警报数据作为训练样本

    Args:
        output_file: 输出文件路径
        limit: 限制数量
    """
    db = DatabaseManager()
    collector = DataCollector(output_file)

    # 获取最近的警报（攻击样本）
    alerts = db.get_recent_alerts(limit=limit)

    # 获取部分正常请求（如果没有标注数据，可以从日志中提取）
    # 这里简化处理，假设数据库中存储的请求都经过过滤

    print(f"[Collect] Found {len(alerts)} alerts in database")

    for alert in alerts:
        # 构造请求数据
        request_data = {
            'method': alert.get('request_method', 'GET'),
            'url': alert.get('request_url', ''),
            'headers': alert.get('request_headers', {}),
            'body': alert.get('request_body', ''),
            'query': ''  # 需要从URL中提取
        }

        # 提取query参数
        from urllib.parse import urlparse
        parsed = urlparse(request_data['url'])
        request_data['query'] = parsed.query

        # 根据置信度确定标签
        confidence = alert.get('confidence', 0.5)
        label = 1 if confidence >= 0.6 else 0
        attack_type = alert.get('attack_type', 'unknown')

        # 收集数据
        collector.collect_request(request_data, label, attack_type)

    print(f"[Collect] Saved {len(alerts)} samples to {output_file}")


def import_labeled_data(input_file: str, db: DatabaseManager = None):
    """
    导入标注数据到数据库

    Args:
        input_file: 输入文件路径
        db: 数据库管理器
    """
    if db is None:
        db = DatabaseManager()

    collector = DataCollector()
    requests, labels, attack_types = collector.load_dataset(input_file)

    print(f"[Import] Loading {len(requests)} labeled samples")

    imported = 0
    for req, label, attack_type in zip(requests, labels, attack_types):
        if label == 1:  # 只导入攻击样本
            alert = {
                'source_ip': '0.0.0.0',  # 训练数据没有真实IP
                'target_ip': '0.0.0.0',
                'attack_type': attack_type or 'unknown',
                'severity': 'medium',
                'confidence': 0.7,
                'details': 'Imported from training data',
                'request_method': req.get('method'),
                'request_url': req.get('url'),
                'request_headers': req.get('headers', {}),
                'request_body': req.get('body', ''),
                'blocked': False
            }

            try:
                db.insert_alert(alert)
                imported += 1
            except Exception as e:
                print(f"[Warning] Failed to import sample: {e}")

    print(f"[Import] Imported {imported} attack samples")


def export_dataset(output_csv: str, input_file: str = None):
    """
    导出数据集为CSV格式

    Args:
        output_csv: 输出CSV路径
        input_file: 输入文件路径
    """
    collector = DataCollector()
    collector.export_csv(input_file, output_csv)


def main():
    """主函数"""
    parser = argparse.ArgumentParser(description='IDS训练数据收集')
    subparsers = parser.add_subparsers(dest='command', help='命令')

    # collect命令
    collect_parser = subparsers.add_parser('collect', help='从数据库收集数据')
    collect_parser.add_argument('-o', '--output', type=str, default='training_data.jsonl',
                              help='输出文件路径')
    collect_parser.add_argument('-l', '--limit', type=int, default=1000,
                              help='限制收集数量')

    # import命令
    import_parser = subparsers.add_parser('import', help='导入标注数据')
    import_parser.add_argument('-i', '--input', type=str, required=True,
                              help='输入文件路径')

    # export命令
    export_parser = subparsers.add_parser('export', help='导出数据集为CSV')
    export_parser.add_argument('-o', '--output', type=str, required=True,
                             help='输出CSV路径')
    export_parser.add_argument('-i', '--input', type=str, default='training_data.jsonl',
                             help='输入文件路径')

    args = parser.parse_args()

    if args.command == 'collect':
        print("[Start] Collecting training data from database...")
        collect_from_database(args.output, args.limit)
    elif args.command == 'import':
        print("[Start] Importing labeled data...")
        import_labeled_data(args.input)
    elif args.command == 'export':
        print("[Start] Exporting dataset to CSV...")
        export_dataset(args.output, args.input)
    else:
        parser.print_help()


if __name__ == '__main__':
    main()
