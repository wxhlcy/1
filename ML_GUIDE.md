# 机器学习检测模块使用指南

## 概述

本项目集成了基于机器学习的智能检测功能，可以与现有的规则检测引擎配合使用，提高检测准确率并降低误报。

## 架构说明

```
┌─────────────────────────────────────────────────────────┐
│                    HTTP请求                            │
└─────────────────────┬───────────────────────────────────┘
                      │
                      ▼
┌─────────────────────────────────────────────────────────┐
│              特征提取 (FeatureExtractor)               │
│  - 提取50+维特征：URL、Header、Body、统计特征等         │
└─────────────────────┬───────────────────────────────────┘
                      │
                      ▼
        ┌─────────────┴─────────────┐
        │                           │
        ▼                           ▼
┌───────────────────┐     ┌───────────────────┐
│   规则检测引擎     │     │   ML检测引擎      │
│  (现有analyzers)  │     │  (ML Engine)     │
└─────────┬─────────┘     └─────────┬─────────┘
          │                         │
          └─────────────┬───────────┘
                        ▼
            ┌───────────────────────┐
            │   集成检测 (Ensemble)  │
            │  - 加权融合           │
            │  - 置信度计算         │
            └───────────┬───────────┘
                        │
                        ▼
              ┌─────────────────────┐
              │   最终决策         │
              │  - 告警或拦截      │
              │  - 记录日志        │
              └─────────────────────┘
```

## 快速开始

### 1. 安装依赖

```bash
pip install -r requirements.txt
```

### 2. 生成训练数据

```bash
# 使用内置样本训练（快速测试）
python train_model.py

# 从数据库收集真实数据
python collect_training_data.py collect -o training_data.jsonl
python train_model.py -d training_data.jsonl
```

### 3. 选择模型类型

```bash
# 随机森林（推荐，训练快，效果好）
python train_model.py --model random_forest

# XGBoost（性能更好，训练较慢）
python train_model.py --model xgboost

# 多层感知机（神经网络）
python train_model.py --model mlp
```

### 4. 训练参数

```bash
# 使用SMOTE平衡数据集
python train_model.py --balance

# 调整测试集比例
python train_model.py --test-size 0.3

# 执行交叉验证
python train_model.py --cross-validate

# 完整示例
python train_model.py --model xgboost --balance --cross-validate --test-size 0.25
```

### 5. 更新配置

训练完成后，更新 `config.py` 中的模型路径：

```python
DETECTION = {
    'enabled_analyzers': ['sql_injection', 'xss', 'command_injection', 'ml_detection'],
    'use_ml': True,
    'ml_model_path': 'models/ids_random_forest_20240126_120000.joblib',  # 更新为实际路径
    'ml_model_type': 'random_forest',
    'ml_confidence_threshold': 0.6,
}
```

### 6. 重启IDS检测服务

```bash
python -m web.app
```

## 特征说明

特征提取器提取以下几类特征：

### URL相关特征
- `url_length` - URL长度
- `path_length` - 路径长度
- `query_length` - 查询参数长度
- `path_segment_count` - 路径段数量
- `url_encoding_ratio` - URL编码比例
- 特殊字符计数（引号、点、斜杠等）

### 参数相关特征
- `param_count` - 参数数量
- `avg_param_length` - 平均参数值长度
- `max_param_length` - 最大参数值长度

### Body相关特征
- `body_length` - Body长度
- `body_line_count` - 行数
- `is_json` - 是否JSON格式

### Header相关特征
- `header_count` - Header数量
- `user_agent_length` - User-Agent长度
- `cookie_length` - Cookie长度
- 可疑Header检测

### 攻击模式特征
- `sql_keyword_count` - SQL关键词数量
- `xss_keyword_count` - XSS关键词数量
- `path_traversal_count` - 路径遍历模式数量
- `command_keyword_count` - 命令注入关键词数量

### 文本统计特征
- `content_entropy` - 内容熵（检测随机/加密内容）
- `unique_char_ratio` - 唯一字符比例

## 高级使用

### 1. 自定义特征提取

```python
from ml_detection import FeatureExtractor

extractor = FeatureExtractor()

# 提取单个请求的特征
features = extractor.extract_features(request_data)

# 提取特征向量（用于训练）
feature_vector = extractor.extract_feature_vector(request_data)

# 获取所有特征名称
feature_names = extractor.get_feature_names()
```

### 2. 使用集成检测器

```python
from ml_detection import EnsembleDetector

# 创建集成检测器
detector = EnsembleDetector(
    ml_model_path='models/ids_random_forest.joblib',
    use_anomaly_detection=True
)

# 设置权重
detector.set_weights(rule=0.5, ml=0.4, anomaly=0.1)

# 设置阈值
detector.set_threshold(0.6)

# 分析请求（包含规则检测结果）
result = detector.analyze(request_data, rule_results=rule_results)

# 获取特征解释
explanations = detector.get_feature_explanations(request_data)
```

### 3. 异常检测训练

```python
from ml_detection import AnomalyDetector

# 创建异常检测器
detector = AnomalyDetector(contamination=0.1)

# 使用正常流量训练
detector.train(normal_requests)

# 预测异常
result = detector.predict(request_data)
```

### 4. 自定义模型训练

```python
from ml_detection import ModelTrainer

# 创建训练器
trainer = ModelTrainer(output_dir='models')

# 准备数据
X, y = trainer.prepare_dataset(requests, labels)

# 训练自定义参数
results = trainer.train(
    X, y,
    model_type='random_forest',
    test_size=0.2,
    balance_data=True
)

# 保存模型
model_path = trainer.save_model(results['model'], 'my_model', results)
```

## 数据集建议

### 公共数据集

1. **CSIC HTTP Dataset**
   - 西班牙国家网络安全研究院
   - 包含正常和异常HTTP请求
   - 适用于Web攻击检测

2. **CICIDS2017**
   - 加拿大网络安全研究所
   - 包含多种攻击类型
   - 标注完整

3. **UNSW-NB15**
   - 包含正常和异常网络流量
   - 9种攻击类型

### 数据收集建议

1. 收集正常流量：从日志中提取正常请求
2. 收集攻击样本：
   - 使用漏洞扫描器（如SQLMap）生成测试数据
   - 从数据库警报中提取
   - 使用公开的攻击payload集合
3. 平衡数据集：使用SMOTE或过采样/欠采样

## 性能优化

### 1. 模型选择

| 模型 | 训练速度 | 推理速度 | 准确率 | 内存占用 |
|------|---------|---------|--------|---------|
| 随机森林 | 快 | 中 | 高 | 中 |
| XGBoost | 中 | 快 | 很高 | 低 |
| MLP | 慢 | 快 | 中 | 低 |
| Isolation Forest | 快 | 快 | 中 | 低 |

### 2. 特征选择

根据训练结果的特征重要性，选择最重要的特征：

```python
# 只使用前20个重要特征
important_features = [f['name'] for f in feature_importance[:20]]
```

### 3. 批量预测

对于高流量场景，使用批量预测提高效率：

```python
results = ml_engine.batch_predict(requests)
```

## 常见问题

### Q1: 如何处理数据不平衡？

使用SMOTE进行过采样：

```bash
python train_model.py --balance
```

### Q2: 如何降低误报率？

1. 提高置信度阈值
2. 增加正常样本训练
3. 调整集成权重，增加规则检测权重

```python
detector.set_weights(rule=0.7, ml=0.3)
detector.set_threshold(0.8)
```

### Q3: 如何定期更新模型？

```bash
# 收集新数据
python collect_training_data.py collect -o new_data.jsonl

# 合并数据
cat training_data.jsonl new_data.jsonl > combined.jsonl

# 重新训练
python train_model.py -d combined.jsonl
```

### Q4: 模型文件损坏怎么办？

保留训练脚本和数据，重新训练模型：

```bash
python train_model.py -d training_data.jsonl
```

## 实验建议

1. **基线对比**：对比规则检测 vs ML检测 vs 集成检测的性能
2. **消融实验**：测试不同特征组合的影响
3. **阈值调优**：绘制ROC曲线，选择最佳阈值
4. **A/B测试**：在部分流量上启用ML检测，对比效果

## 参考文献

1. CSIC-2010 HTTP Dataset: http://www.isi.csic.es/dataset/
2. CICIDS2017: https://www.unb.ca/cic/datasets/ids-2017.html
3. OWASP Top 10: https://owasp.org/www-project-top-ten/

## 许可证

毕业设计作品，仅供学习和研究使用。
