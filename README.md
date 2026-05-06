# 基于 Python 的入侵检测系统

基于 Python 的网络/Web 流量入侵检测系统，提供流量检测代理、规则检测、机器学习检测、告警管理、IP 封禁和 Web 可视化管理能力。

## 特性

- 多网站检测实例管理
- 6 种常见攻击类型检测：SQL 注入、XSS、DDoS、暴力破解、路径遍历、命令注入
- 规则检测与机器学习检测融合
- 自动 IP 封禁与告警闭环
- Web 可视化管理界面（暗色主题）
- 用户认证和权限管理
- 实时监控、统计和审计日志
- 系统配置 Web 化管理

## 快速开始

### 1. 安装依赖

```bash
pip install -r requirements.txt
```

### 2. 初始化数据库

```bash
# 启动 Web 服务时会自动初始化 SQLite 数据库
# 默认管理员账号：admin / admin123
```

### 3. 启动管理后台

```bash
python -m web.app
```

或

```bash
python web/app.py
```

### 4. 访问地址

- **Web 管理界面：** http://localhost:5000
- **默认账号：** admin / admin123

### 5. 启动 IDS 检测代理

在「网站管理」页面添加要检测的网站，配置 IDS 监听端口和后端地址，然后点击「启动」。也可以命令行启动：

```bash
python transparent_ids.py --listen 0.0.0.0 --port 8080 --backend-host 127.0.0.1 --backend-port 8081
```

## 文件结构

```
ids_system_ids_optimized/
├── web/                  # Web 管理界面
│   ├── app.py           # Flask 应用和 API 端点
│   ├── templates/       # HTML 模板
│   └── static/          # CSS 和 JS
├── auth/                # 用户认证模块
│   ├── auth_manager.py  # 认证管理
│   └── decorators.py    # 权限装饰器
├── detection/           # 检测引擎
│   ├── engine.py        # 主检测引擎
│   └── analyzers/       # 各类攻击检测器
├── ml_detection/        # 机器学习检测模块
├── database/            # 数据库模块
│   ├── db_manager.py    # 数据库管理器
│   └── schema.sql       # SQLite 数据库结构
├── config.py            # 默认配置
├── config_manager.py    # Web 配置管理器
├── site_manager.py      # 检测站点管理
├── ids_service.py       # IDS 检测服务管理
├── transparent_ids.py   # HTTP 流量检测代理
├── ip_blocker.py        # IP 封禁模块
├── train_model.py       # 模型训练脚本
└── requirements.txt     # 依赖包列表
```

## 使用说明

### 1. 登录系统

使用默认管理员账号登录后，可在系统设置中管理检测配置。

### 2. 添加网站

在「网站管理」页面添加要检测的网站，配置 IDS 监听端口和后端地址。

### 3. 启动检测

点击「启动」按钮后，系统会启动一个 IDS 检测代理实例。访问监听端口的 HTTP 流量会被采集、检测并转发到后端站点。

### 4. 查看监控

在仪表板查看实时攻击统计、告警数量和封禁情况。

### 5. 管理规则和封禁

在「规则管理」和「封禁 IP」页面管理检测规则和被封禁的 IP 地址。

## 机器学习检测

项目提供训练数据收集、特征提取、模型训练和实时推理模块：

```bash
python train_model.py --model random_forest --output models
```

训练完成后，可在 `config.py` 中配置模型路径，让检测引擎结合规则和模型结果进行综合判断。

## 技术栈

- Python 3.8+
- Flask
- SQLite（默认）/ MySQL（可选）
- scikit-learn / pandas / numpy
- Chart.js（可视化）
- jQuery

## 毕业设计创新点

- 基于 Python 的 HTTP 流量检测代理，实现请求采集、检测和转发一体化。
- 规则检测与机器学习检测融合，提高对多类型 Web 攻击的覆盖能力。
- 多站点多端口检测实例统一管理，便于在一个平台监控多个目标。
- 攻击请求与后端响应关联留痕，支持后续取证分析。
- 告警、封禁、审计和统计形成闭环，提升系统实用性。
- Web 化可视化管理界面，降低 IDS 配置和运维门槛。

## 许可证

毕业设计作品，仅供学习和研究使用。
