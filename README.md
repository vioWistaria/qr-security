# QR 安全检测系统（qr-security）

基于"零信任"思路的恶意二维码检测服务：上传二维码图片，系统解码后综合
机器学习模型（逻辑回归 + 随机森林混合模型）与结构化启发式规则进行风险评分，
输出"允许 / 二次验证 / 拒绝"三档决策，并解释本次评分影响最大的特征。

本工程是从毕业设计整理出的可部署版本，原始实验代码不在此目录。

## 技术栈

- 检测引擎：Python + scikit-learn（混合模型）+ OpenCV + pyzbar
- 服务端：Flask + gunicorn
- 前端：原生 HTML/JS + Chart.js（已本地化，不依赖外网 CDN）
- 部署：Docker / Docker Compose / Kubernetes（k3s 兼容）

## 目录结构

```text
qr-security/
├── ZTapp.py                 # Flask 应用（API + 页面）
├── ZeroT_QR_Detect.py       # 检测引擎（评分、序列风险、决策）
├── modelhere.py             # 混合模型定义（加载 pkl 时需要）
├── ZTpage.html              # 前端页面
├── static/chart.umd.min.js  # 本地化图表库
├── models/url_model.pkl     # 训练好的模型
├── tests/                   # 冒烟测试 + 测试用二维码
├── deploy/k8s/              # Kubernetes 部署清单
├── Dockerfile
├── docker-compose.yml
└── requirements.txt
```

## 接口说明

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/ZTpage.html` | 前端页面 |
| POST | `/scan` | 上传二维码图片，返回内容、类型、评分、决策、特征解释 |
| POST | `/reset` | 归档当前会话并开启新会话 |
| GET | `/history` | 历史会话 |
| POST | `/config` | 动态调整低/高风险阈值 |
| GET | `/healthz` | 健康检查（K8s 探针使用） |

阈值可通过环境变量 `LOW_THRESHOLD` / `HIGH_THRESHOLD` 配置，默认 60 / 80。

## 本地运行

```bash
pip install -r requirements.txt
python ZTapp.py
# 浏览器打开 http://127.0.0.1:8080/ZTpage.html
```

运行测试：

```bash
python -m unittest discover -s tests -t . -v
```

## Docker 构建与运行

```bash
docker build -t qr-security:latest .
docker compose up -d
```

访问 `http://<服务器IP>:8080/ZTpage.html`。

## 部署到 K8s（k3s）

以单节点 k3s 为例，流程分三步：

1. 构建镜像并让节点可用：

   ```bash
   docker build -t qr-security:latest .
   # 单节点 k3s：docker save + 节点上 docker load
   # 多节点/云端：推送到镜像仓库后，把 deployment.yaml 的 image 改为仓库地址
   docker save qr-security:latest | ssh user@server "docker load"
   ```

2. 应用清单：

   ```bash
   kubectl apply -k deploy/k8s
   kubectl -n qr-security get pods
   ```

3. 访问：Service 为 NodePort，地址为 `http://<节点IP>:30080/ZTpage.html`。

说明：

- 副本数、资源限制、探针都在 `deploy/k8s/deployment.yaml`，可按机器配置调整。
- 阈值配置在 `deploy/k8s/configmap.yaml`，改后 `kubectl rollout restart deployment/qr-security` 生效。
- 多副本时建议后续给 `sessions` 换 Redis/SQLite 持久化（当前为进程内内存会话，多副本下会话不共享）。

## 已知限制与路线图

- 检测会话保存在进程内存中，重启即清空；后续可接入 Redis 或 SQLite。
- 尚未接入 CI/CD 与监控；下一步按以下顺序推进：
  1. GitHub Actions：push → 构建镜像 → 推送 → SSH 自动部署
  2. node_exporter + Prometheus + Grafana，并给 `/scan` 增加请求量与延迟指标
  3. 运行稳定后沉淀真实运营数据（可用率、响应时间、检测准确率）
