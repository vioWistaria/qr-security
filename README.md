# QR 安全检测系统（qr-security）

基于"零信任"思路的恶意二维码检测服务：上传二维码图片，系统解码后综合
机器学习模型（逻辑回归 + 随机森林混合模型）与结构化启发式规则进行风险评分，
输出"允许 / 二次验证 / 拒绝"三档决策，并解释本次评分影响最大的特征。

本工程是从毕业设计整理出的可部署版本，原始实验代码不在此目录。

## 技术栈

- 检测引擎：Python + scikit-learn（混合模型）+ OpenCV + pyzbar
- 服务端：Flask + gunicorn
- 前端：原生 HTML/JS + Chart.js（已本地化，不依赖外网 CDN）
- 部署：Docker / Docker Compose / Kubernetes（k3s 兼容，可选）
- CI/CD：GitHub Actions（测试 + 自托管 Runner 自动部署）
- 监控：Prometheus + Grafana + Alertmanager（含 Server酱 微信告警）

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
├── deploy/k8s/              # Kubernetes 部署清单（可选）
├── monitoring/              # Prometheus / Grafana / Alertmanager 配置
├── .github/workflows/       # CI 与部署流水线
├── Dockerfile
├── docker-compose.yml
├── docker-compose.monitoring.yml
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
| GET | `/metrics` | Prometheus 指标（请求量/延迟/决策/错误） |

阈值可通过环境变量 `LOW_THRESHOLD` / `HIGH_THRESHOLD` 配置，默认 60 / 80。

如果未安装 `prometheus-client`，`/metrics` 返回 503，不影响其余功能；
容器与 CI 中会自动安装，指标正常输出。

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

> 镜像已做精简：OpenCV 使用服务端专用版（`opencv-python-headless`），
> 不含图形界面库，构建下载量和镜像体积都明显更小；gunicorn 采用
> 单 worker + 4 线程，模型只加载一次，适合轻量服务器。

## 国内镜像说明

本仓库所有外部依赖均已指向国内镜像，构建时无需额外配置：

- Docker 基础镜像与监控组件镜像 → DaoCloud 加速
  （`docker.m.daocloud.io`，gcr.io 系使用 `gcr.m.daocloud.io`）
- apt 系统依赖 → 阿里云 apt 源（Dockerfile 内自动替换）
- pip 依赖 → 阿里云 PyPI（Dockerfile 与 CI 均已指定）

如果某个加速地址失效，可整体换回官方地址，或改用你自己的
阿里云/腾讯云容器镜像加速器，改动位置：`Dockerfile`、`docker-compose.monitoring.yml`。
也可以在服务器 `/etc/docker/daemon.json` 配置 `registry-mirrors` 统一加速 Docker Hub 镜像。

服务器安装 Docker 时同样建议走国内源：

```bash
curl -fsSL https://get.docker.com | bash -s docker --mirror Aliyun
```

## CI/CD（自动测试与部署）

仓库包含两条流水线：

- `.github/workflows/ci.yml`：每次 push/PR 自动跑单元测试（依赖安装、模型加载、
  健康检查、扫描接口），测试失败即失败，作为"代码质量门禁"。
- `.github/workflows/deploy.yml`：push 到 main 后自动构建镜像并重启服务。

### 部署方式：自托管 Runner（推荐，解决国外 IP 告警）

云服务器厂商（如腾讯云主机安全）会拦截或告警"国外高危 IP 登录"。原因是
GitHub 官方 Runner 在海外，它 SSH 到你的服务器时会被判定为异地登录。
解决思路不是换平台，而是**让 CI 不再从国外 SSH 进你的服务器**：

在服务器上装一个 GitHub Actions 自托管 Runner，代码、构建、部署全在服务器本机完成，
Runner 只主动连接 GitHub 拉取任务（出站），没有任何国外 IP 入站登录，
自然不会再触发告警。

安装步骤（服务器上执行）：

```bash
mkdir -p actions-runner && cd actions-runner
# 官方地址下载慢时，可在 URL 前加 ghproxy 加速前缀，例如：
# https://ghproxy.net/https://github.com/actions/runner/releases/download/...
curl -o runner.tar.gz -L \
  https://github.com/actions/runner/releases/download/v2.323.0/actions-runner-linux-x64-2.323.0.tar.gz
tar xzf runner.tar.gz
# 在 GitHub 仓库 Settings -> Actions -> Runners 新建 runner，
# 复制生成的 token 填入下面命令
./config.sh --url https://github.com/<你的账号>/qr-security --token <TOKEN> --labels self-hosted
sudo ./svc.sh install
sudo ./svc.sh start
```

把部署流水线的 `runs-on` 保持为 `self-hosted`，推送代码即可自动部署。

### 备选方案

- 用官方 Runner + SSH 部署：可行，但需要配置 `DEPLOY_HOST` / `DEPLOY_USER` /
  `DEPLOY_KEY` 等 Secrets，且会触发国外 IP 告警，需要额外白名单，不推荐。
- 换国内平台：腾讯云 CODING（与腾讯云同生态）、自建 GitLab（部署在你自己服务器上，
  IP 完全国内）、Gitee Go。想全链路留在国内时再考虑。

## 监控与告警

监控栈与主服务放在同一台服务器，使用独立 Compose 文件：

```bash
docker compose up -d                        # 启动主服务
docker compose -f docker-compose.monitoring.yml up -d   # 启动监控栈
```

组件与端口：

| 组件 | 地址 | 作用 |
| --- | --- | --- |
| Prometheus | http://<IP>:9090 | 采集指标（应用、节点、容器） |
| Grafana | http://<IP>:3000（admin / admin123） | 可视化仪表盘，已预置"QR 安全检测服务" |
| node-exporter | 9100 | 服务器 CPU/内存/磁盘 |
| cAdvisor | 内部 8080 | 容器资源使用 |
| Alertmanager | 内部 9093 | 告警路由，默认推到 Server酱 微信推送 |

预置告警规则（`monitoring/prometheus/alerts.yml`）：

- 服务不可用（`up == 0` 超过 2 分钟）
- 检测错误率 > 20%
- 磁盘使用率 > 85%
- 内存使用率 > 90%

想收到微信告警：到 https://sct.ftqq.com 获取 SendKey，替换
`monitoring/alertmanager/alertmanager.yml` 里的 URL 后重启 alertmanager。

## 部署到 K8s（k3s，可选）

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
- 如果暂时不做 K8s，直接忽略 `deploy/k8s/` 即可，不影响 CI 与监控。

## 已知限制与路线图

- 检测会话保存在进程内存中，重启即清空；后续可接入 Redis 或 SQLite。
- CI 与监控文件已就绪，按 README 步骤在服务器上启用即可。
- 优先把 CI/CD 与监控做成"真实发生过的事"：跑通流水线、看到仪表盘曲线、
  让告警真触发一次（例如手动停服务或填满磁盘），把处理过程记录下来。
- K8s 降级为可选加分项：想深入时再装 k3s，用 `deploy/k8s/` 清单练习
  副本伸缩、滚动发布、ConfigMap 配置；不装也不影响主线故事。
