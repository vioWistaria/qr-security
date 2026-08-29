from flask import Flask, request, jsonify, send_from_directory, redirect, Response
from flask_cors import CORS
from pyzbar.pyzbar import decode
import cv2
import numpy as np
import re
import os
import time
import ZeroT_QR_Detect as zd

app = Flask(__name__)
CORS(app)

# ========= 会话管理 =========
sessions = []           # 所有历史会话，每个会话是一个 list[int]
current_session_idx = 0 # 当前活动会话索引

# ========= 可配置阈值 =========
CONFIG = {
    "low_threshold": int(os.environ.get("LOW_THRESHOLD", "60")),
    "high_threshold": int(os.environ.get("HIGH_THRESHOLD", "80"))
}

# ========= Prometheus 指标（可选依赖） =========
try:
    from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST
    METRICS_AVAILABLE = True
except ImportError:
    METRICS_AVAILABLE = False

if METRICS_AVAILABLE:
    SCAN_REQUESTS = Counter(
        "qr_scan_requests_total", "二维码检测请求总数", ["category", "decision"]
    )
    SCAN_ERRORS = Counter("qr_scan_errors_total", "二维码检测失败数")
    SCAN_DURATION = Histogram(
        "qr_scan_duration_seconds", "二维码检测耗时（秒）",
        buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
    )

# ========= 特征名称（与 extract_features 顺序严格一致）=========
FEATURE_NAMES = [
    "URL总长度", "域名长度", "路径长度", "查询长度",
    "点号数量", "连字符数量", "@数量", "?数量",
    "&数量", "=数量", "数字比例", "是否为IP",
    "HTTPS", "域名中点号数", "敏感关键词数", "含%"
]

def get_model_feature_importance():
    """获取模型的特征重要性（数组），若无法获取则返回 None"""
    model = zd.model
    if model is None:
        return None
    if hasattr(model, 'feature_importances_'):
        return model.feature_importances_
    if hasattr(model, 'coef_'):
        return model.coef_[0]
    return None

def compute_top_features(clean_url):
    """计算当前URL风险贡献最大的前3个特征（模型重要性或原始特征强度回退）"""
    model = zd.model
    features = zd.extract_features(clean_url)[0]  # (16,)

    importance = get_model_feature_importance()
    if importance is not None:
        contrib = np.abs(features) * np.abs(importance)
    else:
        # 回退：直接用特征绝对值，过滤全零情况
        contrib = np.abs(features)
        if np.max(contrib) == 0:
            return []

    # 取 top3
    top_idx = np.argsort(contrib)[-3:][::-1]
    result = []
    for i in top_idx:
        result.append({
            "name": FEATURE_NAMES[i],
            "value": float(features[i]),
            "contribution": round(float(contrib[i]), 4)
        })
    return result

@app.route('/')
def home():
    # 使用相对路径重定向，兼容挂在子路径（如 /qr/）下的场景
    return redirect('ZTpage.html')

@app.route('/healthz')
def healthz():
    return jsonify({"status": "ok", "service": "qr-security"})

@app.route('/metrics')
def metrics():
    if not METRICS_AVAILABLE:
        return "prometheus_client 未安装，指标不可用", 503
    return Response(generate_latest(), mimetype=CONTENT_TYPE_LATEST)

@app.route('/ZTpage.html')
def serve_page():
    return send_from_directory('.', 'ZTpage.html')

@app.route('/scan', methods=['POST'])
def scan_qr():
    global sessions, current_session_idx
    start_time = time.time()
    try:
        file = request.files.get('file')
        if not file:
            if METRICS_AVAILABLE:
                SCAN_ERRORS.inc()
            return jsonify({"error": "没有文件"})

        file_bytes = np.frombuffer(file.read(), np.uint8)
        img = cv2.imdecode(file_bytes, cv2.IMREAD_COLOR)
        if img is None:
            if METRICS_AVAILABLE:
                SCAN_ERRORS.inc()
            return jsonify({"error": "图片解析失败"})

        decoded = decode(img)
        if not decoded:
            if METRICS_AVAILABLE:
                SCAN_ERRORS.inc()
            return jsonify({"error": "未检测到二维码"})

        content = decoded[0].data.decode("utf-8")
        category = zd.classify_content(content)
        static_score, prob = zd.risk_score(content, category)
        final_score, is_sequence = zd.sequence_risk_score(static_score, category)

        # 根据配置阈值判定
        if final_score >= CONFIG["high_threshold"]:
            decision = "拒绝访问（高风险）"
        elif final_score >= CONFIG["low_threshold"]:
            decision = "二次验证（中风险）"
        else:
            decision = "允许访问（低风险）"

        if METRICS_AVAILABLE:
            SCAN_REQUESTS.labels(category=category, decision=decision).inc()
            SCAN_DURATION.observe(time.time() - start_time)

        # 维持会话长度
        if not sessions:
            sessions.append([])
            current_session_idx = 0
        if current_session_idx >= len(sessions):
            sessions.append([])
        sessions[current_session_idx].append(final_score)

        # 特征解释
        clean_url = ""
        url_match = re.search(r'https?://[^\s]+', str(content))
        if url_match:
            clean_url = url_match.group(0)
        top_features = compute_top_features(clean_url) if clean_url else []

        return jsonify({
            "content": content,
            "category": category,
            "score": final_score,
            "prob": float(prob),
            "decision": decision,
            "sessions": sessions,
            "current_session_index": current_session_idx,
            "top_features": top_features
        })

    except Exception as e:
        if METRICS_AVAILABLE:
            SCAN_ERRORS.inc()
        return jsonify({"error": f"服务器异常: {str(e)}"})

@app.route('/reset', methods=['POST'])
def reset_history():
    global sessions, current_session_idx
    # 归档当前会话：如果当前会话非空，则开启新会话
    if sessions and sessions[current_session_idx]:
        current_session_idx += 1
        sessions.append([])
    else:
        if not sessions:
            sessions.append([])
            current_session_idx = 0

    # 重置 ZeroT_QR_Detect 的序列状态
    zd.last_scan_time = None
    zd.last_category = None
    zd.sequence_score = None

    return jsonify({
        "status": "ok",
        "sessions": sessions,
        "current_session_index": current_session_idx
    })

@app.route('/history', methods=['GET'])
def get_history():
    return jsonify({
        "sessions": sessions,
        "current_session_index": current_session_idx
    })

@app.route('/config', methods=['POST'])
def update_config():
    data = request.get_json()
    if not data:
        return jsonify({"error": "无效数据"}), 400
    if "low_threshold" in data:
        CONFIG["low_threshold"] = int(data["low_threshold"])
    if "high_threshold" in data:
        CONFIG["high_threshold"] = int(data["high_threshold"])
    return jsonify({"status": "ok", "config": CONFIG})

if __name__ == '__main__':
    app.run(host="0.0.0.0", port=8080, debug=False)
