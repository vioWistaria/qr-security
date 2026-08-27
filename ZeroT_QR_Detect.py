import cv2
from pyzbar.pyzbar import decode
import re
import joblib
import numpy as np
from urllib.parse import urlparse
import time
import os
from modelhere import HybridModel


# ==========================
# 1. 配置与模型加载
# ==========================
try:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    model = joblib.load(os.path.join(BASE_DIR, "models", "url_model.pkl"))
except Exception as e:
    print(f"模型加载失败: {e}")
    model = None

# 全局状态变量
last_scan_time = None
last_category = None
sequence_score = None

# 策略控制参数
SESSION_TIMEOUT = 60  # 连续扫描超时时间
ALPHA = 0.6           # 衰减系数，越小对当前风险越敏感
ML_WEIGHT = 85        # 机器学习评分在总分中的基础权重上限

# ==========================
# 2. 核心工具函数
# ==========================

def fix_url(url):
    if not isinstance(url, str):
        return ""
    if not url.startswith("http"):
        return "http://" + url
    return url


def extract_features(url):
    """16维特征（必须与训练一致）"""
    try:
        url = fix_url(url)
        parsed = urlparse(url)

        features = []

        # 长度类
        features.append(len(url))
        features.append(len(parsed.netloc))
        features.append(len(parsed.path))
        features.append(len(parsed.query))

        # 符号统计
        features.append(url.count('.'))
        features.append(url.count('-'))
        features.append(url.count('@'))
        features.append(url.count('?'))
        features.append(url.count('&'))
        features.append(url.count('='))

        # 数字比例
        digit_count = sum(c.isdigit() for c in url)
        features.append(digit_count / len(url) if len(url) > 0 else 0)

        # 是否IP（严格）
        ip_pattern = r'^\d+\.\d+\.\d+\.\d+$'
        features.append(1 if re.match(ip_pattern, parsed.netloc) else 0)

        # ===== 新增特征 =====
        features.append(1 if parsed.scheme == "https" else 0)
        features.append(parsed.netloc.count('.'))

        keywords = ['login', 'verify', 'bank', 'secure', 'free', 'update']
        features.append(sum(1 for k in keywords if k in url.lower()))

        features.append(1 if '%' in url else 0)

        return np.array(features).reshape(1, -1)

    except:
        return np.zeros((1, 16))

def classify_content(content):
    """分类函数：增加清洗逻辑，确保识别准确"""
    # 过滤掉开头可能的索引数字
    parts = str(content).split()
    c = parts[1] if len(parts) > 1 and parts[0].isdigit() else parts[0]

    if c.startswith(("http://", "https://")):
        return "URL"
    elif c.startswith("WIFI:"):
        return "WIFI"
    elif c.startswith("intent://"):
        return "INTENT"
    elif "://" in c:
        return "APP_SCHEME"
    return "TEXT"

# ==========================
# 3. 风险评分核心 (重点优化)
# ==========================

def risk_score(content, category):
    # --- A. 数据深度清洗 ---
    # 使用正则提取真正的 URL，彻底排除前部无关信息的干扰
    url_match = re.search(r'https?://[^\s]+', str(content))
    clean_c = url_match.group(0) if url_match else str(content).split()[-1]
    
    # --- B. 机器学习评分 ---
    base_prob = 0.0
    if model:
        try:
            features = extract_features(clean_c)
            base_prob = model.predict_proba(features)[0][1]
        except Exception as e:
            print(f"ML预测异常: {e}")

    base_score = base_prob * ML_WEIGHT
    struct_score = 0
    nested_prob = 0.0

    # --- C. 结构化启发式评分 (全面修正判断对象为 clean_c) ---
    if category == "URL":
        # 1. 协议与基本结构
        if clean_c.startswith("http://"): struct_score += 15
        if clean_c.count(".") > 3: struct_score += 15
        if re.search(r"\d+\.\d+\.\d+\.\d+", clean_c): struct_score += 25 # IP直接访问风险极高
        if "@" in clean_c: struct_score += 20
        if len(clean_c) > 100: struct_score += 10
        
        # 2. 恶意关键词补强 (针对钓鱼样本)
        mal_keywords = ['paypal', 'login', 'sign-in', 'secure', 'account', 'verify', 'adobe', 'facebook', 'wp-admin']
        if any(k in clean_c.lower() for k in mal_keywords):
            struct_score += 35  # 发现敏感词，大幅提升风险

    elif category == "APP_SCHEME":
        from urllib.parse import unquote

        decoded = unquote(clean_c)
        target = decoded.lower()

        # 2️⃣ 多层嵌套 URL
        def extract_all_nested_urls(url, depth=3):
            urls = []
            current = url
            for _ in range(depth):
                match = re.search(r'url=(http[^&]+)', current)
                if not match:
                    break
                current = match.group(1)
                urls.append(current)
            return urls

        nested_urls = extract_all_nested_urls(target)

        if nested_urls:
            struct_score += 15 * len(nested_urls)

        # 3️⃣ 嵌套 URL 风险
        for nested_url in nested_urls:
            if nested_url.startswith("http://"):
                struct_score += 10
            if re.search(r"\d+\.\d+\.\d+\.\d+", nested_url):
                struct_score += 20
            if nested_url.count("http") > 1:
                struct_score += 15

            try:
                n_feats = extract_features(nested_url)
                nested_prob = model.predict_proba(n_feats)[0][1]
                struct_score += nested_prob * 30
            except:
                pass

        # 4️⃣ 敏感参数组合（比单词更关键）
        danger_params = [
            "amount", "money", "price", "pay", "receiver",
            "token", "auth", "session", "key"
        ]
        param_hits = sum(1 for k in danger_params if k in target)

        if param_hits >= 2:
            struct_score += 30
        elif param_hits == 1:
            struct_score += 15

        # 5️⃣ URL 编码绕过
        if decoded != clean_c:
            struct_score += 10

        # 6️⃣ 结构异常
        if len(target) > 150:
            struct_score += 10
        if target.count("http") > 2:
            struct_score += 15

    elif category == "INTENT":
        from urllib.parse import unquote

        decoded = unquote(clean_c)
        target = decoded.lower()

        struct_score += 10  # 基础风险

        # 1️⃣ intent + http 混合
        if "intent://" in target and "http" in target:
            struct_score += 20

        # 2️⃣ fallback_url 检测 + 深度分析
        fallback_match = re.search(r'S\.browser_fallback_url=([^;]+)', target)
        if fallback_match:
            struct_score += 20
            fallback_url = fallback_match.group(1)

            if fallback_url.startswith("http://"):
                struct_score += 10
            if re.search(r"\d+\.\d+\.\d+\.\d+", fallback_url):
                struct_score += 20

            try:
                f_feats = extract_features(fallback_url)
                f_prob = model.predict_proba(f_feats)[0][1]
                struct_score += f_prob * 30
            except:
                pass

        # 3️⃣ package 精确校验（防伪装）
        trusted_pkgs = [
            "com.eg.android.AlipayGphone",
            "com.tencent.mm",
            "com.android.settings"
        ]

        pkg_match = re.search(r'package=([^;]+)', target)
        if pkg_match:
            pkg = pkg_match.group(1)
            if pkg not in trusted_pkgs:
                struct_score += 25

        # 4️⃣ component 劫持（高危）
        if "component=" in target:
            struct_score += 25

        # 5️⃣ action / scheme 异常
        if "action=" in target:
            struct_score += 10

        # 6️⃣ launchFlags 风险
        if "launchflags" in target:
            struct_score += 10

        # 7️⃣ URL 编码绕过
        if decoded != clean_c:
            struct_score += 10

        # 8️⃣ 结构异常
        if len(target) > 200:
            struct_score += 10
        if target.count("http") > 2:
            struct_score += 15

    # --- D. 最终分值合成 ---
    final_score = min(base_score + struct_score, 100)
    # 最终概率：机器学习原生概率、嵌套概率或分值映射中的最大者
    final_prob = max(base_prob, nested_prob, final_score/100.0)

    return int(final_score), final_prob

# ==========================
# 4. 序列状态与逻辑
# ==========================

def is_continuous_scan(category):
    global last_scan_time, last_category
    current_time = time.time()

    if last_scan_time is None:
        last_scan_time = current_time
        last_category = category
        return False

    time_gap = current_time - last_scan_time
    last_scan_time = current_time

    # 超时判定
    if time_gap > SESSION_TIMEOUT:
        last_category = category
        return False

    # 逻辑关联判定 (URL 触发 APP 或 Intent)
    related = [("URL","APP_SCHEME"), ("APP_SCHEME","URL"), ("URL","INTENT"), ("INTENT","URL")]
    if (last_category, category) in related or time_gap <= 10:
        last_category = category
        return True

    last_category = category
    return False

def combine_sequence_score(static_score):
    global sequence_score
    if sequence_score is None:
        sequence_score = static_score
        return int(sequence_score)

    # 改进的风险累积：如果当前风险更高，快速拉升；如果当前风险低，缓慢衰减
    if static_score >= sequence_score:
        sequence_score = static_score 
    else:
        sequence_score = ALPHA * sequence_score + (1 - ALPHA) * static_score
        
    return int(min(sequence_score, 100))

def sequence_risk_score(static_score, category):
    global sequence_score
    continuous = is_continuous_scan(category)

    if not continuous:
        sequence_score = static_score
        return static_score, False

    final_score = combine_sequence_score(static_score)
    return final_score, True
#如果要跑多批量数据，解除这个的注释。

def zero_trust_decision(score):
    if score >= 80: return "拒绝访问（高风险）"
    if score >= 60: return "二次验证（中风险）"
    return "允许访问（低风险）"

#如果要展示单个执行的逻辑，解除这个的注释。
"""
def zero_trust_decision(score):
    
    
    # 1. 创建临时主窗口并设置规格
    root = Tk()
    root.title("安全防御系统 - 决策中心")
    
    # 设置窗口大小：宽400x高200，并显示在屏幕中间
    window_width = 1200
    window_height = 800
    screen_width = root.winfo_screenwidth()
    screen_height = root.winfo_screenheight()
    center_x = int(screen_width/2 - window_width/2)
    center_y = int(screen_height/2 - window_height/2)
    root.geometry(f'{window_width}x{window_height}+{center_x}+{center_y}')
    
    # 隐藏主窗口的图标，只保留弹窗逻辑（或者直接用 message box）
    root.withdraw() 

    if score >= 80:
        # 高风险：使用 showerror 红色警告
        messagebox.showerror("【高风险拦截】", 
                             f"检测分值：{score}\n\n该二维码包含恶意攻击载荷，系统已强制终止访问！")
        print(f"[-] 触发高风险策略，程序退出。")
        root.destroy()
        exit()
        
    elif score >= 50:
        # 中风险：使用 askyesno 询问
        # 这里弹窗会自动适应内容，如果还觉得小，建议直接用自定义 Toplevel 窗口
        is_continue = messagebox.askyesno("【风险确认】", 
                                          f"当前检测分值：{score}\n\n内容疑似钓鱼链接或异常指令，是否继续运行？")
        root.destroy()
        if not is_continue:
            print(f"[-] 用户选择拦截。")
            return "用户手动阻断"
        return "二次验证通过"
    
    root.destroy()
    return "允许访问（低风险）"
"""
