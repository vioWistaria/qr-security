class HybridModel:
    def __init__(self, lr, rf, scaler):
        self.lr = lr
        self.rf = rf
        self.scaler = scaler

    def predict_proba(self, X):
        X_scaled = self.scaler.transform(X)

        lr_prob = self.lr.predict_proba(X_scaled)
        rf_prob = self.rf.predict_proba(X)

        return 0.4 * lr_prob + 0.6 * rf_prob
    # 逻辑回归 + 随机森林混合模型

