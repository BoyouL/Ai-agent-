import os
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

def main():
    # 1. 訓練 Random Forest 入侵偵測模型 (0: Normal, 1: Botnet)
    np.random.seed(42)
    n_samples = 400

    # 正常流量特徵
    normal_data = pd.DataFrame({
        "Protocol": np.random.choice([6, 17], size=n_samples // 2),
        "Flow_Duration": np.random.randint(100, 5000, size=n_samples // 2),
        "Total_Fwd_Packets": np.random.randint(2, 30, size=n_samples // 2),
        "Total_Backward_Packets": np.random.randint(2, 30, size=n_samples // 2),
        "Label": 0
    })

    # Botnet 異常攻擊特徵 (長連線、高發送封包、極低回應封包)
    botnet_data = pd.DataFrame({
        "Protocol": np.random.choice([6, 17], size=n_samples // 2),
        "Flow_Duration": np.random.randint(50000, 300000, size=n_samples // 2),
        "Total_Fwd_Packets": np.random.randint(150, 1000, size=n_samples // 2),
        "Total_Backward_Packets": np.random.randint(0, 3, size=n_samples // 2),
        "Label": 1
    })

    df_train = pd.concat([normal_data, botnet_data], ignore_index=True)
    features = ["Protocol", "Flow_Duration", "Total_Fwd_Packets", "Total_Backward_Packets"]
    X = df_train[features]
    y = df_train["Label"]

    clf = RandomForestClassifier(n_estimators=100, random_state=42)
    clf.fit(X, y)
    joblib.dump(clf, "ids_model.pkl")
    print("[Init] 成功訓練並儲存開源分類模型: ids_model.pkl")

    # 2. 自動產生 3 份測試用 NetFlow CSV 檔案至 data/
    os.makedirs("data", exist_ok=True)

    # 測試檔 A：正常與 Botnet 混合流量 (Success Case)
    sample_df = pd.DataFrame([
        {"Src_IP": "192.168.1.10", "Dst_IP": "8.8.8.8", "Protocol": 17, "Flow_Duration": 450, "Total_Fwd_Packets": 5, "Total_Backward_Packets": 5},
        {"Src_IP": "192.168.1.55", "Dst_IP": "45.33.32.156", "Protocol": 6, "Flow_Duration": 185000, "Total_Fwd_Packets": 420, "Total_Backward_Packets": 1},
        {"Src_IP": "192.168.1.12", "Dst_IP": "1.1.1.1", "Protocol": 6, "Flow_Duration": 1200, "Total_Fwd_Packets": 12, "Total_Backward_Packets": 10},
        {"Src_IP": "192.168.1.55", "Dst_IP": "104.21.44.12", "Protocol": 6, "Flow_Duration": 240000, "Total_Fwd_Packets": 610, "Total_Backward_Packets": 0},
    ])
    sample_df.to_csv("data/sample_traffic.csv", index=False)

    # 測試檔 B：缺少必要特徵欄位 (Failure Case 1)
    bad_df = pd.DataFrame([
        {"Src_IP": "192.168.1.99", "Dst_IP": "1.1.1.1"}
    ])
    bad_df.to_csv("data/bad_traffic.csv", index=False)

    # 測試檔 C：欄位齊全但包含非數值髒資料 (Failure Case 2)
    dirty_df = pd.DataFrame([
        {"Src_IP": "192.168.1.88", "Dst_IP": "8.8.4.4", "Protocol": 6, "Flow_Duration": "N/A", "Total_Fwd_Packets": 300, "Total_Backward_Packets": 0}
    ])
    dirty_df.to_csv("data/dirty_traffic.csv", index=False)

    print("[Init] 成功生成測試資料: data/sample_traffic.csv, data/bad_traffic.csv, data/dirty_traffic.csv")

if __name__ == "__main__":
    main()