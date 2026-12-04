import os
import joblib
import pandas as pd
from langchain_core.tools import tool

REQUIRED_COLUMNS = [
    "Src_IP",
    "Dst_IP",
    "Protocol",
    "Flow_Duration",
    "Total_Fwd_Packets",
    "Total_Backward_Packets",
]

FEATURE_COLUMNS = [
    "Protocol",
    "Flow_Duration",
    "Total_Fwd_Packets",
    "Total_Backward_Packets",
]

@tool
def csv_validator_tool(file_path: str) -> str:
    """驗證網路流量 CSV 檔案是否存在、格式是否正確，以及是否包含所有必要的 NetFlow 特徵欄位。"""
    try:
        if not os.path.exists(file_path):
            return f"[Error] 找不到指定的檔案：{file_path}。請確認檔案路徑是否正確。"

        if not file_path.lower().endswith(".csv"):
            return f"[Error] 檔案格式錯誤：{file_path} 不是 .csv 檔案，請提供 CSV 格式的流量日誌。"

        df = pd.read_csv(file_path)
        if df.empty:
            return f"[Error] 檔案 {file_path} 內容為空，沒有任何流量紀錄可供分析。"

        missing_cols = [col for col in REQUIRED_COLUMNS if col not in df.columns]
        if missing_cols:
            return (
                f"[Error] 檔案缺少必要特徵欄位：{', '.join(missing_cols)}。"
                f"模型分析需要完整欄位：{', '.join(REQUIRED_COLUMNS)}。"
            )

        return (
            f"[Success] CSV 驗證通過！共 {len(df)} 筆流量紀錄，欄位完整。"
            f"請繼續呼叫 ml_inference_tool 進行異常偵測。"
        )
    except Exception as e:
        return f"[Error] 讀取或驗證 CSV 時發生未預期錯誤：{str(e)}"


@tool
def ml_inference_tool(file_path: str) -> str:
    """載入預先訓練的 Random Forest 入侵偵測模型，對已通過驗證的 CSV 流量檔案進行異常分類推論。"""
    try:
        model_path = "/app/ids_model.pkl" if os.path.exists("/app/ids_model.pkl") else "ids_model.pkl"
        if not os.path.exists(model_path):
            return "[Error] 找不到訓練好的模型檔案 ids_model.pkl，請先執行 train_model.py。"

        df = pd.read_csv(file_path)

        # 數值型別防呆轉換（攔截 N/A 或文字髒資料）
        X = df[FEATURE_COLUMNS].copy()
        for col in FEATURE_COLUMNS:
            try:
                X[col] = pd.to_numeric(X[col], errors="raise")
            except ValueError:
                return (
                    f"[Error] 特徵欄位 '{col}' 包含無法轉換為數值的異常字串（例如 'N/A' 或空值），"
                    f"請清理原始流量數據後再重新進行推論。"
                )

        model = joblib.load(model_path)
        preds = model.predict(X)
        probs = model.predict_proba(X)

        total_count = len(df)
        attack_indices = [i for i, p in enumerate(preds) if p == 1]
        attack_count = len(attack_indices)

        if attack_count == 0:
            avg_normal_conf = float(probs[:, 0].mean() * 100)
            return (
                f"[Prediction Result] 流量檢測正常！總流量筆數：{total_count} 筆，"
                f"異常攻擊筆數：0 筆，正常流量平均信心水準：{avg_normal_conf:.1f}%。"
            )

        attack_ratio = (attack_count / total_count) * 100
        avg_attack_conf = float(probs[attack_indices, 1].mean() * 100)
        suspicious_ips = df.loc[attack_indices, "Src_IP"].value_counts().index.tolist()

        return (
            f"[Prediction Result] 偵測到高風險異常流量！總流量筆數：{total_count} 筆，"
            f"異常攻擊筆數：{attack_count} 筆（佔比 {attack_ratio:.1f}%），"
            f"判定攻擊類別：Botnet（殭屍網路活動），模型平均信心水準：{avg_attack_conf:.1f}%，"
            f"主要可疑來源 IP：{', '.join(map(str, suspicious_ips))}"
        )
    except Exception as e:
        return f"[Error] 執行機器學習推論時發生異常：{str(e)}"