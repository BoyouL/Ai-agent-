# NetFlow Security Diagnosis Agent (基於 LangGraph ReAct 與開源 LLM)

本專案實作一個全開源架構的網路流量異常診斷與緩解代理人（SOC Agent），結合 Scikit-learn 隨機森林入侵偵測模型與本機 Ollama (`qwen2.5:7b`)，透過 LangGraph ReAct 流程自動化完成 NetFlow CSV 格式驗證、惡意流量推論與中文緩解報告生成。

## 系統架構與工具
- **LLM 推論引擎**：Ollama (`qwen2.5:7b`，100% 開源本地模型)
- **Agent 框架**：LangGraph (`create_react_agent`)
- **自定義工具**：
  1. `csv_validator_tool`：檢查 CSV 檔案存在性、必要欄位完整性與數值型別有效性（防呆攔截）。
  2. `ml_inference_tool`：載入預訓練隨機森林模型 (`ids_model.pkl`) 偵測 Botnet / DDoS 異常連線並提取高風險來源 IP。

## 宿主機 Ollama 環境準備
1. 下載並啟動開源模型：
   ```bash
   ollama pull qwen2.5:7b