import os
import sys
import urllib.request
from urllib.error import URLError
from langchain_ollama import ChatOllama
from langchain_core.messages import SystemMessage, HumanMessage
from langgraph.prebuilt import create_react_agent
from tools import csv_validator_tool, ml_inference_tool

SYSTEM_PROMPT = """你是一位資深的網路安全分析師（SOC Analyst），專精於 NetFlow 網路流量異常偵測與事件應變。
當收到分析 CSV 檔案的任務時，請嚴格遵守以下執行流程：
1. 必須先呼叫 `csv_validator_tool` 檢查目標檔案的格式、欄位完整性與數值有效性。
2. 若驗證回傳 `[Error]`，請立即停止後續推論，直接向使用者說明錯誤原因並提供具體的資料修正建議，絕對不可呼叫 `ml_inference_tool`。
3. 若驗證回傳 `[Success]`，接著呼叫 `ml_inference_tool` 進行隨機森林入侵偵測推論。
4. 根據工具回傳的預測結果，以繁體中文撰寫結構化的資安診斷報告（包含：流量狀態摘要、威脅來源 IP 與攻擊類型分析、具體防火牆/隔離緩解建議）。"""


def check_ollama_connection(base_url: str, timeout: int = 5) -> bool:
    """啟動推論前先探測開源 LLM 服務是否可連線，失敗時清楚回報原因。"""
    try:
        with urllib.request.urlopen(base_url, timeout=timeout) as resp:
            return resp.status == 200
    except URLError as e:
        print(f"\n[Connection Error] 無法連線至開源 LLM 服務：{base_url}")
        print(f"  ├─ 錯誤細節：{e.reason}")
        print("  └─ 排查建議：")
        print("     1. 確認宿主機已啟動 Ollama 服務（Windows 需設定環境變數 OLLAMA_HOST=0.0.0.0）。")
        print("     2. 若在 Windows WSL2 / Podman 環境執行，請確認傳入正確的 WSL2 虛擬網卡宿主機 IP（例如 http://172.24.176.1:11434）。")
        print("     3. 確認本機防火牆已放行 TCP 11434 連接埠。\n")
        return False
    except Exception as e:
        print(f"\n[Connection Error] 探測 LLM 服務時發生未預期錯誤 ({base_url})：{e}\n")
        return False


def run_diagnosis(target_csv: str, ollama_url: str):
    print("=" * 60)
    print(f"[System] 連接開源 LLM 服務: {ollama_url} (模型: qwen2.5:7b)")
    print(f"[System] 目標檢測檔案: {target_csv}")
    print("=" * 60)

    llm = ChatOllama(
        model="qwen2.5:7b",
        base_url=ollama_url,
        temperature=0,
    )
    tools = [csv_validator_tool, ml_inference_tool]
    agent = create_react_agent(llm, tools)

    inputs = {
        "messages": [
            SystemMessage(content=SYSTEM_PROMPT),
            HumanMessage(content=f"請幫我檢測並分析這份網路流量紀錄檔：{target_csv}"),
        ]
    }

    try:
        for step in agent.stream(inputs, stream_mode="values"):
            last_msg = step["messages"][-1]
            msg_type = last_msg.type
            if msg_type == "ai":
                if getattr(last_msg, "tool_calls", None):
                    for tc in last_msg.tool_calls:
                        print(f"\n[Agent 決策 ➔ 呼叫工具] {tc['name']} | 參數: {tc['args']}")
                elif last_msg.content:
                    print(f"\n[Agent 最終分析報告]\n{last_msg.content}\n")
            elif msg_type == "tool":
                print(f"[Tool 回傳結果 ({last_msg.name})]\n{last_msg.content}")
    except Exception as e:
        print(f"\n[Agent Runtime Error] 模型推論過程中斷：{e}")
        print("請確認 Ollama 已下載目標模型（執行 `ollama pull qwen2.5:7b`）且記憶體資源充足。\n")


if __name__ == "__main__":
    ollama_url = os.getenv("OLLAMA_BASE_URL", "http://host.containers.internal:11434").strip()
    if not check_ollama_connection(ollama_url):
        sys.exit(1)

    test_files = [
        "data/sample_traffic.csv",
        "data/bad_traffic.csv",
        "data/dirty_traffic.csv",
    ]
    for csv_path in test_files:
        run_diagnosis(csv_path, ollama_url)