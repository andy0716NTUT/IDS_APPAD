# IDS_APPAD 研究進度

最後更新：2026-11-30（Asia/Taipei）。目前分支 `codex/research-2026-11-30`，接手 SHA `5553048`。

- A0/A1：沿用已完成文件，不重新執行。原版已保留在 `docs/research/history/`。
- 本次授權：`docs/research/autonomous-mandate.md`，取代舊版逐階段核准要求；資料授權未知仍如實標記。
- 官方自動化 `ids-appad`：ACTIVE，每五小時，本機 IDS_APPAD 專案。已呼叫建立、view，並讀回設定；尚未經過第一個五小時觸發。
- 研究互斥鎖：`python -u -m experiments.research_lock hold`，目前本次 session 持有，第二程序 probe 實測跳過。
- Phase 1/2：進行中，建立可觀測的 CKKS 階段與統一量測工具。
- 環境：原有 Python 3.14 無 TenSEAL；正在建立專案內隔離 Python 3.12。
- 資料：既有 CSV 的生成來源／授權仍 UNKNOWN；可做本機稽核，不將其結果當實際企業泛化能力。
- 下一步：隔離環境驗證 → 量測契約與原始資料 checkpoint → 合成 smoke/pilot → 凍結正式規格。

本檔在重要子任務後更新；原始證據僅新增 run，不覆蓋。
