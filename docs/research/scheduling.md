# 自主研究排程與互斥

2026-11-30 已透過 Codex 官方 `automation_update` 建立並 view 確認：`ids-appad`，ACTIVE，每隔五小時，本機 IDS_APPAD project。系統時區 Taipei Standard Time（Asia/Taipei），非每日固定鐘點重設的五小時間隔。本次聊天立即執行第一階段研究，並非等到首次排程。

## 每次觸發的第一步

先啟動以下長駐命令，保存工具回傳的 session id。只有看到 ACQUIRED 才能修改研究檔案或執行實驗。

```powershell
python -u -m experiments.research_lock hold --owner scheduled-research
```

如果回傳 `SKIPPED_ACTIVE_RESEARCH`（exit 75），直接結束本次觸發，不等待或排隊、不碰研究檔案。鎖由 OS 持有，程序結束自動釋放。成功取得者必須保持命令執行，直到 checkpoint 完成後才透過該工具 session 的 Ctrl+C 結束。不可刪除 lock file 以強行接管。`probe` 只用於診斷，不能代替持有鎖。互斥涵蓋本次聊天及後續官方自動化，前提是所有研究入口遵守此契約。

每次觸發只接續一個 session，不把漏掉的時間點轉成多個研究工作。額度不足時儘可能先保存 PROGRESS/RESEARCH_LOG；JSONL 每筆 flush，run manifest 預設 running，未正常完成視為 incomplete 而非成功。沒有任何五小時額度恢復假設。

## 實際驗證與限制

- API 建立成功、view 成功，本機 automation.toml 讀回 interval、project、ACTIVE、模型設定一致。
- 實測一個 hold 程序成功，第二個 probe 回 SKIPPED_ACTIVE_RESEARCH；鎖跨程序測試另存測試證據。
- 2026-12-01已觀察到首輪官方automation保存的memory（原檔最後寫入台北04:32:03）：它確實讀取進度、嘗試hold，收到SKIPPED_ACTIVE_RESEARCH，未改研究檔或重跑實驗。memory已複製至results/processed/schedule-verification-*，附SHA256及時間。這提供實際自動喚醒及重疊跳過的證據；04:32是memory寫入時間，不冒稱精確scheduler啟動時間。無研究鎖的完整自動研究run、休眠或關機missed-run策略仍非此次已觀察範圍。
- [官方排程文件](https://learn.chatgpt.com/docs/automations?surface=app) 說明本機檔案任務需電腦開機且 desktop app 持續執行。這是本次選用官方本機排程的限制，不能聲稱 GUI 關閉也可運作。CLI 0.172.0 的本機 help 沒有 schedule 子命令。
- 不修改 Defender、防火牆或 ExecutionPolicy；不建立 Bridge；不讀取或保存帳號 token。

目前尚未建立 Windows Task Scheduler 替代方案，避免與已啟用的官方排程重複。若後續確有必要遷移，先停用原 automation，再以已核對的 CLI、同一核心鎖和 IgnoreNew 建立唯一排程，記錄環境限制。
