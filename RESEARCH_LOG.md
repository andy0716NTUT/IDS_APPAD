# IDS_APPAD 自主研究日誌

## 2026-11-30 23:28 +08:00｜接手及排程

【本次研究目標】建立官方五小時排程，接續 A1 至 A2，確保真實密文路徑與可追溯量測。

【實際完成工作】fetch origin，確認乾淨的 main 較舊；從 `origin/codex/progress-2026-11-29`（`5553048`）建立獨立本機研究分支。保存原計畫與 A1 v1，不重做 A0/A1。官方 automation API 建立 `ids-appad`，ACTIVE，project id `b33c3728-aa53-4f3b-a9e6-7eda75b8909c`，每五小時；view 與 TOML 讀回相符。

【技術決策及理由】本次使用者完整自主授權優先於舊文件人工關卡。保留方法原理與版本。優先官方排程，不另建立 Windows 排程避免重複觸發。OS 檔案鎖以持有程序生命週期互斥，不依賴會殘留的 PID 或可誤判的 lock directory。

【實驗結果】尚未進行分類或效能實驗。

【測試及驗收證據】鎖持有程序 PID 109668；第二程序回應 `SKIPPED_ACTIVE_RESEARCH`。本機 12 logical CPUs、31.67 GiB RAM，探測時系統 CPU 23.3%。Codex CLI 0.172.0 的 help 已核對。

【研究可信度改善】隔離舊方法與新授權，開始追蹤實際 HE 路徑，未將保護加明文 benchmark 當密文證據。

【已知問題及限制】原 Python 3.14 沒有 TenSEAL；初次 pip 在 sandbox DNS 失敗，經受限網路核准後 uv 安裝於 `.tools/uv` 成功。官方本機排程需要電腦開機及 desktop app 執行（官方文件）；未驗證關機後補跑策略或實際到期觸發，不宣稱已驗證。既有資料生成版本與授權仍 UNKNOWN。

【修改檔案】研究鎖、`.gitignore`、歷史文件備份、本次完整授權、進度與日誌。

【下一步】Python 3.12／TenSEAL 環境驗證，開發 A2 最小合成資料量測工具。
