# IDS_APPAD A0 研究方法稽核

> 本文件為2026-11-28歷史稽核快照，不重新執行或覆寫其證據。當前狀態與自主授權以PROGRESS.md、experiment-protocol.md v2及autonomous-mandate.md為準；下方A1待核准描述只代表當時狀態。

2026-11-28。P0，規劃投入 45%。基線為 `main` 的 `dc0d11b4f24981cf9f144b75f9cd9ac1afa59b90`。工作樹開工時只有使用者新建的 `IDS_APPAD_RESEARCH_PLAN.md` 未追蹤。A0 稽核交付為 **PASS**。A1 正式方法 **PENDING**，待使用者核准。正式量測並未開始。本文件區分文獻、既有團隊成果與本次個人稽核。

## 已核對的工作流與信任邊界

| 路徑 | 現有程式與證據 | 可支持的說明 |
|---|---|---|
| 資料、前處理、訓練 | `dataset/synthetic_web_auth_logs*.csv`。`data_preprocessing/scripts/scale_dataset.py:23–58,115–170` 的 `split_data` 與 `main`。`logistic_regression_model/training/train_logistic_regression.py:100–155`。 | 兩個 CSV 各 10,000 列，標籤 0 為 8,185、1 為 1,815。帶敏感旗標的檔案由 `classifier/scripts/generate_dataset_with_sensitive_flag.py` 派生，不能當成獨立測試集。前處理以 seed 42 隨機切 70/15/15，scaler 只在訓練集 fit。LR 使用 User ID、Session Duration、Failed Attempts、Behavioral Score，預設閾值 0.5、`lbfgs` 最大迭代 10、class weight 為選用。CSV 生成版本、授權文件、保存的切分列 ID 與部署模型的訓練 manifest 為 **UNKNOWN**。 |
| 預設入口與本機推論 | `main.py:17–73`、`pipeline/appad_pipeline.py:56–120,521–608,617–712`、`server_module/server.py:48–174`。 | 預設啟動 Web stack，`--pipeline` 使用批次路徑。Pipeline 預設從 normalized test CSV 以 seed 42 抽至多 500 列，做事件敏感度與欄位判定，再走本機明文、CKKS 或 mixed。mixed 的主迴圈由 `encryption_required` 決定是否加密。本機兩種模式可共用同一 LR 權重，本機呼叫無 HTTP。前處理生成物與訓練結果未隨本機 checkout 提供，已追蹤的模型在 `deploy_server/`。 |
| 本機 CKKS 計算 | `ckks_homomorphic_encryption/he_encryptor.py:58–103`、`logistic_regression_model/inference/logistic_regression_ckks.py:40–110`，參照 `438c8b6`。 | TenSEAL context 在本機建立，預設 polynomial modulus degree 16384、scale `2**40`。本機 CKKS 模式要求記錄內除標籤外所有欄位加密，模型實際用到四個特徵。路徑先嘗試密文多項式 sigmoid，有先解密再算明文 sigmoid 的 fallback，兩種路徑須分開記錄。Paillier 封裝存在，但本機主流程走 CKKS。Python 需求檔對 3.13 以上跳過 TenSEAL，HE 環境尚待 A2 驗證。 |
| HTTP client/server | `server_module/remote_server.py:38–82`、`server_module/server_app.py:48–96`、`decision_module/client_decision.py:41–80`、`pipeline/appad_pipeline.py:625–649`。 | Client 建立 context、加密並送出公開版 context、明文欄位與序列化密文。Server 反序列化並回傳線性 logit，Client 以自己的 context 解密、算 sigmoid、做閾值判斷。Server 可見明文欄位、欄位名稱及請求中繼資料。現有 HTTP 路由以程序全域變數保存單一 context，應用層未見請求身分、context 綁定或 TLS 強制，外層部署保護 **UNKNOWN**。Remote 的 `ckks` 仍傳 `sensitive_fields` 給欄位保護函式，不能與本機全欄加密視為同一組。 |
| 旁支與結果輸出 | `adaptive_routing/adaptive_router.py:124–222`、`pipeline/end_to_end.py:68–176`、`frontend/backend_api.py:339–430`、`pipeline/appad_pipeline.py:756–865`。 | 自適應路由另用延遲估計選路，報告的估計 RTT 須與實測網路分開。Web 單筆 Demo 有分段計時與明文／密文預覽。批次路徑可輸出逐列預測、取樣明文 CSV、密文資料、摘要 JSON 及圖，這些輸出需要資料最小化與留存控制。 |

CSV 來源雜湊為 `e688261e64ade881abb6a0ab360f9c2c8b46d6bc734673ef75e21068da648e5f`，加旗標副本為 `279ffb3b26bc2fad81a1693b4f2c245d11009ae4accb8172cef7f8698618ad09`。靜態多數類別比例為 81.85%，只能當資料組成參考，並非獨立測試集準確率。尚未證明同使用者或近重複事件沒有跨 split。Scaler 預設選取全部數值欄，正式方法須明確隔離標籤及 ID，並證明 sidecar 有可追溯列對應，避免隨機切分重排後依位置錯配。

## 歷史數據可信度與計時邊界

| 證據 | 計時範圍與缺件 | 可用程度 |
|---|---|---|
| `15.pdf` 第 5–10 頁，及 `2025_mobisec.pdf` 第 11–15 頁 | 參考文獻設定 LR 10 次與閾值 0.5，比較 NPPAD、PPAD、APPAD。第 7 頁圖 3 的縱軸為秒，橫軸為資料取樣比。其結論報稱 86% 與 8.6 倍，現有檔案沒有逐次數據、可配對的執行版本、每點樣本／重複數、完整硬體與計時邊界。 | **可用為文獻引用**。數字 **不可比較** 於本 repo 的 per-record 結果，禁止列為團隊或個人重現。 |
| `adaptive_routing/demo_output.json`、`adaptive_routing/report.md` | 追蹤的輸出標示 Paillier/phe，共 8 筆，和現有 `run_adaptive_routing_demo.py:85–95` 的 CKKS 實作有版本差異。當前 router 的 `perf_counter` 量單筆選路後的處理段，單位為 ms，所用 server 須另指認。現有 demo JSON 沒有可溯源硬體、資料切分雜湊或重複次數。 | **可用為歷史 Demo 證據**。效能 **待驗證**，不能代表現行 CKKS。 |
| `traffic_generation/core/traffic_benchmark.py:179–254` | 預設 500／seed 42。明文段計單筆明文 `predict_probabilities`，另一段計 `protect_record` 加同一個明文 `predict_probabilities`。`MixedProtectionPipeline()` 未注入實際 encryptor。單位 ms，整批固定先明文再保護，可混入順序／暖機效應。未找到逐次結果。 | **不可比較** 為真實 HE 推論對照。可用於識別舊腳本做了什麼。 |
| `pipeline/appad_pipeline.py:337–460,617–712,756–865` | 主迴圈由單筆 `to_internal_record` 後到閾值判斷後，包含分類、欄位判定、推論與部分統計。HTTP 模式亦含 HTTP 請求，第一筆 HE 可能含 context 上傳。整體讀 CSV、context 建構、檔案輸出在計時外。掃描各佔比用不同 seeded 子集，分類及敏感欄位決策在計時前。單位秒，預設 500／seed 42，算術平均、極值，未見 run manifest、warm-up 或硬體資料。 | **待驗證**。主迴圈、sweep、local、remote 與冷／熱數值不可直接合併。 |
| `frontend/backend_api.py:366–430`、`pipeline/end_to_end.py:97–176`、LR 訓練／推論入口 | Web 是單筆 Demo，分段計時與總值起訖不同於批次。`end_to_end` 讀 router 回傳的 ms。本機 LR 腳本輸出分類指標與圖，未找到對應執行的 model/scaler manifest 或原始結果。 | **待驗證**。Web 顯示值不可比較為正式基準。部署用 joblib 的存在只能證明有檔案。 |

本輪找到參考 paper、簡報、模組報告及歷史 Demo JSON，未找到能重建原本專題結果的團隊原始逐次數據、環境與版本配對，亦未找到獨立的團隊完整書面報告。資訊洩漏欄使用固定敏感比例與合成公式，大小統計並非真實傳輸量或密碼學安全指標。

## 優先問題與 A1 候選方案

| 嚴重度 | 問題與影響 | 建議的控制 |
|---|---|---|
| 高 | 舊 benchmark 無密文推論，remote `ckks` 與 local `ckks` 欄位覆蓋不等價，密文 sigmoid fallback 又可能改變實際計算。 | 先鎖定同一模式與四個有效特徵的比較契約。逐次記錄實際加密欄位、fallback、模型與 context manifest，明文 fallback 獨立統計。 |
| 高 | 資料 provenance、切分與模型配對欠缺。User ID 及未分組切分可能高估泛化，raw sidecar 按位置對應脆弱。 | 先確認原實驗目標是跨使用者或同使用者未來事件。以既有目標選定分組或時間切分，固定測試列、欄位、scaler 與閾值。分類要報類別分布、混淆矩陣及指標平均方法。 |
| 高 | 目前 HTTP context 全域共用，頁面可顯示抽樣明文，且模型使用 joblib。 | 後續以隔離測試環境驗證信任界線與資料留存。只載入來源與雜湊已核對的本方模型，避免把 Demo 對外開放。 |
| 中 | 幾條計時路徑、冷／熱、樣本級和批次級混用的風險。 | 每個 testcase 記錄模式、樣本／批次 ID、環境與每段起訖，使用 monotonic `perf_counter_ns`。先訂暖機、配對、重複、失敗保存及排除規則。 |

候選順序依原規格，先 **E01** 固定獨立測試集的分類品質，接 **E02** 同一樣本與模型的明文／CKKS 分數及分類一致性，特別標記閾值附近。再評估 **E04–E07**，分開加密、序列化、推論、解密及整體延遲。先以本機比較釐清 HE 成本，HTTP 為獨立情境，只在實際存在傳輸時報網路階段。對性能使用配對統計，保留逐次原始數據、平均、中位數、變異及適用時的區間估計。樣本數、重複次數與排除規則均留待 A1 核准，後續才做 pilot。E03、E08–E10 由 A1 判斷需否納入。

本輪驗證限靜態檔案、Git、PDF 圖表與 CSV 資料清冊。交付後停在 **A1 方法核准**，待使用者確認對照組、切分、門檻、計時邊界與資料授權，再建立正式 protocol。研究方向、測量基準、程式與既有報告保留。
