# IDS_APPAD 研究進度

最後更新：2026-12-07（Asia/Taipei）。目前分支 `codex/research-2026-11-30`，接手 SHA `5553048`，正式量測基線 `19ce64c`。**本機受控研究已完成；新增使用者授權的閾值掃描已完成；本批成果獲正常push研究分支授權，發布狀態以remote SHA核對。外部效度與部署限制不冒稱完成。**

## 2026-12-07 全範圍99點（接續19點，不覆寫）

- 新run：`results/threshold-sweep/threshold-sweep-v2-20261207T052115Z-c048061b/`；readout：`results/threshold-sweep-analysis/threshold-readout-20261207T052243Z-c56253e3/`。範圍0.01–0.99含兩端、步長0.01，共99點；同模型／scaler／split／scores，不重訓或重新加密。
- Test595rows的最高F1仍為0.38：Precision65.71%／Recall63.30%／F1 .644860；validation最高F1改為0.28，該值的test為56.93%／71.56%／.634146。test事後峰值與validation選擇分開，無部署default變更。
- 完整95tests通過；公開score exports重算198個明文／990個paired指標，核對118998＋95040＝214038筆逐threshold decision。與原19點重疊的全部指標完全相同。高閾值無預測陽性的Precision保存null／空值／NA，不移除點或填0。
- 方法v2.1保存快照後修訂v2.2；完整報告見`docs/research/threshold-sweep-full-results.md`。所有新增數據沿用本次授權正常push研究分支，SHA驗證收據存於runtime checkpoint；不force、merge main或發布服務。

## 2026-12-07 閾值掃描

- 原模型／scaler／split固定，0.50→0.32，每0.01共19點。以validation F1預先選0.32；595筆test的事後F1最高是0.38，明確標記探索性峰值，不改稱validation選出。
- Test：0.50 Precision72.37%／Recall50.46%／F1 .594595；0.38為65.71%／63.30%／.644860；0.32為59.50%／66.06%／.626087。降低閾值有較多誤報，不稱所有指標改善。
- 96筆同樣本CKKS配對在0.38及0.32各有2筆分類分歧，5個既有run的完整19點保存，不重做加密或膨脹分類n。
- Canonical run：`results/threshold-sweep/threshold-sweep-v1-20261207T034520Z-17eff5c0/`；完整輸入、模型、score、CSV、41078筆逐點decision、圖、selection、hash均以可Git追蹤的小型自有合成研究證據保存，不解除舊raw ignore。
- 最新衍生readout：`results/threshold-sweep-analysis/threshold-readout-20261207T035357Z-86195a80/`。來源18個artifact hashes通過，22838筆明文與18240筆paired decisions重建CM相符，完整pytest93passed。最初衍生REPORT的相對連結基準錯誤，另建本readout修正，先前run不覆寫，數值未變。
- 方法v2已保存快照，新增v2.1授權與影響。只產出標明用途的候選設定，未將test事後峰值直接套到部署或覆寫原0.5模型。
- 本次使用者已明確授權GitHub push，目標現有研究分支；不force push、不merge main、不提交key/context/ciphertext或未知授權CSV。發布完成狀態以Git remote SHA及本機runtime checkpoint核對。

- A0/A1：沿用已完成文件，不重新執行。原版已保留在 `docs/research/history/`。
- 本次授權：`docs/research/autonomous-mandate.md`，取代舊版逐階段核准要求；資料授權未知仍如實標記。
- 官方自動化 `ids-appad`：ACTIVE，每五小時，本機 IDS_APPAD 專案。建立／view／設定讀回通過；首輪automation於12/01台北04:32寫回memory，確認自動執行後因研究鎖跳過、無研究修改。證據 `results/processed/schedule-verification-20261201T004448Z-5d644a4c/`。04:32非精確啟動時間；GUI關閉及missed-run策略未驗證。
- 研究互斥鎖：`python -u -m experiments.research_lock hold`，本次收尾時釋放；跨process互斥、程序退出釋放、實際排程重疊跳過均有證據。開始新工作先取得鎖。
- Phase 1/2：strict CKKS分階段入口、manifest／JSONL checkpoint、獨立冷啟動與資源抽樣。新增public-only evaluator與完整回歸套件最終84passed（results/processed/test-results-20261201-final.xml）。
- 環境：專案私有 Python3.12.16、TenSEAL0.3.18、完整 dependency lock 已建立；無系統修改。
- Phase 4/5：16-pair pilot成功。已凍結 formal-local-v1，5個獨立 process ×96unique test rows，含暖機980次嘗試全部成功、無fallback。原始 run 在 results/raw/formal-local-v1-*，版本19ce64c。
- Phase 3：四情境×兩rates共320次replay成功，另steady20/s ×0/50/100%敏感比例共120次成功。生成契約、hash、實際dispatch/lateness/response均保存，非真實封包。
- Phase 5擴展：8/32rows ×1/2/4實際加密欄位，共6個小規模條件，全部成功。1/2欄位是partial-privacy ablation，不混主full4結果。頂層scenario靜態標籤沿用錯誤已有erratum，actual fields與實際路徑正確，raw未覆寫。
- Phase 6：明文lazy CKKS初始化完成，同權重／事件before/after各5process，constructor到第一plain分數median1098.17→0.013ms，score相同；首次CKKS成本保留，不稱密文穩態加速。HTTP改app-local公開context registry，兩client交錯真loopback8success、server無secret context。
- Phase 7/8：自動統計、12類PNG/SVG、離線Dashboard、方法／架構／sequence／DFD、SOP、效能及限制報告、貢獻區分、書審摘要已建立。最終Dashboard瀏覽器12/12圖片載入、無水平overflow；35個本機連結及86個雜湊、9710列JSONL完整性通過。驗證：`results/processed/verification-20261201T005344Z-7e5aebbc/verification.json`。預覽server已停止，頁面為可離線檔案。
- 主要發現：合成test595rows主模型Recall50.46%、F1 .5946；正式96rows分類無分歧但17個raw cubic score超[0,1]。加密誤差與activation近似已拆開，不掩蓋不利結果。
- 最新成果索引：`results/processed/release-20261201T004821Z-eecc1af8/evidence-index.json`。Primary `analysis-20261130T160626Z-f9a574b2`；補充`supplement-20261130T160651Z-446d7c44`；matrix `matrix-analysis-20261130T160656Z-8a966a38`。原始run均在results/raw，忽略Git但本機完整保留。

## 後續模式與條件式待辦

- **MAINTENANCE**：沒有新原始碼、資料或研究證據時不重跑已驗證的實驗、不增加功能。自動觸發先取得鎖、讀本檔與research_state.json；確認有需處理的新證據才研究，否則記錄無新研究工作並正常釋放。
- **BLOCKED：真實／原資料外部效度**。原CSV provenance／授權與部署模型訓練manifest缺件。已有新合成對照替代並如實限制；不可虛構授權、真實企業準確率，或重用未知模型宣稱獨立test。
- **未驗收：對外HTTP部署安全**。identifier不是認證，TLS／跨process registry／外部部署另需具體需求及驗證。現有證據限loopback，不自行部署。
- **運作觀察**：後續正常無鎖的官方排程應讀到維護狀態，不重做A0/A1或正式矩陣。關機／休眠後不宣稱已驗證catch-up策略。若程序異常中止留下keeper，先核對owner研究已結束及無實驗程序，不能盲目刪鎖。

本檔在重要子任務後更新；原始證據僅新增 run，不覆蓋。
