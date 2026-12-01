# 合成工作負載與資料品質

`experiments/workload.py` 的一列代表合成應用層登入 session／特徵事件，不是網路封包、HTTP request 或真實企業流量。不對外送出攻擊。此新生成器不覆蓋 dataset/ 的歷史 CSV；後者生成原碼與授權仍未知。

## 生成契約 v1

- Fixed seed 加上具名 RNG streams：labels、sensitive、users、profiles、features、arrivals。同設定產生相同 JSON payload hash；換 arrival scenario 或敏感比例不改 features 與 ground truth。
- anomaly 與 sensitive 各按 round(count*ratio) 設定精確數量，再用獨立 RNG 打散。獨立機制不保證有限樣本觀察到的統計相關恰為零。
- 每 user 一個固定 profile offset；每 session 唯一鍵連回合成 user。duration 用正值 lognormal，failed attempts 是 0..8，behavioral score 在 0..100。事件機制選擇有重疊的 feature 分布；label 是生成機制的 ground truth，不是已驗證真實攻擊。
- 模型只消耗 user_id、session_duration、failed_attempts、behavioral_score。label、sensitive、sample/session key、arrival 不進模型。不同類別的特徵分布差是設計中的可學訊號，不用直接 label 欄位、常數哨兵或完美可分規則偷偷洩漏。
- 四種到達排程：steady 等間隔、poisson exponential interarrival、burst 在20事件區段切換短／長 gap（完整週期平均 gap=1/rate）、periodic sinusoidal gap。有限長工作負載的總速率可以偏離目標，manifest 報 observed scheduled rate，不自動重縮來掩蓋差異。

## 驗收與角色

`tests/test_research_tools.py` 驗證四場景重現、精確事件／標籤／敏感數量、有效值、唯一 session、單調 arrival、hash 穩定，以及敏感旗標與場景改動不更動模型輸入。使用者切分與 duplicate guard 另驗證。

`experiments.model` 的 config CLI 是 dataset-generation + model 準備入口；manifest 含 generator name、配置、hash、角色與 split keys。benchmark 以同配置重建 dataset，使用固定 test member keys。效能場景應用預先生成的事件，不把生成器成本混入單次推論。

`python -m experiments.run traffic --model ... --config ...` 已實作本機monotonic replay。raw JSONL記target、dispatch、lateness、service、completion、response、mode、status，manifest記finite scheduled rate與實際dispatch/completion rate，生成與前置暖機均在測試時間窗外。40event ×4scenarios×2rates共320次已實測成功，見traffic-20261130T154714Z-488846a8。另以matrix-v1固定同features／arrival比較0/50/100%敏感比例。同步raw writer位於sample service外，但可能延遲後續dispatch；這種影響不能隱藏成模型純service capacity。沒有實際queue物件，不虛構queue length。批次不能等同CKKS packing；現有主實驗為逐筆scalar packing。
