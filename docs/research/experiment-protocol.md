# IDS_APPAD A1 v2.2 實驗方法與驗收規格

## 2026-12-07 v2.2：全範圍99點閾值研究

依使用者後續要求擴大至0.01–0.99、步長0.01，配置與量測前定義見`threshold-sweep-full-protocol.md`；v2.1快照保存在`history/experiment-protocol-v2.1-pre-full-threshold-sweep.md`。原模型、scaler、split、分數、selection排序不變，原19點run不覆寫。新增高閾值零預測陽性的Precision NA處理與測試，完整保留99點。

驗證集max-F1選擇變為0.28；test事後max-F1仍0.38，分開報告，不因test最佳值改選擇規則。所有與原19點重疊的明文及5個paired run指標完全相同，沒有增加獨立分類樣本數。新研究仍為合成資料／已用test的探索性重評，沒有重新加密、調整CKKS安全參數或覆寫部署default。發布沿用已授權的正常研究分支push。

## 2026-12-07 v2.1：新增使用者授權的閾值研究

原v2完整快照保存於`history/experiment-protocol-v2-pre-threshold-sweep.md`。使用者明確要求從0.50下降至0.32量測Precision／Recall、保存全部結果並推上GitHub，因此新增獨立`threshold-sweep-protocol.md` v1。原模型、split、scaler與0.5歷史正式實驗均不覆寫；下方固定0.5的規定仍描述原v2基線，不限制本次已授權的新study。

新研究每0.01掃描19點，以validation F1預先選擇，test只評估；所有點與逐列decision保存。結果發現validation選0.32、test曲線事後最高F1為0.38，兩者分開標記，不事後改寫選擇規則。事後test最高值為探索性描述，另有衍生readout，不能稱全新無偏驗證。影響：同threshold下CKKS cubic與精確sigmoid可有不同分類，必須另列配對結果；無新加密或latency研究，舊0.5效能與原始研究仍有效於原條件。本次授權正常push研究分支，不包含force push、merge main或對外部署。

## 2026-11-30 v2 修訂（優先於下方保留的 v1 歷史內容）

原 v1 完整備份：`history/experiment-protocol-v1.md`。原始研究授權取代下文逐階段核准點；目前發布與整合範圍依使用者的新任務執行。原始授權長文保留於 Git 歷史，不屬於正式研究協議。A0/A1 不重做。

### 變更、原因與影響

- 既有 CSV 的 provenance／授權 UNKNOWN，不以假設補齊。新建有明確生成程式的合成應用層 session 資料供量測驗證及受控實驗，不宣稱是真實封包或企業 IDS 效能。既有模型與資料均不覆寫。合成資料標籤來自具重疊的潛在事件機制；敏感旗標使用獨立 RNG 分配，不進模型。模型學得的是已知生成機制，此限制必須隨結果揭露。
- 四特徵主模型依既有順序，另做刪除 User ID 的 ablation；兩者共享固定使用者切分。預先指定 70/15/15 使用者分組、seed 42，標籤與列鍵不進 scaler；MinMaxScaler 僅 fit 訓練列。固定數字 ID 僅是合成分組代號，不學編碼。近重複規則：不含 ID/標籤的 duration、score 四捨五入至 6 位，failed_attempts 精確相等；跨 split 命中則停止，不能按測試表現改 seed。這只排除近乎相同數值，不排除一般相近行為。
- 新模型 max_iter=1000，lbfgs、無 class_weight，降低未收斂風險；保留迭代數及 warnings。這是可追溯新模型，不是原部署模型的重現。閾值維持 0.5，不調參以追求測試結果。
- 新增嚴格 `encrypt_input → evaluate_encrypted → client decrypt` 入口。密文運算失敗直接記 failure，無 fallback；舊 Demo 的 clipping、rounding、warning fallback API 保持相容。原始 CKKS 分數不裁切。分別分析 plain sigmoid 與 plain cubic 的差，以及 plain cubic 與 CKKS 的差，避免把多項式近似誤差全歸咎 CKKS 數值誤差。
- CKKS 安全參數維持 degree 16384、bits [60,40,40,40,40,60]、scale 2^40，scalar packing。n_threads=1 以限制主機資源，非降低安全性。保留原始額外 zero ciphertext 與 Galois keys 建立，未做事前效能優化。TenSEAL context 建立本身含預設金鑰，不能拆稱純 context 或純 keygen；額外 Galois／relin 呼叫另測。
- 計時所有階段保留 ns 起訖。E2E 從記憶體 session 前處理到分類完成，檔案 I/O、資源紀錄寫出、指標分析不在 E2E。獨立 serialization diagnostic 在 E2E **之後**，含四有效欄位的實際 byte size，輔助 zero ciphertext 大小另列。本機不需要 serialization，也沒有網路。冷初始化、暖機、steady 分開。第一筆請求屬 warmup，另保留，不把 cold constructor 加至 steady。
- 每個模型準備與 benchmark 都建立唯一目錄，先寫 running manifest，逐列 JSONL flush/fsync，每對完成 checkpoint；中斷 run 保留 running，不納入完整 run 結論。程式即使未 commit 也保存實際研究源碼及 config SHA256，模型採可稽核 JSON（無 pickle 執行風險）。

### Pilot 與統計預設定

`configs/pilot-v1.json`（repo 的 experiments/ 下）預先指定 16 個不重複 held-out rows、2 對暖機、1 process、兩模式順序平衡、seed 43。delta=0.05，bootstrap seed44、2000 iterations。Pilot 僅用於資源／工具驗證，不作正式效能結論。正式矩陣依 pilot 成本在執行前另存配置與決策，不混用 pilot。分類全 test set 的 n 與 CKKS 固定隨機子集分開；同一子集跨 run 不增加獨立分類 n。有效配對與失敗分母、按類別 coverage 必須揭露。

分布報 n/mean/median/sample-SD/IQR/min/max；n>=100 才報 p95，n>=1000 才報 p99。延遲以獨立 process run 為 bootstrap 單位（少於 5 runs 不報 CI）；classification 以使用者為單位（少於 10 groups 不報 CI）。PR-AUC 明確定義為 Average Precision，非梯形積分。ROC/PR 需要兩類，零分母為 null。沒有性能優勢假設或可接受 CKKS 誤差門檻。較慢成功結果不排除。資源值是 10ms 抽樣整個程序 run 的 observed RSS peak 及程序 CPU，包含初始化、diagnostic、checkpoint 與 sampler，不能聲稱每 route 的純推論 peak。無併發、queue 或實際網路數據時不產生其圖表。

下方為 v1 保留背景；狀態與人工關卡文字只描述歷史，不重新生效。

**交付路徑** `docs/research/experiment-protocol.md`
**狀態** 有人監督的本機文件驗收，範圍限 A1 方法與實驗矩陣。核准卡的樣本數與重複次數欄位 `1` 用於文件計數。正式樣本數、重複次數、暖機次數與環境實際值待另行核准的 pilot 確定。本文件無正式量測結果。

## 基線與 A0 證據

研究基線為 `main` 的 `dc0d11b4f24981cf9f144b75f9cd9ac1afa59b90`，依據 [A0 方法稽核與可追溯資料清冊](methodology-audit.md) 及 [研究計畫](../../IDS_APPAD_RESEARCH_PLAN.md) 制定。

| A0 已確認事項 | 相對路徑證據 |
|---|---|
| 舊 benchmark 的兩組皆呼叫明文 `predict_probabilities`。保護組另外執行 `protect_record`，但未注入實際 encryptor。舊數字缺少逐次原始紀錄與可配對的版本、環境和計時邊界，無法重建或作為 CKKS 效能對照。 | [舊 benchmark](https://github.com/andy0716NTUT/IDS_APPAD/blob/5553048/traffic_generation/core/traffic_benchmark.py)、[A0 稽核](methodology-audit.md) |
| A0 清冊所列兩個 CSV 各有 10,000 列，標籤 0 有 8,185 列、標籤 1 有 1,815 列。加敏感旗標檔是原資料衍生副本。舊版按列隨機切分，尚未證明使用者或近重複事件未跨集合。資料授權、生成版本、切分列清單和部署模型訓練 manifest 仍待確認。 | [A0 資料清冊](methodology-audit.md)、[前處理](../../data_preprocessing/scripts/scale_dataset.py)、[旗標生成](../../classifier/scripts/generate_dataset_with_sensitive_flag.py)、[模型訓練](../../logistic_regression_model/training/train_logistic_regression.py) |
| 本機明文與 CKKS 可共用 LR 權重。本機 CKKS 現行管線要求加密記錄中除標籤以外的欄位，LR 實際消耗四項特徵。CKKS 先嘗試在密文域計算多項式 sigmoid，失敗時可能解密後改算明文 sigmoid。 | [本機管線](../../pipeline/appad_pipeline.py)、[CKKS 推論](../../logistic_regression_model/inference/logistic_regression_ckks.py)、[CKKS 封裝](../../ckks_homomorphic_encryption/he_encryptor.py) |
| Web Demo、批次管線、HTTP 和自適應路由的起訖或工作負載各異。歷史 Demo 另有 Paillier 與現行 CKKS 的版本差異。A0 將文獻數字列為文獻證據，將現有 Demo 效能列為待驗證。 | [A0 歷史數據稽核](methodology-audit.md)、[README](../../README.md)、[整合入口](../../main.py) |

## 研究目標與配對契約

評估跨使用者的異常偵測表現，以及同一 LR 在本機明文與 CKKS 下的分數差異、分類一致性和分段成本。檢驗兩路的分類分歧是否集中在閾值附近，並估計兩路在等量工作下的延遲差。A1 未設定可接受誤差或效能優勢門檻，因此結果只支持所觀察到的差異及其不確定性。

每個配對使用同一測試列、標籤、正規化特徵向量、欄位順序、scaler、LR 權重與截距。四個有效特徵依序為 `User ID`、`Session Duration`、`Failed Attempts`、`Behavioral Score`。模型輸入只取這四項。明文組使用 LR 的類別 1 機率，本機 CKKS 組以相同 LR 線性部分及密文多項式 sigmoid 路徑取得解密分數。共同決策規則為原始有限分數 **大於或等於 0.5 判為 1**，小於 0.5 判為 0。保留原始分數，閾值前免四捨五入或裁切。有限但超出 `[0, 1]` 的 CKKS 分數依同一閾值分類並另標記。標籤 `1` 是異常事件和唯一陽性類別，標籤 `0` 是正常事件。敏感旗標獨立於真實標籤。

本機 CKKS 主對照須確認四項有效特徵皆實際加密。若使用既有全欄加密管線，逐次記錄額外加密欄位並揭露其成本。E04 分別記錄四項有效特徵與整筆實際加密範圍。E07 依所鎖定輸入契約與實際路徑報告，四特徵輸入與全欄輸入分開。明文和本機 CKKS 固定相同主機、批次規格與測試列。各配對執行順序以事先固定的 seed 平衡或隨機化，保留實際順序。

## 資料授權、切分與洩漏檢查

1. A2 前由使用者確認資料來源、授權、允許的用途、輸出與留存。核對原始資料及衍生檔雜湊。以可追溯的穩定列鍵連接原檔與 sidecar，驗證唯一性、來源關係與覆蓋率。旗標副本沿用原列歸屬。無法驗證列對應的資料列入待查，按事先鎖定的排除規則處理。
2. 用原始使用者鍵分組，再依各組的標籤分布，以固定 seed 分配至訓練、驗證與獨立測試集。跨使用者的重複或近重複事件依預先鎖定、與模型分數無關的規則檢查，將有關聯的使用者組綁在同一集合，或在切分前依固定規則去重。三集合的使用者、列鍵及保留的重複群組交集均須為空。保存各集合的使用者數、列數、0／1 計數與比例，並以受控清冊及雜湊鎖定成員。無法產生包含兩類且可用的分組切分時，提交人工審閱後再鎖版。
3. `User ID` 同時有分組鍵及既定模型特徵兩種用途。原始識別值留在受控資料中。凡需學習的 ID 轉換只用訓練集建立，預先定義未見使用者的處理。已採用固定數值表示時，記錄來源與轉換，並在結果解讀中說明 ID 編碼對跨使用者泛化的限制。scaler 只對四項模型輸入在訓練集 `fit`，標籤、列鍵與原始分組鍵獨立保存。驗證集用於核准的選型，測試集在模型、scaler、切分與指標鎖定後才用於評估。現有模型若無法證明訓練來源與新測試組隔離，須經人工核准模型準備方案後才可納入正式評估。
4. 切分比例、seed、近重複規則的操作參數與排除清單在 A2 經核准 pilot 定稿，並在 A3 前凍結。若研究目標改為預測同一使用者的未來事件，須修訂 protocol、改採時間切分並重新核准。

## 實驗矩陣與計時邊界

全程使用同一程序內的 monotonic 高精度計時器，例如 `perf_counter_ns`。原始起訖與差值留存為 ns。每段依下表獨立計時。未執行的階段填空值並標記原因。端到端另設計時器。

| ID | 對照、統計單位與輸出 | 起訖與控制 |
|---|---|---|
| E01 | 固定獨立測試集，比較同模型明文與本機 CKKS 的 Accuracy、Precision、Recall、F1、混淆矩陣和覆蓋率。統計單位為測試列，區間估計以使用者為群集。 | 評估輸入從已固定的測試列及真實標籤開始，到取得兩路分數並套用 0.5 後結束。指標彙整在推論計時外。報告完整測試集明文結果及相同有效配對子集上的兩路結果。 |
| E02 | 同列配對分數差 `CKKS − 明文`、絕對誤差、標籤一致率、分歧方向，以及閾值附近的一致率與分母。 | 從同一已正規化四維向量到兩個可比較的最終分數。以明文分數定義 `abs(分數 − 0.5) ≤ δ`，`δ` 經 pilot 核准後在測試前鎖定。此項評估分數與分類，延遲採 E04–E07。 |
| E04 | 本機 CKKS 加密延遲、密文序列化延遲和實際輸出位元組數。記錄筆數、加密欄位、packing 和參數。 | 加密段從已正規化且備妥的輸入交給編碼／加密，到最後一個密文物件可用。序列化段從同批密文物件交給序列化，到位元組完成；計數以輸出緩衝區長度為準。本機原生推論若不需序列化，獨立量測該段。公開 context、封裝和傳輸大小各自記錄。 |
| E05 | 明文與本機 CKKS 推論延遲及吞吐量。等批次列數、相同模型、固定工作量。吞吐量按完成列數除以該批推論秒數。 | 從備妥的明文向量或密文物件進入模型，到明文分數或 CKKS 密文分數產出。包含線性部分與各路徑實際 sigmoid 計算。前處理、加密、序列化、解密及分類決策獨立。路徑若在推論函式內觸發解密，將整筆標記為 fallback，保留可定位的分段與總耗時。 |
| E06 | 本機 CKKS 解密與結果處理延遲，固定輸出形狀及標量分數／類別格式。明文只記錄相應的結果處理。 | 解密段從密文分數進入解密，到解碼數值可用。結果處理段從解碼值或明文分數可用，到完成標量擷取、有限值檢查及 0.5 決策。fallback 解密的是其實際中間輸出，明文 sigmoid 時間獨立標記。 |
| E07 | 同筆或同批本機明文／CKKS 端到端延遲，另報獨立 HTTP 情境。 | 本機從已載入記憶體的事件交給共用特徵擷取與 scaler 轉換前，到最後一筆分類決策回傳後。包含實際經過的保護、模型與決策流程。模型與 context 初始化按冷啟動規格另計，CSV 讀取、指標彙整和輸出寫檔在此邊界外。序列化只在實際經過時納入。本機情境無網路段。 |

### 冷啟動、暖機與穩態

冷啟動以獨立程序或明確重建的執行狀態定義。分別保存從模型／scaler 載入開始到可用的時間、context 與所需金鑰建立時間、第一筆請求時間；如報冷啟動整體值，用獨立計時器從初始化開始量到第一個決策。HTTP 的首次公開 context 匯出、序列化和上傳亦單列。暖機依 pilot 核准的固定規則執行並保留逐次紀錄。穩態從完成暖機且模型、context 與連線進入指定狀態後開始。三類紀錄分開彙整，初始化紀錄用於解釋冷啟動。

### 獨立 HTTP 情境

HTTP 另建情境、manifest 和結果表。現行 client 依 `sensitive_fields` 保護欄位，送出公開 context、明文欄位和序列化密文。Server 可見明文欄位、欄位名稱與請求中繼資料，回傳線性 logit，client 再解密、計算 sigmoid 並判類。記錄實際欄位覆蓋、context 是否已註冊、請求與回應的實際位元組數、序列化及反序列化成本、server 計算及 client 解密與決策。HTTP 端到端從 client 的記憶體內事件進入前處理，到 client 決策完成。client 發出請求至完整收到回應的 monotonic 差值另報為請求往返時間，含 server 處理。只有能獨立觀測傳輸時才另報該段，估計 RTT 依其來源標記。各程序的分段各用自己的時鐘。

現行 HTTP 程序共用單一全域 context，應用層的請求身分、context 綁定及 TLS 強制尚未確認，外層部署保護亦待確認。A2 須在隔離環境查核 context 隔離、身分與通訊保護、欄位暴露及留存，經人工核准才可進入 HTTP 正式量測。HTTP 線性 logit 路徑及欄位覆蓋與本機密文 sigmoid 不同，結果各自解讀。證據見 [HTTP client](../../server_module/remote_server.py)、[HTTP server](../../server_module/server_app.py)、[client 決策](../../decision_module/client_decision.py)、[自適應路由](../../adaptive_routing/adaptive_router.py)。

## Fallback、失敗與統計

- 每次嘗試記錄要求模式及實際路徑，至少區分明文、完整本機 CKKS、解密後明文 sigmoid fallback、HTTP 及失敗。主 CKKS 分析只納入四特徵均確認加密且密文 sigmoid 成功的可用配對。fallback 分開提供結果、延遲及原因。加密、序列化、推論、解密、超時、非有限分數與配對缺失各按階段分類。保存已完成的時間段與經去識別的錯誤類別。重試新增 `attempt` 並連回前次，主分析取事先排定的首次嘗試，所有重試仍保存在原始紀錄。
- 每組同時列出計畫筆數、嘗試數、成功數、fallback 數、失敗數及可用配對數，並按真實類別列出缺失與覆蓋率。E01 以列為單位彙整混淆矩陣，列為真實類別 `0, 1`，欄為預測類別 `0, 1`。Accuracy 為 `(TP+TN)/N`，Precision 為 `TP/(TP+FP)`，Recall 為 `TP/(TP+FN)`，F1 為 `2TP/(2TP+FP+FN)`。Precision、Recall、F1 採陽性類別 1 的 binary 指標，先彙整計數再算，每列等權。分母為零標記 `NA` 並列出分母。測試集重跑不增加分類樣本數。分類主表使用預先指定的正式 run，其餘 run 分列檢查穩定性。
- E02 報帶符號差及絕對誤差的中位數、平均、標準差，以及整體和閾值附近的同判數／可用配對數。E04–E07 按情境、階段、冷暖狀態及 run 報告 `n`、中位數、平均與樣本標準差，樣本充分時附 p95。延遲差按同 run、同筆或同批次計算 `CKKS − 明文`，另提供 run 級摘要，批次耗時與單筆延遲分列。分類與一致性區間以使用者群集配對 bootstrap 估計 95% 信賴區間，延遲區間以完整配對 run 為重抽樣單位。有效群集或 run 太少時保留描述統計並註明區間或尾端百分位的限制。
- 正式執行前鎖定排除規則、樣本數、重複次數、暖機規則、`δ`、統計 seed、bootstrap 次數與 p95 報告條件。較慢的成功嘗試保留在統計內。識別出計時器失效、資料不符或工作量不等時，保存原始紀錄及排除理由。正式結果依鎖定規則重建，方法變更須另立版本並重新核准。

## 原始紀錄與 manifest

以 CSV 或 JSONL 保存逐次紀錄。每列對應一次單筆或批次嘗試，批次成員及逐列決策另以批次鍵關聯。分析表可用原始紀錄與 manifest 重建。

| 檔案規格 | 必填內容 |
|---|---|
| `raw/attempts.jsonl` | `schema_version`、`run_key`、`pair_key`、`sample_key` 或 `batch_key`、`attempt`、情境、要求模式、實際路徑、順序、冷暖狀態、批次列數、加密欄位、packing、context 設定代碼、各階段起訖／差值與單位、序列化位元組數、狀態、失敗階段、原因碼、是否排除及理由。 |
| `raw/predictions.jsonl` | `run_key`、`pair_key`、`sample_key`、`attempt`、真實標籤、原始分數、分數語意與有效性、預測類別、超出區間標記、閾值、分數配對與覆蓋狀態。 |
| `manifest.json` | Protocol 版本及核准狀態、程式 commit 和工作樹狀態、測量與分析工具版本、經清理的執行參數、資料授權紀錄相對路徑、資料及 sidecar 雜湊、切分清冊雜湊、分組／去重規則、各集合類別分布、seed、模型與 scaler 來源／雜湊／訓練切分、特徵順序、標籤與閾值契約、硬體／OS／Python／依賴版本、背景負載、程序與執行緒配置、批次與順序、暖機／重複設定、計時器單位、排除與統計規則。CKKS 另記 TenSEAL 版本、實際 modulus degree、係數模數位元、scale、所用金鑰類型、packing 和 sigmoid 版本。HTTP 另記去識別的拓撲、context／連線狀態、傳輸與安全驗收配置。 |

A0 證據中的 CKKS 程式預設為 modulus degree `16384`、係數模數位元 `[60, 40, 40, 40, 40, 60]`、scale `2**40`。正式執行須記錄實際參數。原始紀錄與 manifest 使用研究用代碼、相對路徑及經清理的參數，排除可辨識的使用者 ID、實際網路地址、憑證、私鑰、原始特徵值與密文內容。可追溯對照清冊依資料授權與留存規則存取。模型檔須經來源及雜湊核對後才可載入。

## A2／A3 人工關卡

- **A1 文件驗收** 由使用者核對研究目標、資料授權狀態、分組切分、配對契約、阈值、計時與統計規格。A1 核准範圍到方法文件及矩陣。
- **A2 準備與 pilot** 啟動前取得明確人工核准，確認資料授權、模型來源與隔離環境。測量工具完成後，以最小合成資料驗證測試列配對、計時邊界、原始紀錄、失敗與 fallback 路徑，合成驗證紀錄另存。經核准 pilot 決定正式樣本數、重複次數、環境實際值與待定參數。`T01` 尚未通過，須取得實際驗收證據。HTTP 須另有隔離與安全驗收紀錄。
- **A3 正式執行** 使用者審閱 A2 驗收證據、pilot、凍結的 protocol／manifest 及資料、模型、切分，再明確核准執行矩陣與情境。版本或路徑變更若影響推論、資料或計時，對受影響矩陣重新核准並分版本記錄。提交與推送各需獨立核准，依研究計畫禁止直接推送 `main`。
