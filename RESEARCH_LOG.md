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

## 2026-11-30 23:37–23:46 +08:00｜方法與正式本機對照

本節於跨日收尾時依不可覆寫Run ID與原始資料回填，不冒稱所有細項當時皆已即時寫入本日誌。

【本次研究目標】接續A1建立真實密文量測證據，隔離舊兩路皆明文benchmark與新實驗。

【實際完成工作】專案內Python3.12.16／TenSEAL0.3.18、精確dependency lock；strict encrypt_input／evaluate_encrypted與client decrypt；stage ns起訖、cold key/context子階段、逐次JSONL、flush/fsync與每pair checkpoint；使用者分組切分、train-only scaler、JSON模型與ID ablation。正式矩陣5個獨立process×96固定test rows，暖機另列。

【技術決策及理由】原CSV provenance／授權與舊模型訓練manifest缺件，採明確自有生成程式的合成應用sessions作受控替代，不稱真實流量。保持四特徵與0.5threshold、安全參數不降；max_iter1000的新模型與原模型分開。原legacy fallback／rounding API保留，strict研究路徑錯誤直接記failure。v1方法完整保留，v2修訂、理由與影響另記。

【實驗結果】model-20261130T153726Z-2aa2977d：test595rows／30未見users，Accuracy .87394958、Recall .50458716、F1 .59459459；without-ID F1 .60215054，不能外推真實泛化。pilot16pairs成功後事先凍結formal-local-v1；formal5run含warmup980attempts皆success、無fallback。第一formal run96rows分類全一致，但17個raw cubic score超[0,1]，誤差主要為activation近似，CKKS arithmetic另相對plain cubic分析。

【測試及驗收證據】public-only context可完成密文運算，無secret不可自行解密；stage exception仍記計時、lock互斥／程序退出釋放、固定seed／ratio／有效值／分組與duplicate guard通過。完整舊套件初次4failed+15errors均因未提供Git-ignored本機模型；加入明確合成test fixture並修正scope後76passed。不是把研究模型或真實資料偷偷塞進測試。

【研究可信度改善】可稽核四特徵真正加密、fallback=0的分母、完整slow samples、固定test rows、精確來源hash與資料生成manifest；同一test重跑不增分類n。

【已知問題及限制】第一次pilot啟動及第一次analysis因relative_to用相對path對absolute root而失敗，空目錄保留且加retrospective startup-failure annotation；修復用新Run ID，未改分數／seed／閾值。scikit-learn模型與合成機制只支援內部方法驗證。主機背景負載未控制。短時段5run CI不代表跨日／硬體。

【修改檔案】CKKS封裝與模型分段API、experiments/common/model/workload/benchmark、configs、研究方法v2及tests。正式程式checkpoint19ce64c；每run另存dirty/source hashes。

【下一步】實際到達replay、依證據優化明文不必要的初始化、HTTP多client修正及結果圖表。

## 2026-11-30 23:47–2026-12-01 00:02 +08:00｜流量、優化與HTTP

【本次研究目標】驗證可控制到達與敏感比例、在同條件下改善已確認瓶頸，修正HTTP context互相覆蓋。

【實際完成工作】steady／poisson／burst／periodic預生成到達排程、實際monotonic replay；記target／dispatch／lateness／service／response。另做6個8/32rows×1/2/4加密欄位條件及3個敏感比例條件，全部配置先凍結。LRModelServer改lazy建立私有CKKS，首次HE保留成本並重用。HTTP改per-app bounded公開context registry、canonical public-key fingerprint、明確header路由與secret-key拒絕，原單client API保留。

【技術決策及理由】不用大量隨機數冒充封包。敏感旗標與label使用獨立RNG，改比例或到達場景不變features／ground truth。field1/2僅成本消融，不是同等隱私加速。發現同一key的巨大evaluation keys重新序列化byte不同，因此identifier採不含Galois／relin的公開key／參數canonical序列，避免把同client重傳誤判多client；不是身份認證。

【實驗結果】traffic-20261130T154714Z-488846a8：320steady events全成功；高rate時積壓與實際dispatch不足保留。matrix-v1-20261130T160058Z-f130ee93的9個條件全成功；steady20/s的0/50/100%HE actual dispatch19.998／19.650／12.245events/s，mean lateness .377／41.713／598.575ms。每條件1run僅描述。明文建構到第一score，before/after各5process median1098.1713→.0130ms，score相同；未宣稱密文穩態加速。

【測試及驗收證據】HTTP真loopback8attempts全成功、兩public contexts、server無secret context、未建立local private context，最大score差6.4108444e-7。新錯誤與隔離回歸24passed，完整套件81passed；補coverage config驗證後最後完整84passed，XML已保存。

【研究可信度改善】ctx初始化成本與steady分開，公開context可驗證，真正HTTP與local cubic的activation語意分開，actual dispatch不冒稱target rate，沒有queue物件就不填造queue length。

【已知問題及限制】初次HTTP回歸遇重複context的aux-key serialization非穩定hash，已以canonical public-key路由修正並驗證。最初matrix頂層scenario錯沿用full標籤，actual_path／fields／contract皆正確；分析明示partial，raw未覆寫，未來標籤修正，不補跑只為美化結果。HTTP仍無TLS／身份認證，限loopback。公開context約179MB是未完成前後對照的潛在優化方向，不填造加速。

【修改檔案】server_module/server/remote_server/server_app、測試、experiments/traffic/initialization_probe/http_smoke/matrix、protocol與工作流文件。

【下一步】重建統計／圖表、發布清冊、離線Dashboard、書審與限制文件，轉維護。

## 2026-12-01 08:43起 +08:00｜驗收、排程證據與維護接續

【本次研究目標】整理完整可教授審閱的成果，驗證衍生資料及實際排程，停止無意義擴充。

【實際完成工作】從raw重建primary、replay／optimization與matrix統計，12類PNG／SVG及離線HTML，架構／sequence／DFD Mermaid、方法、SOP、效能、限制、原團隊與後續貢獻區分、書審摘要。report自動生成結果表與20個canonical raw run清冊；verify查hash、JSONL、timer及本機連結。新增research_state.json供只靠專案檔案接續。官方automation維持ACTIVE／5小時，prompt改明確維護模式，無新證據不重跑或新增功能。

【技術決策及理由】先前版本的分析與圖表全部保留，新衍生輸出新建ID。raw／環境／key material不提交遠端。保留合成與外部效度的邊界，所有未解決限制列明，不為追求「全完成」虛構對外安全性或資料授權。

【實驗結果】本節不重做已通過的實驗；結果見experiment-results.md及最新evidence-index。保存17/96超界、Recall不足與負載積壓的不利結果。

【測試及驗收證據】84passed，39.95秒；Dashboard已在Chrome實際看過桌面與研究圖表，localhost預覽初受sandbox socket限制，使用僅127.0.0.1的scope-specific權限後成功，未改防火牆。官方automation memory於台北04:32:03寫回，明確記錄首輪自動嘗試hold後SKIPPED_ACTIVE_RESEARCH且沒有研究修改；已複製並保存SHA於schedule-verification-20261201T004448Z-5d644a4c。04:32是memory mtime，非精確啟動時間。原automation thread未在可列舉聊天中取得，所以不臆造更多執行細節。

【研究可信度改善】不只排程設計，而有官方建立／view/readback與實際lock-skip的運作證據；canonical raw、derived figures與靜態頁面可逐項查核。

【已知問題及限制】歷史資料provenance／授權與模型manifest維持BLOCKED；TLS／外部認證與對外部署未驗收。desktop app需執行；missed-run／GUI關閉不保證。異常中止若留下keeper，不盲目刪鎖；先查實無活躍研究才處理。

【修改檔案】docs/research報告、dashboard、分析／report／verify入口、results/processed與figures、PROGRESS／research_state、排程prompt。

【下一步】完成最後離線連結／視覺及本機Git checkpoint，釋放研究鎖。之後MAINTENANCE，僅有新研究相關證據才恢復工作；不自動push、merge main、外部部署或重跑已完成實驗。

最終驗收補記：Chrome讀取12/12圖像成功、document無水平overflow；最新verification PASS（86個hash checks、9710列JSONL、35個local links）。matrix pair-stream first-to-last E2E窗口不含最後一次diagnostic/write，補記於限制，沒有改動數字或原始資料。預覽server已停止；原始研究鎖將於本機checkpoint與證據包保存後正常釋放。

## 2026-12-07（Asia/Taipei）｜閾值下降、Precision／Recall評估及GitHub保存

【本次研究目標】依使用者要求從0.50降至0.32、找到較佳Precision／Recall平衡並完整保存、推送GitHub。以F1定義平衡，不假裝可同時最大化Precision及Recall。

【實際完成工作】取得研究鎖，確認clean工作樹與origin研究分支均為4cafffb。保存v2方法快照，建立新study；固定原with_user_id模型與train-only scaler，原607validation／595test rows；19thresholds每0.01。驗證原artifact hashes、重建原workload hash、split成員與score，沒有重訓或修改標籤。另重評5個既有真CKKS run相同96rows。輸入、模型JSON、完整指標及每threshold每row decision、PNG／SVG、selection與source/config hashes均保存至可追蹤的新run。

【技術決策及理由】量測前凍結validation max-F1，ties取Precision再higher threshold，selection先存才彙整test。原test先前已使用，清楚說明探索性再評估。完成後另標記test曲線事後最高值，沒有用它改寫validation selection；原模型／系統default0.5與既有結果均保留。使用者本次明確授權push，取代舊「未授權發布」對此批成果的限制。

【實驗結果】驗證集F1最高0.32（Precision .641379、Recall .720930、F1 .678832）；test事後最高F1是0.38（Precision .657143、Recall .633028、F1 .644860），原0.5為.723684／.504587／.594595。0.38下FN54→40但FP21→36，準確率略降，不能只報好處。validation-selected0.32的test為.595041／.660550／.626087。0.32為搜尋邊界，只稱範圍內validation最佳。CKKS在0.38與0.32的第一96-row run各2筆分歧；全部19點／5run均保存，沒有480獨立rows宣稱。

【測試及驗收證據】新單元測試9passed，完整套件93passed（36.18秒）。核對18個study artifact hashes，獨立從CSV重建22838個明文及18240個paired decisions，所有38組明文及190組paired metrics的CM相符。兩張曲線以實際數據生成並視覺檢查。最初衍生REPORT相對連結基準需三層而非兩層，保留原衍生run，另建corrected readout；分數與主run未修改。加入task-scoped .gitattributes保留研究證據精確bytes，防止跨OS換行破壞hash。

【研究可信度改善】候選閾值、選擇集合／目標、test事後峰值、plain／CKKS score語意與原始超界分數全部區分；小型自有合成數據可公開重建全部表格，不依賴本機隱藏資料或不明模型。

【已知問題及限制】合成事件不代表真實企業IDS；test重用與單split的不確定性保留。CKKS為cubic而非精確sigmoid，同threshold不保證同分類。本次無新HE或latency量測，候選未套用部署。舊未知來源CSV／模型外部效度仍BLOCKED。

【修改檔案】experiments/model.py的metrics新增可選threshold（default仍0.5）、threshold_sweep／threshold_readout、固定config、tests、method snapshot／v2.1、完整新results、README／PROGRESS／research_state。

【下一步】核對追蹤與發布內容，正常commit/push至origin/codex/research-2026-11-30並核對remote SHA；保存runtime checkpoint後釋放研究鎖、返回維護。不重跑舊實驗或修改main。

發布前補記：最新readout另從即將公開的score exports重算全部19點／兩split／5paired runs，與summary完全相符；不依賴本機ignored raw即可核對。5份原CKKS manifest亦隨最新readout保存。早期兩份相同數值的衍生報告snapshot移至results/private/threshold-readouts保留，公開canonical readout為threshold-readout-20261207T035357Z-86195a80；原始study／歷史raw未移除。兩張數據曲線已檢視，完整93passed證據隨public readout保存。

## 2026-12-07（Asia/Taipei）｜擴展至0.01–0.99

【本次研究目標】依使用者後續要求完整掃描0.01至0.99，沿用保存與GitHub研究分支發布流程。

【實際完成工作】取得鎖並fetch確認clean且同步bd515b0；固定同模型與分數，新增預定v2 config／protocol、99點完整指標、source exports、全部逐threshold決策、PNG／SVG與readout。舊19點run及文件保留，方法v2.1快照後修訂v2.2。

【技術決策及理由】不在已看過test後改validation max-F1與ties排序。讀取config區分凍結19／99點protocol，不把19點邊界硬編進報告或圖。新增零預測陽性情形：Precision分母零保留null／CSV空值／報告NA，圖斷線，不填0或刪掉threshold。

【實驗結果】99點中test最高F1仍0.38：Precision .657143／Recall .633028／F1 .644860。validation最高F1為0.28：Precision .631250／Recall .782946／F1 .698962；此threshold的test .569343／.715596／.634146。兩者分開標記。第一96row CKKS配對在0.28有7筆分類分歧；0.01有20筆，0.50仍0筆，證實同threshold與極端分數下的activation近似差異需保留。

【測試及驗收證據】新增full-grid／缺點重複點拒絕／undefined precision與CSV空值測試，target11passed、full95passed（36.46秒）。從公開score重算198個plain與990個paired metrics，獨立重建118998plain＋95040paired＝214038個decision，CM相符。與先前19點的38個plain指標與95個paired run-threshold records完全相同。兩張全範圍曲線由實際數據生成，已檢查主要圖版面。

【研究可信度改善】擴大搜尋範圍後不強稱舊邊界最優，完整保留極端threshold的零分母情形、重疊結果一致性與test重用限制。不將更多threshold當更多獨立分類樣本，無新HE／latency主張。

【已知問題及限制】合成資料、單split與test多次探索性使用限制不變；validation與test最佳threshold不同，不自動套用部署。CKKS raw cubic未clip，同threshold不能保證同分類。原CSV外部效度仍BLOCKED。

【修改檔案】threshold_sweep／threshold_readout、full-v2 config、tests、v2.2方法與snapshot、99點完整results、新報告、README／PROGRESS／research_state／SOP。

【下一步】核對所有publication bytes與links，正常commit/push研究分支，核對remote SHA、保存runtime收據、釋放鎖回到維護。
