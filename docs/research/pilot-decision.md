# Pilot 驗收與正式規格凍結

2026-11-30。A1 v2，pilot `pilot-20261130T153808Z-73c85788`，來源在 `results/raw/`。

- 16 unique test rows、2 warmup pairs、36 attempts，success36、failure0、invalid0、fallback0。
- CKKS e2e median77.10125ms，純模型 inference median28.185ms；plaintext e2e median0.0632ms。context constructor1.2420s。whole-run sampled RSS633393152bytes（約604MiB），CPU3.265625s，observed wall3.4592s；這些非穩態 route 專屬資源值。
- 真實 TenSEAL0.3.18 / Python3.12.16，安全參數維持原值，threads1。新增研究工具測試10passed，包含 public-only context 密文計算與無私鑰時不可解密，strict failure propagation，legacy fallback相容。
- 在 pilot 前有一次入口錯誤：相對路徑對 absolute root 做 relative_to，建立空 run 後 ValueError。該目錄保留為失敗啟動，不加入結果；已修正先 resolve。之後成功 pilot 未更改分數、閾值或樣本 seed。

正式規格在正式執行前凍結於 `experiments/configs/formal-local-v1.json`：5個獨立循序 process，每個96個相同隨機 test rows、2warmup，無併發；sample seed43、threshold0.5、delta0.05、固定同一JSON模型／scaler／全部四特徵加密。pilot 成本與記憶體支持此規模，不因分類結果選樣。樣本數96使每 run 不報p95/p99；5runs的bootstrap CI僅描述這台機器短時段的變異，不能外推硬體。類別品質以全595unique test rows另列，HE分類主表只取第一正式run的96rows；另外4runs只查CKKS數值與延遲穩定性。較慢結果均保留，不重試替代不利樣本。

舊完整測試套件有缺件或舊實作問題時，分開保存並修正，不將pytest的同時CPU負載混入正式run；正式run僅在測試程序結束後開始。
