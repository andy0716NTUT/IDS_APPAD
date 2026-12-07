# 實驗結果與原始證據清冊

更新：2026-12-01T08:48:21.673024+08:00。所有表格由 `experiments.report` 從已分析JSON產生，禁止手填不存在數字。完整hash索引：`results/processed/release-20261201T004821Z-eecc1af8/evidence-index.json`。

## 分類品質（合成事件）

模型來源 `model-20261130T153726Z-2aa2977d`，4000個合成sessions、200users；train2798／validation607／test595。scaler只fit train，30個test users與train/validation互斥。threshold0.5。

| 指標 | 主模型含User ID |
|---|---:|
| Test n | 595 |
| Accuracy | 0.873950 |
| Precision | 0.723684 |
| Recall | 0.504587 |
| F1 | 0.594595 |
| FPR / FNR | 0.043210 / 0.495413 |
| ROC-AUC / AP | 0.897705 / 0.705558 |
| CM（真實列0,1；預測欄0,1） | [[465, 21], [54, 55]] |

User-group bootstrap95% CI：Accuracy `[0.8419256346045032, 0.9060957452568238]`、Recall `[0.39843591209349594, 0.6090935214211076]`、F1 `[0.4836375929682218, 0.6956715838509315]`。僅此合成機制及split。without-ID的test F1 `0.602151`，不能以一個split的小差異主張真實泛化優勢。

## 真實CKKS與配對效能

5個獨立process，每個相同96unique rows、2warmup pairs；steady960次attempt、warmup20次，共980次全部成功，無fallback。分類主表只取第一run：96配對、分歧0，near-threshold delta0.05僅5筆，分歧0。重跑不增加分類n。

CKKS−精確sigmoid的RMSE `0.030421402`，max absolute error `0.050602019`；CKKS−相同明文cubic範圍`[-1.772294e-06, 3.90784546e-06]`。這顯示本次較大的分數差主要是激活近似，不能全稱作HE數值誤差。原始cubic score超出[0,1]有17/96，未裁切，不能當機率。

| Process run | Plain E2E median ms | CKKS E2E median ms | Whole-run sampled RSS MiB |
|---|---:|---:|---:|
| 1 | 0.05960 | 70.809 | 603.9 |
| 2 | 0.05910 | 72.118 | 603.2 |
| 3 | 0.05955 | 71.740 | 604.1 |
| 4 | 0.05805 | 71.843 | 603.6 |
| 5 | 0.07055 | 77.385 | 603.6 |

以5個run的配對mean latency差做bootstrap95%CI：`[72.26674354166667, 76.692075625]` ms。冷context與key建立獨立，serialization diagnostic不在local E2E內，無網路；資源是整個run含初始化、diagnostics及寫檔，不是每route專屬資源。各run n96不報p95/p99。所有慢成功樣本保留。

## 控制矩陣（描述性）

| Test rows | 實際加密欄位 | Input cipher mean MiB | CKKS E2E median ms | Observed pair-stream rows/s |
|---:|---:|---:|---:|---:|
| 8 | 1 | 1.005 | 43.168 | 16.38 |
| 8 | 2 | 2.009 | 54.427 | 12.69 |
| 8 | 4 | 4.019 | 79.540 | 8.35 |
| 32 | 1 | 1.005 | 39.780 | 16.88 |
| 32 | 2 | 2.010 | 52.421 | 12.35 |
| 32 | 4 | 4.019 | 80.418 | 7.96 |

每條件1run。1/2fields是partial privacy成本消融，絕不能與full4宣稱相同隱私下加速。cipher size不含另列的zero cipher。pair-stream含明文及CKKS配對、診斷序列化與raw IO，不是純CKKS吞吐。**metadata erratum**：最初matrix的頂層scenario標籤錯沿用full，actual_path／encrypted_fields／encryption_contract正確；分析依實際欄位並明示partial，raw保留，未改數據或挑樣。未來run標籤已修正。

固定40個相同features/arrival sessions、steady target20/s：

| Sensitive ratio | 實際sensitive | Dispatch events/s | Mean lateness ms |
|---|---:|---:|---:|
| 0% | 0 / 40 | 19.998 | 0.377 |
| 50% | 20 / 40 | 19.650 | 41.713 |
| 100% | 40 / 40 | 12.245 | 598.575 |

四情境×兩rates的另一個320-event replay亦全部成功，原始來源`traffic-20261130T154714Z-488846a8`。結果不能稱封包、HTTP或企業攻擊吞吐；response保留backlog及writer對後續dispatch的影響，無queue物件所以不創造queue length。

## 有證據的優化與HTTP驗證

明文constructor到第一score：before5process median `1098.17130` ms；after5process median `0.01300` ms，分數全部相同。只是延遲不必要的HE初始化，首次CKKS仍需原成本，未宣稱密文穩態加速。before/after未交錯，時間趨勢不能完全排除。

HTTP loopback smoke `http-loopback-smoke-20261130T155708Z-8deb2df4`：8attempts全部成功、2public contexts、server無secret context、未初始化本機private context，score最大差`6.41084443e-07`。server只算encrypted logit，client算精確sigmoid，與local cubic分開。此8rows不是HTTP latency study。

## 來源

- Primary分析：`results/processed/analysis-20261130T160626Z-f9a574b2/summary.json`。
- Replay／優化：`results/processed/supplement-20261130T160651Z-446d7c44/summary.json`。
- Matrix分析：`results/processed/matrix-analysis-20261130T160656Z-8a966a38/summary.json`。
- Raw：`results/raw/<run-id>/`，模型、完整first-attempt JSONL、checkpoint與manifest均保留於本機，不自動發布。
- 圖表：相對應 `results/figures/<analysis-id>/`，PNG220dpi與SVG。Dashboard為衍生入口，數據以raw與驗證過的JSON為準。
- 已知失敗：第一pilot bootstrap的relative-path bug、第一analysis同類path bug、初期舊測試缺本機model及fixture scope錯誤，均保留失敗紀錄，未混入成功formal。詳RESEARCH_LOG。
