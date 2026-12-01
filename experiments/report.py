"""Create a traceable release index and prose tables from analyzed results."""
from __future__ import annotations
import argparse
from datetime import datetime, timezone, timedelta
import json
from pathlib import Path

from experiments.common import ROOT, new_run, sha256, write_json


def build(primary, supplement, matrix, http, schedule):
    primary,supplement,matrix,http=map(Path,[primary,supplement,matrix,http])
    a,b,c=[json.loads((p/"summary.json").read_text(encoding="utf-8")) for p in [primary,supplement,matrix]]
    h=json.loads((http/"manifest.json").read_text(encoding="utf-8"))
    schedule=Path(schedule)
    hr=[json.loads(x) for x in (http/"attempts.jsonl").read_text(encoding="utf-8").splitlines()]
    release=new_run(ROOT/"results/processed","release")
    raw=[a["source_model_run"],*a["source_runs"],b["traffic_source"],b["initialization"]["before"]["source_run"],b["initialization"]["after"]["source_run"],c["matrix_source"],http.name]
    parent=json.loads((ROOT/"results/raw"/c["matrix_source"]/"manifest.json").read_text(encoding="utf-8"))
    raw += [item["run_key"] for item in parent["children"]]
    index={"status":"local_research_complete_with_stated_limits","created_at":datetime.now(timezone(timedelta(hours=8))).isoformat(),
           "protocol":"A1-v2","primary_analysis":primary.name,"supplement_analysis":supplement.name,"matrix_analysis":matrix.name,
           "raw_run_manifest_sha256":{name:sha256(ROOT/"results/raw"/name/"manifest.json") for name in raw},
           "analysis_summary_sha256":{p.name:sha256(p/"summary.json") for p in [primary,supplement,matrix]},
           "schedule_verification":{"path":schedule.as_posix(),"verification_sha256":sha256(schedule/"verification.json"),
                                    "automation_memory_sha256":sha256(schedule/"automation-memory.md")},
           "http_correctness":{"run":http.name,"attempted":len(hr),"successful":sum(r["status"]=="success" for r in hr),
                               "max_absolute_score_error":max(r["absolute_error"] for r in hr if r["status"]=="success"),
                               "server_has_secret_context":h["server_has_any_secret_context"]},
           "limitations":["synthetic events, not real network IDS validation","unknown historical dataset provenance/license",
                          "17/96 raw cubic scores outside [0,1]","single machine, short time window",
                          "HTTP identifiers are not authentication; no external deployment",
                          "native run memory verifies actual trigger and lock-skip; exact start, missed-run policy and GUI-closed operation not independently verified; desktop app must remain running"]}
    write_json(release/"evidence-index.json",index)
    q=a["classification_quality"]["with_user_id"]["test"];z=a["consistency"]
    rows="\n".join(f"| {i+1} | {r['modes']['plaintext']['e2e']['median']:.5f} | {r['modes']['ckks']['e2e']['median']:.3f} | {r['resources']['sampled_peak_rss_bytes']/2**20:.1f} |" for i,r in enumerate(a["latency_by_run"]))
    fieldrows="\n".join(f"| {r['rows']} | {r['encrypted_fields']} | {r['ciphertext_bytes']['mean']/2**20:.3f} | {r['ckks_e2e_ms']['median']:.3f} | {r['observed_pair_stream_rows_per_second']:.2f} |" for r in c["field_count"])
    ratio_rows="\n".join(f"| {r['ratio']:.0%} | {r['actual_sensitive_count']} / {r['attempted']} | {r['realized']['dispatch_rate_per_second']:.3f} | {r['realized']['mean_lateness_ms']:.3f} |" for r in c["sensitivity"])
    report=f'''# 實驗結果與原始證據清冊

更新：{index['created_at']}。所有表格由 `experiments.report` 從已分析JSON產生，禁止手填不存在數字。完整hash索引：`results/processed/{release.name}/evidence-index.json`。

## 分類品質（合成事件）

模型來源 `{a['source_model_run']}`，4000個合成sessions、200users；train2798／validation607／test595。scaler只fit train，30個test users與train/validation互斥。threshold0.5。

| 指標 | 主模型含User ID |
|---|---:|
| Test n | {q['n']} |
| Accuracy | {q['accuracy']:.6f} |
| Precision | {q['precision']:.6f} |
| Recall | {q['recall']:.6f} |
| F1 | {q['f1']:.6f} |
| FPR / FNR | {q['false_positive_rate']:.6f} / {q['false_negative_rate']:.6f} |
| ROC-AUC / AP | {q['roc_auc']:.6f} / {q['pr_auc_average_precision']:.6f} |
| CM（真實列0,1；預測欄0,1） | {q['confusion_matrix']} |

User-group bootstrap95% CI：Accuracy `{a['full_test_classification_ci95']['accuracy']}`、Recall `{a['full_test_classification_ci95']['recall']}`、F1 `{a['full_test_classification_ci95']['f1']}`。僅此合成機制及split。without-ID的test F1 `{a['classification_quality']['without_user_id']['test']['f1']:.6f}`，不能以一個split的小差異主張真實泛化優勢。

## 真實CKKS與配對效能

5個獨立process，每個相同96unique rows、2warmup pairs；steady960次attempt、warmup20次，共980次全部成功，無fallback。分類主表只取第一run：96配對、分歧{z['canonical_disagreements']}，near-threshold delta0.05僅{z['near_threshold']['n']}筆，分歧{z['near_threshold']['disagreements']}。重跑不增加分類n。

CKKS−精確sigmoid的RMSE `{z['rmse']:.9f}`，max absolute error `{z['absolute_error']['max']:.9f}`；CKKS−相同明文cubic範圍`[{z['ckks_minus_plain_cubic']['min']:.9g}, {z['ckks_minus_plain_cubic']['max']:.9g}]`。這顯示本次較大的分數差主要是激活近似，不能全稱作HE數值誤差。原始cubic score超出[0,1]有{z['canonical_out_of_range']}/96，未裁切，不能當機率。

| Process run | Plain E2E median ms | CKKS E2E median ms | Whole-run sampled RSS MiB |
|---|---:|---:|---:|
{rows}

以5個run的配對mean latency差做bootstrap95%CI：`{a['run_level_paired_mean_difference_ci95_ms']}` ms。冷context與key建立獨立，serialization diagnostic不在local E2E內，無網路；資源是整個run含初始化、diagnostics及寫檔，不是每route專屬資源。各run n96不報p95/p99。所有慢成功樣本保留。

## 控制矩陣（描述性）

| Test rows | 實際加密欄位 | Input cipher mean MiB | CKKS E2E median ms | Observed pair-stream rows/s |
|---:|---:|---:|---:|---:|
{fieldrows}

每條件1run。1/2fields是partial privacy成本消融，絕不能與full4宣稱相同隱私下加速。cipher size不含另列的zero cipher。pair-stream含明文及CKKS配對、診斷序列化與raw IO，不是純CKKS吞吐。**metadata erratum**：最初matrix的頂層scenario標籤錯沿用full，actual_path／encrypted_fields／encryption_contract正確；分析依實際欄位並明示partial，raw保留，未改數據或挑樣。未來run標籤已修正。

固定40個相同features/arrival sessions、steady target20/s：

| Sensitive ratio | 實際sensitive | Dispatch events/s | Mean lateness ms |
|---|---:|---:|---:|
{ratio_rows}

四情境×兩rates的另一個320-event replay亦全部成功，原始來源`{b['traffic_source']}`。結果不能稱封包、HTTP或企業攻擊吞吐；response保留backlog及writer對後續dispatch的影響，無queue物件所以不創造queue length。

## 有證據的優化與HTTP驗證

明文constructor到第一score：before5process median `{b['initialization']['before']['constructor_to_first_plain_ms']['median']:.5f}` ms；after5process median `{b['initialization']['after']['constructor_to_first_plain_ms']['median']:.5f}` ms，分數全部相同。只是延遲不必要的HE初始化，首次CKKS仍需原成本，未宣稱密文穩態加速。before/after未交錯，時間趨勢不能完全排除。

HTTP loopback smoke `{http.name}`：{len(hr)}attempts全部成功、2public contexts、server無secret context、未初始化本機private context，score最大差`{index['http_correctness']['max_absolute_score_error']:.9g}`。server只算encrypted logit，client算精確sigmoid，與local cubic分開。此8rows不是HTTP latency study。

## 來源

- Primary分析：`results/processed/{primary.name}/summary.json`。
- Replay／優化：`results/processed/{supplement.name}/summary.json`。
- Matrix分析：`results/processed/{matrix.name}/summary.json`。
- Raw：`results/raw/<run-id>/`，模型、完整first-attempt JSONL、checkpoint與manifest均保留於本機，不自動發布。
- 圖表：相對應 `results/figures/<analysis-id>/`，PNG220dpi與SVG。Dashboard為衍生入口，數據以raw與驗證過的JSON為準。
- 已知失敗：第一pilot bootstrap的relative-path bug、第一analysis同類path bug、初期舊測試缺本機model及fixture scope錯誤，均保留失敗紀錄，未混入成功formal。詳RESEARCH_LOG。
'''
    (ROOT/"docs/research/experiment-results.md").write_text(report,encoding="utf-8")
    performance='''# 效能分析與判斷邊界

所有數字與raw來源見experiment-results.md及release evidence index。

本機主結果中，CKKS加密及encrypted cubic是穩態主要成本，context生成是另外的冷成本。scalar packing每個數值一個cipher，四有效輸入約4.02MiB，另有原有zero cipher；欄位數成本矩陣顯示輸入byte size近線性，但不能以減少敏感欄位保護當相同隱私的優化。

明文穩態E2E約數十微秒，包含Python呼叫、scaler與計時器；與CKKS的差支持成本描述，不能與paper的整批秒數混比或宣稱已重現其速度倍數。E2E獨立計時、分段相加不強制相等；序列化診斷、檔案IO及初始化在指定邊界外。

初始LRModelServer明文建構即生成HE context，對純明文毫無必要。lazy context把這項成本留給首次CKKS請求並在之後重用。相同權重與輸入的5process前後比較、相同score及禁止明文生成HE的回歸測試，支持這個特定修正；它不是密文穩態優化，也不是完整服務冷啟動（排除Python import與model file IO）。

replay顯示當到達負載高於單consumer服務能力，dispatch lateness與response會增加；完整紀錄包含writer造成的等待，不隱藏背壓。在固定20/s時100%HE的actual dispatch約12.24/s，50%HE約19.65/s，0%HE約20/s。這只描述同一合成序列與此主機，不把低敏感比例的較小加密工作量稱同等隱私下的加速。

資源圖使用整run process CPU與10ms observed RSS peak，scope含cold setup、warmup、diagnostics、raw writing與sampler。不能從它反推出單次密文運算peak或不同route各自的CPU占用。主機背景負載未控制，短時段5run的CI不是跨日跨硬體保證。

HTTP曾因全域context互相覆寫而不可靠；新版使用有界app-local registry與明確public-key identifier，通過實際two-client loopback。但公開context含約179MB的Galois/relin材料，線性HTTP路徑不需全部key，仍是未進行正式前後比較的優化候選，不填造改善數字。本輪到此停止新增性能功能，將未解決的資料與部署限制交由後續有新證據時維護。
'''
    (ROOT/"docs/research/performance-analysis.md").write_text(performance,encoding="utf-8")
    return release


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ["primary","supplement","matrix","http","schedule"]:p.add_argument("--"+name,required=True)
    a=p.parse_args();print(build(a.primary,a.supplement,a.matrix,a.http,a.schedule))
