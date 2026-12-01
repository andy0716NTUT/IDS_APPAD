# 研究限制與適用範圍

本次研究是受控合成應用事件上的系統與量測證據，不是已驗證實際企業入侵偵測能力。以下限制隨圖表及書審摘要一起提供。

## 資料、模型與分類

1. 歷史CSV生成版本／授權仍UNKNOWN，原部署模型缺訓練manifest，不能把它當已證明獨立測試的模型。本次保留它們，只新增可稽核合成資料／JSON模型。替代資料能驗證方法及計算路徑，不能補足真實攻擊外部效度。原資料正式外部驗證標記BLOCKED，無權虛構授權或真實ground truth。
2. 新生成器ground truth選擇重疊feature分布。分類器學得已知生成機制，合成user profile、行為分布和缺少長期session依存限制泛化。user split只支持此200個合成users的30個未見test users，不支持跨組織／跨時間結論。沒有把標籤欄或敏感旗標直接送入模型。
3. 主模型595個test sessions的Accuracy約87.4%，但Recall約50.5%、FNR約49.5%，不能只強調Accuracy。刪User ID的F1略高約0.0076，單一生成seed與split不足以證明真實泛化改善；未按test表現改閾值或選模型。
4. CKKS formal對照只取96個固定隨機test rows，另4個run只是相同rows的重複量測。不能把480次score當480個獨立分類樣本。threshold附近只有5rows，0分歧不代表對所有near-threshold輸入有可靠保證。
5. 密文cubic原始score有17/96超出[0,1]。不裁切後再宣稱機率校準；分類在此子集一致不等於分數一致或有效機率。相對精確sigmoid的誤差主要來自激活函數近似，CKKS arithmetic與同明文cubic的差另列。多項式在大logit範圍可能非單調，未證明全域分類一致性。

## 效能、統計與工作負載

6. 5個formal processes在同一主機短時段循序執行，背景系統負載未控制。run-level bootstrap CI僅描述這批機內變異，不能代表跨天、跨CPU、或真實網路。樣本量門檻前定，單run n96不報p95／p99。
7. Python contextmanager、計時與sampler有開銷，尤其明文微秒級的結果包含Python呼叫與前處理；不聲稱裸LR kernel速度。資源peak是10ms observed RSS，不是精確瞬間峰值，也非route單獨資源量；CPU scope是整個run含初始化與記錄。
8. 本機serialization是E2E外診斷，沒有網路；實際ciphertext大小只計四個有效輸入，輔助zero另列。未建立packed SIMD batch，逐筆count擴展不是批次吞吐或併發能力。field1/2消融的隱私覆蓋少於full4，不能比較成相同隱私要求下的加速。

   Matrix的pair-stream rows/s窗口是第一個E2E開始到最後一個E2E結束，包含中間diagnostics／writes，但不含最後一筆結束後的serialization／write，不能稱完整batch持久化throughput；短count尤其受邊界影響。真正到達重播的dispatch／completion rate另有完整定義，不用此窗口外推線上容量。
9. replay是單consumer對預定到達時間的本機特徵事件服務。同步fsync不在單次service內，但會延遲後續dispatch，可能增加backlog；完整response保留此成本。有限Poisson／periodic／burst排程速率可偏離名目rate。40events/condition只作負載行為描述，沒有外部封包或攻擊發送。
10. 明文初始化改善移除了明文用不到的HE建立，但將原成本留到首次CKKS，未聲稱CKKS穩態加速。before5再after5不是交錯A/B，仍可能有時間趨勢；程式路徑移除與相同分數提供直接機制證據。

## 隱私與部署

11. HE只保護指定數值的計算，不能自動保障整體系統安全。local benchmark與HTTP WSGI smoke都在同一台機器；public-only evaluator測試證明可無私鑰計算，並非遠端隔離部署證明。性能與安全主張分開。
12. 新HTTP registry修正跨client context覆蓋、拒絕secret key且限制容量，但identifier不是認證；未提供TLS、token授權、跨process路由或企業防DoS。舊deploy_server副本需另外驗證，不能直接對外部署。8筆loopback只為軟體正確性，不是正式HTTP latency研究。
13. 原legacy Demo仍保留fallback／rounding／clipping行為；主研究走strict API並保存失敗，不將legacy結果混入。原traffic_benchmark兩路明文的缺陷仍以歷史路徑保留，README明確導向新工具，舊數據不能重新標成CKKS。

## 自動化與維護

14. 官方本機五小時排程已建立與readback驗證，並已觀察首輪automation memory於12/01台北04:32寫回，明確記載嘗試hold後SKIPPED_ACTIVE_RESEARCH，沒有研究修改。但需要主機與desktop app執行；精確啟動時間、無鎖時完整自動研究、關機／休眠與missed-run策略尚未獨立驗收。研究鎖已跨process測過互斥／程序結束釋放；它依所有入口遵守契約，不是阻止人工繞過的權限邊界。
15. 不認為每五小時模型額度必然恢復。每pair checkpoint和flush/fsync降低遺失風險，模型額度突然中斷時仍可能只留下running manifest；不得當complete使用。已完成有證據的工作不重做，未能授權或外部驗證的項目維持BLOCKED，完成本機研究後轉維護。
