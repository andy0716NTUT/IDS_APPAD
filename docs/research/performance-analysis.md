# 效能分析與判斷邊界

所有數字與raw來源見experiment-results.md及release evidence index。

本機主結果中，CKKS加密及encrypted cubic是穩態主要成本，context生成是另外的冷成本。scalar packing每個數值一個cipher，四有效輸入約4.02MiB，另有原有zero cipher；欄位數成本矩陣顯示輸入byte size近線性，但不能以減少敏感欄位保護當相同隱私的優化。

明文穩態E2E約數十微秒，包含Python呼叫、scaler與計時器；與CKKS的差支持成本描述，不能與paper的整批秒數混比或宣稱已重現其速度倍數。E2E獨立計時、分段相加不強制相等；序列化診斷、檔案IO及初始化在指定邊界外。

初始LRModelServer明文建構即生成HE context，對純明文毫無必要。lazy context把這項成本留給首次CKKS請求並在之後重用。相同權重與輸入的5process前後比較、相同score及禁止明文生成HE的回歸測試，支持這個特定修正；它不是密文穩態優化，也不是完整服務冷啟動（排除Python import與model file IO）。

replay顯示當到達負載高於單consumer服務能力，dispatch lateness與response會增加；完整紀錄包含writer造成的等待，不隱藏背壓。在固定20/s時100%HE的actual dispatch約12.24/s，50%HE約19.65/s，0%HE約20/s。這只描述同一合成序列與此主機，不把低敏感比例的較小加密工作量稱同等隱私下的加速。

資源圖使用整run process CPU與10ms observed RSS peak，scope含cold setup、warmup、diagnostics、raw writing與sampler。不能從它反推出單次密文運算peak或不同route各自的CPU占用。主機背景負載未控制，短時段5run的CI不是跨日跨硬體保證。

HTTP曾因全域context互相覆寫而不可靠；新版使用有界app-local registry與明確public-key identifier，通過實際two-client loopback。但公開context含約179MB的Galois/relin材料，線性HTTP路徑不需全部key，仍是未進行正式前後比較的優化候選，不填造改善數字。本輪到此停止新增性能功能，將未解決的資料與部署限制交由後續有新證據時維護。
