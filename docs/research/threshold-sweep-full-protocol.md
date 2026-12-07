# 全範圍閾值掃描 v2：2026-12-07（執行前定義）

使用者要求將先前19點研究擴展為0.01至0.99。固定原with_user_id模型、scaler、user-disjoint split及所有原始分數，不重新訓練；保持前一輪驗證集max-F1規則與同分Precision較高、再threshold較高的排序。每0.01一點，升序共99點，raw score >= threshold，不clip或round。新config、獨立run及報告保存；19點舊成果完全保留。

validation607rows供選擇，test595rows只評估。test曲線的事後最高F1另標記，不改寫validation結果。test已在前期多次使用，這是探索性重評，不能稱全新確認集；全範圍最佳也只限這99個離散點與此資料。

重用原5個真CKKS run相同96test rows，完整重評所有threshold；第一run為主表，另4run為穩定性檢查，不增加獨立分類n，不量新加密或延遲。原始cubic超界值保留，同一threshold不保證兩路同語意。

本範圍可能出現零預測陽性：Precision分母為零時保存null／CSV空值／報告NA，不能填0或移除threshold；Recall及F1仍依原混淆矩陣定義。圖中的未定義Precision斷線顯示，完整99點都保留。

保存99點×2split的完整指標、5run×99點的paired結果、原始模型／score／來源manifest、所有逐threshold決策、PNG／SVG、selection、config與hash、測試與獨立重建證據。沿用使用者已授權的GitHub研究分支發布方式，正常push，不force／merge main；不推keys、contexts、ciphertexts、venv或未知授權舊CSV。原模型default0.5不覆寫。
