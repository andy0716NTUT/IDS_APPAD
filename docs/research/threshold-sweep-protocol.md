# 閾值掃描 v1：2026-12-07（量測前凍結）

本次使用者授權將閾值從0.50下降至0.32，量測Precision／Recall、找出最佳結果、保存並推送GitHub。此授權取代舊文件「未授權發布」對本次研究分支成果的限制；不force push、不merge main、不發布服務。

- 固定既有with_user_id主模型、scaler、4000筆合成session、原user-disjoint切分與seed。不重新訓練、不改樣本或CKKS參數，不覆蓋0.5歷史結果。
- 候選閾值0.50到0.32（含兩端），步長0.01，19點。判斷為finite raw score >= threshold，不四捨五入或clip。metrics舊API預設仍0.5。
- 「最佳」預先定義為**驗證集F1最高**；精確同分時取Precision較高，再取較高閾值。只用validation的607rows選擇，選完保存selection.json，之後才彙整test的595rows。沒有給漏報／誤報成本，因此不假裝同時最大化Precision與Recall。
- 保存兩集合全部19點Precision／Recall／F1／Accuracy／FPR／FNR／混淆矩陣及ROC-AUC／AP（後兩者不隨閾值變動），亦保存逐列分數、每點decision與source/model/config hashes。顯示0.5、0.32與selected的完整對照。若最佳落在邊界，僅稱本範圍內最佳，不宣稱全域最佳。
- 原test在前期研究已用過，本次是既有holdout的探索性再評估；validation選擇可避免直接以test表挑選，但不能把重用test稱作全新未見確認集。此模型／資料為合成事件，結論不外推真實企業流量。
- 既有真CKKS的5個run，按原first-attempt steady配對與原模型hash驗證後重評19閾值。第一run的96unique rows作主分類／一致性表，其餘4run只報穩定性，不增加獨立分類n。無新加密量測，不能宣稱本次測量新latency，也不能將精確sigmoid選出的threshold稱CKKS的最優threshold。超[0,1]score照原值保留。
- 推送範圍：本次程式、配置、測試、完整掃描表、synthetic逐列score/decision、模型JSON、來源manifest與雜湊、圖表與研究文件。新run放在Git追蹤的results/threshold-sweep，既有results/raw不解除ignore；不推送keys、contexts、密文本體、venv、舊未知授權CSV或大型暫存包。
- 所有新run採不可覆寫ID。以人工可核對的混淆矩陣與測試檢查邊界／同分選擇／無test選擇；失敗紀錄保留，新run重試。發布前檢查Git diff與追蹤內容，正常push到現有codex研究分支並核對remote SHA。
