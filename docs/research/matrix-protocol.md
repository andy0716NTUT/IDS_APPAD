# 小規模擴展性矩陣 v1

在前述 formal-local-v1 與 replay 原始結果已保存後，另行預定以下 bounded follow-up，程式 `experiments.matrix` 先寫出全部配置才循序執行，不依結果選有利條件。

1. 事件數8／32 × 實際加密模型欄位數1／2／4：6個獨立process，每條件1run、2warmup、相同seed43與同一held-out清單前綴。1／2欄位按既定feature順序選，是成本消融，不代表敏感性classifier，也不是完整四特徵隱私，禁止與full4主結果合併。權重、scaler與安全參數相同，記錄未加密的線性貢獻，不宣稱機密性相同。
2. steady target20/s × 敏感session比例0／0.5／1：3個獨立process，每個40個相同feature／label／arrival事件，只獨立打散的敏感旗標不同。sensitive時全四特徵CKKS，否則明文。先生成、不將生成成本放入service；response保留dispatcher的等待與寫檔影響。

這是pilot支持的機內受控擴展性描述；每條件只有1run，無跨run CI或尾端百分位，不能外推高併發或封包吞吐。批次是序列單筆服務，未實作packed SIMD batch，不創造不具實際工作流的batch size數字。將總完成量除以完整觀察窗口（含記錄）與推論計時內service rate分開命名。先以小規模界定飽和與資料量成本，不執行主機壓力極限測試。
