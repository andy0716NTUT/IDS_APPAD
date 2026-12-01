# 初始化優化對照 v1（執行修改前定義）

A0 指出初始化不能混入穩態；pilot顯示 CKKS constructor約1.24s，而明文單次 E2E 約0.06ms。程式 `LRModelServer.__init__/from_weights` 即使只做明文也無條件建立 `LogisticRegressionCKKS()`，隨即生成 CKKS context、Galois 與 relin keys。這是不必要的明文初始化成本，有直接程式及量測證據。

改善：LRModelServer 延遲建立 ckks_model，首次明確請求 CKKS 才建 context，之後重用。明文 infer 與 `predict_proba_plain` 不需要 context；這不改 HE 參數、不改權重／特徵／閾值，不向 HE 請求提供明文替代路徑。保留公開 ckks_model getter及setter相容原呼叫。首次 CKKS會承擔原來constructor成本，因此必須揭露成本位移，不能宣稱密文穩態加速。

`experiments.initialization_probe` 在修改前後各5個獨立process，以相同明確權重、bias、合成事件、Python與套件，從已完成import後計量 `from_weights` 到第一個明文分數；constructor與首次plain inference分段。沒有使用者資料或既有joblib依賴。每process保存RSS before/after（非peak）、分數及有無建立context，source SHA256與commit另存。比較順序before5再after5，時間趨勢無法排除，解讀為這條建構路徑的移除成本，不外推一般服務吞吐。5個process bootstrap CI 只作機內描述，分數須相同，HE相容性另由回歸測試驗證。
