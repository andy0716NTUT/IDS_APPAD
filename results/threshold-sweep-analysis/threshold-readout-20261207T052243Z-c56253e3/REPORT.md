# 閾值掃描結果：0.01至0.99（99點）

來源run：`threshold-sweep-v2-20261207T052115Z-c048061b`。本報告是完成掃描後的衍生解讀，不覆寫原run或改動validation選擇。完整198列（兩集合×99閾值）指標表、214038筆逐閾值決策與所有輸入都保存在來源run。

**本測試表中，Precision／Recall以F1平衡的最高值是閾值0.38。** 這是觀察完test曲線後的描述性最高值，不能把同份test的結果當無偏泛化驗證。

**量測前固定的validation選擇則是0.28。** 它的selection.json在彙整test前已寫出，仍完整保留。兩者不同正是切分不確定性的證據，不能事後改宣稱validation選出test最好的點。原模型／系統default0.5未覆寫；候選設定檔標明score語意與用途。

## 595筆合成test sessions對照

| Threshold | Precision | Recall | F1 | Accuracy | CM [[TN,FP],[FN,TP]] |
|---|---:|---:|---:|---:|---|
| 0.50 | 72.37% | 50.46% | 0.594595 | 87.39% | [[465, 21], [54, 55]] |
| 0.38 | 65.71% | 63.30% | 0.644860 | 87.23% | [[450, 36], [40, 69]] |
| 0.32 | 59.50% | 66.06% | 0.626087 | 85.55% | [[437, 49], [37, 72]] |
| 0.28 | 56.93% | 71.56% | 0.634146 | 84.87% | [[427, 59], [31, 78]] |

表列原基線、前輪0.38／0.32與本輪test事後最高F1／validation選擇，相同threshold只列一次。採每步0.01，不重新訓練模型，不改資料或scaler。提高Recall伴隨更多FP／較低Precision，不能稱所有指標同時改善；真實部署成本未定義。分母為零的Precision在JSON為null、CSV空值、報告NA，99點均保留。

## 96筆相同配對的CKKS補充

| Threshold | Plain Precision / Recall | CKKS Precision / Recall | 分類分歧 |
|---|---:|---:|---:|
| 0.50 | 54.55% / 31.58% | 54.55% / 31.58% | 0 / 96 |
| 0.38 | 50.00% / 52.63% | 45.45% / 52.63% | 2 / 96 |
| 0.32 | 45.45% / 52.63% | 45.83% / 57.89% | 2 / 96 |
| 0.28 | 45.83% / 57.89% | 41.94% / 68.42% | 7 / 96 |

這裡重用既有真CKKS分數，不是新加密或延遲實驗。5個run對同96rows的完整99點皆保存，不加成480個獨立樣本。CKKS是raw cubic，明文為精確sigmoid；不能直接保證同threshold有同語意或稱同樣最優。超界值未clip。

## 驗證與保存

完整套件 **95 passed**。已核對來源run全部artifact hashes，從公開source score exports重算全部明文與CKKS指標表，再從CSV逐列score重建118998筆明文decision、95040筆配對decision，與所有198組明文及990組paired metrics的CM相符。重建曲線不依賴Git-ignored舊raw資料夾或重新訓練。精確數值、原始分數、模型JSON、config、source manifest、selection、兩組PNG／SVG、逐點CSV均保存。

- [完整掃描報告](../../../results/threshold-sweep/threshold-sweep-v2-20261207T052115Z-c048061b/README.md)
- [完整測試集99點CSV](../../../results/threshold-sweep/threshold-sweep-v2-20261207T052115Z-c048061b/plaintext-test.csv)
- [完整驗證集99點CSV](../../../results/threshold-sweep/threshold-sweep-v2-20261207T052115Z-c048061b/plaintext-validation.csv)
- [來源manifest](../../../results/threshold-sweep/threshold-sweep-v2-20261207T052115Z-c048061b/manifest.json)
- [本次衍生解讀與獨立核對](../../../results/threshold-sweep-analysis/threshold-readout-20261207T052243Z-c56253e3/readout.json)
- [候選閾值設定](../../../results/threshold-sweep-analysis/threshold-readout-20261207T052243Z-c56253e3/research-threshold-candidates.json)
- [預定方法](../../../docs/research/threshold-sweep-full-protocol.md)

資料為自有合成應用sessions，test也已用於前期報告，此為探索性再評估，不代表真實企業IDS精度。既有0.5研究報告與模型保留，未用門檻調整改寫過去結果。
