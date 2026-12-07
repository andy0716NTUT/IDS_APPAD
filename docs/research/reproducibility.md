# 本機可重現 SOP

唯一排程與互斥先讀 `scheduling.md`。既有A0/A1與完整自主授權已存檔，不重新執行稽核或要求普通開發核准。

## 環境與入口

測量環境：Windows x86_64，專案私有CPython3.12.16／TenSEAL0.3.18，確切套件在 `experiments/requirements-research.lock.txt`。目前`.venv-research/Scripts/python.exe`可執行。Python3.14沒有TenSEAL，不能用未加密替代。安裝不修改全域Python、PATH、registry、防火牆或ExecutionPolicy。

若需重建，可用既有uv建立專案venv，再依鎖檔安裝；不要依賴`.tools`隨Git分發。工具下載來源為PyPI uv與uv managed CPython，版本在run manifest；套件含native wheels，需x86_64與相容CPython。權限或網路不足時如實標BLOCKED，勿改成模擬HE。

```powershell
.\.tools\uv\bin\uv.exe venv .venv-research --python .tools/python/cpython-3.12.16-windows-x86_64-none/python.exe --cache-dir .tools/uv-cache
.\.tools\uv\bin\uv.exe pip install --python .venv-research/Scripts/python.exe -r experiments/requirements-research.lock.txt --cache-dir .tools/uv-cache
.\.venv-research\Scripts\python.exe -m pytest tests -q
.\.venv-research\Scripts\python.exe -m experiments.run --help
```

重建研究時使用下列入口；命令中的新Run ID由程式輸出，每次另存、不覆蓋。若目的只是檢視已有證據，不重新量測。

```powershell
.\.venv-research\Scripts\python.exe -m experiments.run model --config experiments/configs/synthetic-model-v1.json
.\.venv-research\Scripts\python.exe -m experiments.run benchmark --model results/raw/<model-run>/with_user_id.json --config experiments/configs/pilot-v1.json
.\.venv-research\Scripts\python.exe -m experiments.run benchmark --model results/raw/<model-run>/with_user_id.json --config experiments/configs/formal-local-v1.json
.\.venv-research\Scripts\python.exe -m experiments.run traffic --model results/raw/<model-run>/with_user_id.json --config experiments/configs/traffic-v1.json
.\.venv-research\Scripts\python.exe -m experiments.run matrix --model results/raw/<model-run>/with_user_id.json
```

正式local config須以5個獨立循序CLI processes執行，不可把repeats=5假裝5個獨立process。benchmark會重建4000個合成sessions，依模型保存的test keys與seed43選樣；warmup與steady不同列。模型準備保存train／validation／test的固定成員、分組數與分布，模型scaler／weights為JSON、不載入來源不明joblib。

## 只從既有raw重建分析

`experiments.analyze`只接受complete且相同config、model與固定sample keys的正式runs；驗證artifact SHA256與attempt唯一性。給5個primary run路徑，第一個是唯一分類主run。pilot、partial encryption、traffic與HTTP不混入。

```powershell
.\.venv-research\Scripts\python.exe -m experiments.run analyze --model-run results/raw/<model-run> --runs results/raw/<formal-run-1> results/raw/<formal-run-2> results/raw/<formal-run-3> results/raw/<formal-run-4> results/raw/<formal-run-5>
.\.venv-research\Scripts\python.exe -m experiments.run supplement --traffic results/raw/<traffic-run> --before results/raw/<init-before-run> --after results/raw/<init-after-run>
```

每次analysis建立新的processed／figures ID，summary／analysis-manifest可追到raw manifest與圖表hash。Dashboard指向最近一次重建，既有分析與圖表保留。PNG220dpi與SVG可直接用於報告。`dashboard/index.html`可離線開啟，圖與連結都相對於repo；如以HTTP預覽，僅127.0.0.1，結束關閉自有server。

發布清冊與完整性驗證另使用 `report`／`verify`；精確輸入路徑見research_state.json及各命令`--help`。`report`需要primary、supplement、matrix、http、schedule五個已保存來源；`verify --index .../evidence-index.json`驗證原始manifest、artifact hashes、逐列有限分數／timer boundaries、分析與圖表，以及Dashboard本機連結。它不重新執行量測，也不取代瀏覽器版面驗收。

## 其他驗證

`http-smoke`只用loopback和新JSON模型，兩client、8rows、公開context路由，結束自動關閉WSGI socket；需scope-specific本機socket權限，不執行對外測試。初始化before/after比較須使用不同server實作版本，先保存before，再修改與保存after；不能在新版本重跑before卻宣稱舊實作。具體版本、raw ID與source SHA見結果清冊。

## 保存與驗證

`results/raw/`、`.tools/`、`.venv-research/`與研究鎖皆忽略Git；本機原始證據保留，不刪歷史。提交processed摘要與圖表，不提交keys/context/ciphertexts、實際個資或未確認授權資料集。失敗／中斷run不改寫成complete，修復新建Run ID。每次執行更新PROGRESS與RESEARCH_LOG，必要時用受控本機證據包保存可分享的合成raw及source；不自動推送遠端。

## 2026-12-07 已授權發布的閾值研究

本次使用者明確授權正常push研究分支。新`results/threshold-sweep/`只含自有合成資料與小型研究證據，沒有解除舊`results/raw/`的ignore。完整19點及source score exports均隨Git保存，不需舊隱藏raw資料夾就能重建指標及核對41078個decision：

```powershell
python -m experiments.run threshold-readout --run results/threshold-sweep/threshold-sweep-v1-20261207T034520Z-17eff5c0 --junit results/threshold-sweep-analysis/threshold-readout-20261207T035357Z-86195a80/test-results.xml
```

此命令驗證所有study artifact hashes，從公開score exports重算兩split的19點及5個paired runs，再核對逐列decision和全部混淆矩陣，另建新的衍生readout。test曲線事後最高0.38與validation-selected0.32分開保存，不改寫舊選擇。完整93passed XML是既有測試證據，這條重建命令不冒稱重新執行pytest。較早衍生報告的連結修正前snapshot留在本機`results/private/threshold-readouts/`，數值與原始study未刪改。

### 99點擴展

使用`--config experiments/configs/threshold-sweep-full-v2.json`啟動完整99點sweep。對GitHub已保存證據可直接重建，不需本機ignored原raw：

```powershell
python -m experiments.run threshold-readout --run results/threshold-sweep/threshold-sweep-v2-20261207T052115Z-c048061b --junit results/threshold-sweep-analysis/threshold-readout-20261207T052243Z-c56253e3/test-results.xml
```

此輪為95passed的測試證據，214038個decision，完整99點及NA precision皆保留。重建命令不重跑HE、訓練或pytest，也不覆寫19點歷史run。
