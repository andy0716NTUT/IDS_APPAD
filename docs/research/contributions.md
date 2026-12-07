# 團隊成果與本次後續改善

| 來源 | 範圍 | 歸屬／如何呈現 |
|---|---|---|
| 原專題main `dc0d11b`及其歷史 | 敏感度classifier、欄位保護、自適應router、LR、TenSEAL CKKS封裝、pipeline、HTTP／Web Demo與前端 | 原團隊成果，不宣稱本次獨立創作或重新發明同態加密。具體團隊成員分工依原團隊紀錄補充，未知不編造。 |
| 前期研究checkpoint `5553048` | IDS_APPAD_RESEARCH_PLAN、A0方法稽核、A1 v1 protocol | 既有研究文件，本次接續與保留，不重做或算成新增成果。 |
| 本次本機分支 `codex/research-2026-11-30`，`19ce64c`起 | strict可分段CKKS入口、raw/manifest/checkpoint、可重現合成sessions、user-disjoint split、ID ablation、統計圖表、研究Dashboard、明文lazy context、HTTP public-context registry及回歸測試 | 後續研究與工程改善。重點是可信度、測量與可解釋的限制，不以新增行數或測試數當研究結論。使用AI協作開發，研究所提交時如有使用揭露規範，應依該規範如實說明。 |
| 外部函式庫與參考文獻 | TenSEAL／SEAL、scikit-learn、numpy、matplotlib、既有15.pdf／2025_mobisec.pdf | 軟體與研究基礎來源。paper所稱86%／8.6倍不是本次重現，不列為個人／團隊新實驗成果。 |

可主張的後續能力：以實際呼叫鏈釐清測量語意、設計配對與失敗紀錄、隔離train/test使用者與scaler fit、以公開context驗證密文計算、區分近似與加密誤差、保留不利結果與版本、以同條件前後量測支援工程決策。不能主張已證明真實企業流量準確率、完整系統安全、對原文獻速度優勢的重現，或把AI產生的程式與自身理解混為一談。
