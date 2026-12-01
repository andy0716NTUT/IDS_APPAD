# 系統工作流與信任邊界

本次從 A0 已核對的呼叫關係接續，原團隊 Demo 保留。研究入口 `python -m experiments.model / experiments.benchmark / experiments.analyze` 與舊 `main.py` 的 UI、pipeline benchmark 明確分開。

## 實際架構

```mermaid
flowchart LR
    G[合成應用層 Session Generator] --> S[固定使用者分組 train / validation / test]
    S --> T[僅 train fit MinMaxScaler 與 LR]
    T --> J[可稽核 JSON 模型 / scaler / test keys]
    J --> B[配對 Benchmark]
    S --> B
    B --> P[相同四維向量 / 明文 sigmoid]
    B --> C[Client CKKS 加密]
    C --> E[密文 logit 與 cubic sigmoid]
    E --> D[Client 最後解密 / 原始分數 / 0.5 分類]
    P --> R[JSONL 逐次紀錄 + manifest + checkpoint]
    D --> R
    R --> A[雜湊驗證 / 分組統計 / 誤差分解]
    A --> V[PNG / SVG / 離線 HTML Dashboard]
```

CKKS context 在每個獨立研究 process 建立一次、供暖機與所有穩態樣本重用。預設參數未降低。TenSEAL 建立 context 時含預設金鑰，額外 Galois 與 relinearization 呼叫另記。研究不保存私鑰、context 或密文本體；僅保存參數及實際序列化大小。`ResourceSampler` 在記憶體抽樣，實際資料寫出在 sample E2E 外。

## 本機嚴格密文 sequence

```mermaid
sequenceDiagram
    participant B as Benchmark Client
    participant K as CKKS Encryptor
    participant M as LR Ciphertext Evaluator
    participant W as Raw Writer
    B->>K: 建立 context 與 keys（cold init，另計）
    loop 暖機與固定測試列，順序平衡
        B->>B: 同一 event → train-only scaler → 四特徵
        B->>K: encrypt_input（四特徵 + 原有 zero cipher）
        K-->>B: EncryptedInput
        B->>M: evaluate_encrypted
        M->>M: homomorphic weighted sum + cubic sigmoid
        alt 密文成功
            M-->>B: ciphertext score
            B->>K: client 最後解密
            K-->>B: raw score（不 clip / round）
            B->>B: finite check 與 threshold 0.5
        else 密文失敗
            M-->>B: exception
            B->>B: failure，無明文 fallback
        end
        B->>W: E2E 外 flush/fsync 該次 JSONL
        B->>W: 每對 checkpoint
    end
```

本機研究是單程序的成本對照，不能宣稱已實現隔離 server。另有回歸測試將輸入綁到 public-only context，在無私鑰時完成 encrypted evaluation，驗證 evaluator 操作不需要私鑰；只有 client secret 能解密結果。這證明計算路徑，並非證明整個 Demo 的安全部署。

## 路徑比較與資料流

| 工作流 | 實際入口／資料契約 | 信任邊界與量測限制 |
|---|---|---|
| 本機明文 | 舊 `LRModelServer.predict_proba_plain`；研究 `experiments.model.plain_score` | 研究使用同一 JSON 權重與 scaler，記憶體事件到分類；無網路。 |
| 本機 CKKS | `LogisticRegressionCKKS.encrypt_input/encrypted_logit/evaluate_encrypted` | 嚴格研究入口無 fallback；舊 `predict_proba` 仍有解密 logit 的 fallback、裁切與四位 rounding，不能混為同一實驗。 |
| HTTP | `RemoteLRModelServer → POST /context → /infer → ClientDecision` | Server 回 encrypted 線性 logit，client 算精確 sigmoid；與本機 encrypted cubic 語意不同。新版每app有公開context registry及明確identifier路由；拒絕私鑰，已測兩client loopback。identifier不是身份認證，TLS仍未實作。見http-context-v2.md。 |
| 自適應路由 | `AdaptiveRouter.process_event` + sensitivity / field policy / latency budget | 會依估計 RTT 選路；估計不當網路實測。敏感欄位不是 ground-truth anomaly。 |
| 批次 | 舊 `pipeline.appad_pipeline` 逐列處理 | 不能把整批時間直接當單筆。新 benchmark 明確 batch_size1；規模／batch矩陣另立配置。 |
| 模擬即時 | `WorkloadConfig`＋`experiments.traffic` | 已產生deterministic schedule並本機實際replay，記實際dispatch、lateness、service、response。單consumer、無封包、無queue物件或外部網路。 |

```mermaid
flowchart TB
    subgraph Client[本機 / Client 信任區]
      Raw[事件欄位與 ground truth sidecar] --> F[特徵提取 / scaler]
      Raw --> Policy[敏感度策略，不把 label 輸入模型]
      Policy --> F
      F --> Encrypt[加密數值欄位]
      Secret[私鑰僅 client] --> Decrypt[解密與分類]
    end
    Encrypt --> Eval[本機密文 evaluator 或 HTTP server 線性 evaluator]
    Eval --> Decrypt
    Raw --> Manifest[合成資料 manifest / split keys / hash]
    Decrypt --> Results[分數、耗時、狀態，不存 features / keys / ciphertext]
```

標籤只進測試 sidecar 與分類指標；敏感旗標只作實驗場景控制。訓練資料、驗證資料、測試資料與效能重播角色分開。本次合成產生器以一筆 session 為一個應用層測試事件，不聲稱還原封包、真實 IP 或使用者身份。
