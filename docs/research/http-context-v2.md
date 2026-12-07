# HTTP context 路由修正與驗證

2026-12-01。原 `server_module.server_app` 的單一全域 `_ckks_context` 會被其他client覆蓋。新實作每個Flask app有自己的狀態、最多4個公開context，並以公開加密金鑰與參數（不含可能重新序列化的Galois/relin bytes）的SHA256做canonical identifier。相同金鑰重複匯出不誤認不同client；不同金鑰分開。raw upload digest aliases最多32個，body上限256MiB。這是本機研究的有界設定，不代表對外服務已完整防DoS。

`POST /context` 回傳 `context_id`，拒絕含secret key的context。新 `RemoteLRModelServer` 只上傳一次並在後續`/infer`加`X-APPAD-Context`；明文請求不需要context。僅存在一個context時保留舊client不帶header的行為；存在多個context時不猜測、不覆寫，缺失／未知identifier回400，容量滿回429。`create_app(isolated=True)`可建獨立app，原exported app與單client入口保持相容。HTTP server使用外部提供的密文作線性運算，lazy model不產生本機私鑰。

## 已取得證據

- 完整pytest81passed，含兩client交錯請求各自解密正確、無私鑰context、獨立app無共享context、未知／缺失identifier拒絕、private context拒絕、有界容量及舊單client路徑。
- `results/raw/http-loopback-smoke-20261130T155708Z-8deb2df4`：實際WSGI loopback socket＋requests，兩client先註冊context再交錯8筆，8success、無fallback，最大與同JSON模型明文score差`6.410844432536145e-7`。server public_context_count2、server_has_any_secret_context=false、server_initialized_local_private_context=false。
- HTTP activation是client精確sigmoid，server只算encrypted logit；不可合併至本機encrypted cubic正式對照。8筆是正確性smoke，不是正式HTTP效能研究，無p95或CI。
- 新remote metrics保存CKKS/base64 wire serialization、`requests.post`到完整response的往返（含JSON encoding、網路與server）、response反序列化，以及實際request/response body byte長度。不可把往返時間稱為純傳輸。初次context export/upload另存cold階段。本機測試需scope-specific socket權限，未放寬防火牆或sandbox預設。

## 仍未解決的部署問題

context ID是路由識別碼，不是使用者認證、授權或密文持有金鑰的密碼學證明。相同CKKS參數的其他key ciphertext未必能被server可靠識別；caller仍須帶正確identifier。未加入TLS、外部身份服務、跨process registry、expiry或企業部署。僅loopback授權；不對外部署或宣稱完整系統安全。正式版本已移除 `deploy_server/` 歷史副本，改由 `deployment/Dockerfile` 從正式模組建置；本段的原始 HTTP 量測仍指當時版本，容器驗證另列於 release validation。原始Galois/relin公開context約179MB，HTTP線性路徑無需其中全部key；這是已知後續優化方向，未將未測的改善當結果。
