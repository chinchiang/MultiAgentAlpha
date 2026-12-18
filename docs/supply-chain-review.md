# 供應鏈例外與部署驗證

在 CPython 3.11、Linux x86_64 重建 Semgrep 1.190.0 和 CyberSecEval 的鎖定檔。
模型評測保留既有鎖定版本，僅更新 LangGraph SDK、LangSmith 及兩者改用的 meteorjson。
以 pip 的套件中繼資料核對相依關係，用 require-hashes 下載這三個套件。未重新建置整套 GPU 環境。
新套件與舊套件同為 3.13.0，仍應追蹤上游安全公告。掃描無警示無法證明程式碼已修補。

執行下列檢查，確認 OSV 與 Trivy 的例外編號、路徑和期限一致。

    python scripts/check_local.py --only osv
    python scripts/ignore_expiry.py
    python scripts/ignore_expiry.py --require-approval

Semgrep 有 6 筆例外，CyberSecEval 有 8 筆，期限均為 2027-03-31。到期當天即攔阻。
各筆理由記在 tools/osv-*.toml。負責人須檢視上游修補版、實際呼叫路徑和隔離措施，
在 tools/exception-owners.toml 的 approval 填入可追溯的核准紀錄，sha256 填入指令列出的摘要。
摘要按順序涵蓋 OSV 設定原始位元組、單一零位元組和對應鎖定檔原始位元組。
這項比對無法驗證簽核人身分，應保護核准紀錄和分支權限。

在受信任的部署主機，以唯讀目錄提供權重。部署系統獨立匯出的 JSON 須有 name、endpoint、
model、version、bom_sha256 五欄，分別對應模型設定名稱、服務網址、模型識別碼、元件版本和清單檔 SHA-256。
以已核准的來源、授權、權重及簽章完成清單後執行下列檢查。

    python scripts/ml_bom.py deploy-check --config config/mara.yaml --name glm-reviewer \
        --inventory inventory.json --weights /srv/models/glm

檢查只讀取本機證據。另須由平台人員確認線上端點確實使用這批權重。
