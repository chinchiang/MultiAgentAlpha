# 治理與發布操作

以 `python scripts/governance_check.py --profile research` 執行個人離線研究檢查。
三種設定都列出全部證據，必查項目缺漏、失敗或待人工確認時回傳 1。加上 `--json` 可讀取每項的 `required`。
未指定設定時沿用原有檢查，任何 FAIL 都回傳 1。

| 設定 | 必須通過 | 適用範圍 |
|---|---|---|
| research | G-2、G-3 | 個人使用模擬資料，檢查偏誤及資料處理 |
| open-source | 另加 G-5、G-6 | 開源專案另查工具安裝證據與工作流程 |
| enterprise | G-1 至 G-13 | 企業發布前盤點，G-14 仍列為提醒 |

這些設定只控制盤點結束碼。研究與開源設定不授權使用機密資料或正式發布。
正式發布一律執行 `review_gate.py production`，另查獨立核准、模型與實際審查結果。

## 正式發布門檻

`.github/workflows/production.yml` 合併至預設分支後才能手動執行。啟用前由管理員完成以下設定。

1. 保護 main，要求必要測試通過。為 production 環境限定 main 並要求獨立覆核，禁止自行核准。
2. 建立專用的單次 Linux 執行器群組 mara-production，僅允許本儲存庫的 production.yml@refs/heads/main 使用。
   禁止一般工作流程或外部提案共用。若平台不支援這些限制，請維持停用。
3. 在 /opt/mara 備妥獨立核准的審查程式、python 執行檔、工具與資料庫、正式設定及必要證據。
   使用隔離的工作負載身分提供模型存取權，將[核准登錄檔](phase3-review.md)唯讀掛載至 /etc/mara/approvals.toml。
   執行器須能查詢 PyPI。目標只作為受審資料，禁止從目標載入審查工具。
4. 平台須提供 /opt/mara/promote，依序接收完整提交雜湊與審查輸出目錄。它必須確認仍是核准的 main 版本、
   核對建置來源證明與產出物摘要、驗證每個自管模型的部署清單與權重，再保存證據並發布指定版本。
   任一步失敗須回傳非零。不得以最新版本標籤找產出物，亦不得將機密報告寫入公開紀錄。

流程依序查驗可信工具清單、企業治理與實際審查，只有全部成功才呼叫部署介面。執行器和部署介面由平台提供。
僅可採認該提交成功執行的 release 工作，略過、取消或逾時都不得發布。

## 跨平台相容性檢查

`compatibility.yml` 於 work、main 推送、合併請求或手動觸發時，在 Ubuntu 24.04 x64、Windows 2025 x64
與 macOS 15 arm64 使用 Python 3.12。測試涵蓋命令列、中文路徑下的報告更新、檔案鎖、評分、裁決與 SARIF 格式。
須分別查閱三個工作結果。此矩陣未驗證各平台的外部掃描工具，完整回歸仍在 Linux 執行。

更新 `tools/compat-requirements.txt` 時，沿用 `tools/dev-requirements-py312.txt` 的版本，另固定 Windows
所需的 colorama。每個平台以 `python -m pip download --only-binary=:all: --no-deps -r pins.txt -d wheels`
取得安裝檔。pins.txt 每行只放套件名稱、雙等號與版本。將同一套件的三平台 SHA-256 去重後一併列入鎖定檔。
重新產生清單並核對 PyPI，再以三平台測試確認相依套件完整。

    python scripts/supply_bom.py --verify-index --out sbom/tools.cdx.json
    python scripts/check_local.py --only osv

## 部署與回復

在專用 Linux 映像檔建置時，將核准版本的 `scripts/promote.sh` 安裝為 /opt/mara/promote（唯讀、可執行）。
需要 Bash 與 GNU timeout。平台團隊實作唯讀執行檔 /usr/local/libexec/mara-platform，權限限於核准的服務。
以下介面皆以結束碼 0 表示成功。每次呼叫限時 300 秒，逾時視為失敗。只有前兩項可在標準輸出寫入識別碼。
識別碼是不可變部署清單的 SHA-256，含程式提交、產出物摘要、設定、模型路由及權重版本。

| 平台呼叫 | 必要行為 |
|---|---|
| current | 核對現行健康版本可安全回復，輸出其識別碼。首次部署無基準時停止，先由平台建立核准的安全基準 |
| prepare 提交 報告目錄 舊版 | 完成上節第 4 點的所有驗證，保存證據，隔離建置候選環境，輸出新版識別碼，尚不接收正式流量 |
| probe 新版 | 以無機密測資查驗服務、模型路由、報告完整性及應攔阻案例，禁止寫入正式工單 |
| activate 舊版 新版 | 只有現行版本仍為指定舊版且核准有效才原子切換，啟動獨立健康監控 |
| health 版本 | 核對實際版本與模型端點、錯誤率、延遲、審查結果及工單同步均符合核准的服務水準 |
| restore 新版 舊版 | 僅從指定新版切回仍受信任的舊版。若已是舊版則核對後成功，遇第三版本拒絕覆寫 |
| hold 新版 舊版 | 隔離這次受影響的服務、停止自動放行並通知值班人員，保留待處理工單 |

準備階段失敗不切換。切換或健康檢查失敗時，控制程式會回復並再驗證。回復成功仍以 1 回報發布失敗。
結束碼 2 代表已要求並成功隔離，3 代表隔離失敗，值班人員須立刻在平台端阻斷流量並啟動事件處理。
工作遭強制終止時無法保證執行回復，平台必須有獨立監控與失聯保護，逾時未確認即隔離。
部署期間禁止不可逆資料遷移。舊版無法安全讀取現況時保持隔離，不回寫過期工單或覆蓋稽核紀錄。

發布後若發現異常，先凍結後續發布，從獨立紀錄取得當次新舊識別碼，由兩人確認舊版仍獲核准。
在受控主機依上表執行 restore、health，失敗即 hold。記錄執行人、時間、兩版摘要、回復原因與服務恢復時間。
解除隔離前由值班與資安人員共同核對報告、工單及模型清單，再以新的正式流程重新發布。

## 模型切換

1. 記錄故障起點、受影響家族、服務區域與變更單。從 config/examples 選定對應備援設定，先離線演練。
   在儲存庫根目錄執行以下命令，演練紀錄留在獨立目錄。

       mkdir -p scratch
       for family in anthropic gemini glm; do
           python scripts/model_swap_drill.py --drills scratch/drills.yaml rehearse \
               --standby "config/examples/standby-for-$family.yaml" || exit 1
       done

2. 確認實際備援端點、資料保留與區域核准、模型授權、簽章和權重。
   依[部署清單檢查](supply-chain-review.md)對每個自管模型執行 deploy-check，核對線上服務回報。
   不可直接用範例設定覆蓋正式設定。每次只替換一個家族，保持角色、維度、獨立性與阻擋條件。
3. 在已核准的隔離試行環境執行實際端點校準及真實合併請求審查，核對審查完整性與資料流向。
   使用 `python scripts/model_swap_drill.py record --help` 查閱欄位，依實際起訖時間、成敗及證據登錄。
   以 `python scripts/model_swap_drill.py check` 確認各家族在最近 365 天內有 168 小時內完成的成功實演。
4. 將通過驗證的新設定與模型清單納入受信任的發布版本，重新執行企業治理及正式審查。
   模型切換使用同一套部署與回復程序。若校準、審查或健康驗證未通過，停止放行，維持原版本或隔離。
