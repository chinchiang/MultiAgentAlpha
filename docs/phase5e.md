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
