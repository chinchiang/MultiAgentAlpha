# 正式校準與證據核對

依[模型評測手冊](model-eval-runbook.md)備妥模型與憑證。每次校準都要指定新的輸出目錄。
先確認各樣本均有 labels.json，端點和必要的環境變數已設定。
校準程式會核對本次發布識別碼、設定摘要、SARIF、涵蓋範圍和各家族呼叫紀錄。
檢查未通過時，保留輸出供調查，重新執行時另建目錄。

    python scripts/calibration_run.py --mode live --config config/mara.yaml --out-dir calib-out-new
    python scripts/governance_check.py --out scratch/governance.md

G-5 需要完整的安裝證據。G-11 需要有效的工單待辦數或裁決紀錄。
治理檢查通過仍須另外確認核准人、同步來源與證據時效。

## 正式發布前置檢查

production 模式要求 G-1 至 G-13 全數通過，G-14 保留警示。歷史治理紀錄只代表曾有同步證據。
正式放行還要求最近 24 小時內的 GitHub 同步、正確的儲存庫和標籤、零筆未能記錄的裁決。
若使用輪詢程式，最後的同步紀錄須成功且不早於待辦紀錄。舊版紀錄應重新同步。

MARA_APPROVAL_REGISTRY 必須指向工作區外、由獨立核准人維護且執行帳號只能讀取的 TOML 絕對路徑。
[tickets] 的 repo 填 owner/repo。每組例外使用與 tools/exception-owners.toml 相同的區段，
逐一核對 owner、approval、sha256，另須 active = true 及未到期的 expires（TOML 日期）。
撤銷時將 active 改為 false。執行環境須保護檔案與環境變數，這項核對不會自行鑑別核准人的身分。
