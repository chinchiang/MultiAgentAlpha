# 正式校準與證據核對

依[模型評測手冊](model-eval-runbook.md)備妥模型與憑證。每次校準都要指定新的輸出目錄。
先確認各樣本均有 labels.json，端點和必要的環境變數已設定。
校準程式會核對本次發布識別碼、設定摘要、SARIF、涵蓋範圍和各家族呼叫紀錄。
檢查未通過時，保留輸出供調查，重新執行時另建目錄。

    python scripts/calibration_run.py --mode live --config config/mara.yaml --out-dir calib-out-new
    python scripts/governance_check.py --out scratch/governance.md

G-5 需要完整的安裝證據。G-11 需要有效的工單待辦數或裁決紀錄。
治理檢查通過仍須另外確認核准人、同步來源與證據時效。
