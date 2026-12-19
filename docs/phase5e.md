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
