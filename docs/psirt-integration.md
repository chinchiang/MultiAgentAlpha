# PSIRT 接入與 CRA 事件時鐘（G-12）

2026-09-18 修正：審查產出的是內部交接 `internal_handoff`，不能以審查完成時間代表製造商知悉事件的時間。法定通報是否適用，由 PSIRT 判定並提供事件資料。未確認的事件顯示「法定期限未知」。

依 [ENISA SRP 官方 FAQ](https://www.enisa.europa.eu/topics/product-security/single-reporting-platform-srp/frequently-asked-questions)，已遭主動利用的漏洞與嚴重資安事件都涉及知悉後 24 小時預警及 72 小時通報；漏洞最終報告的起點是修正或緩解措施可提供之日，嚴重事件最終報告則以事件通報提出之日計算一個月。實作分開這兩類起算點，不把它們簡化成「審查後 14 天」。

## 設定與交接

設定 `psirt.enabled`、`shipped`、`product`、HTTPS `webhook_url` 與 `token_env`。預設僅 accepted、A 級、Critical 的 finding 進入交接。`mara review` 產生 `out/psirt-notifications.json`；只有明確使用 `--notify-psirt` 才傳送。預設設定仍停用 PSIRT；mock CI 不傳送。

`mara-psirt/2` payload 保留 finding、引用、CVSS 與去重鍵，另包含：

| 欄位 | 語意 |
|---|---|
| `stage` | 固定為 `internal_handoff` |
| `internal_sla` | 從審查時間計算的內部服務目標；舊版 `early_warning_hours` 等設定只控制這些目標 |
| `clock_kind` | `unconfirmed` 或 `psirt_confirmed_event` |
| `incident_event` | PSIRT 明確提供的事件類型、確認人與時間 |
| `deadlines` | 只從已確認事件計算；缺最終報告起算點時不產生該期限 |

`dedupe_key` 以產品、target identity、正規化後的檔案路徑、CWE 與證據引文去重，不含行號（v0.5.3 起；過去含行號，程式上方多一行就被當成新的 finding 重新通報），ledger 中舊 key 的項目在送出前自動遷移到新 key，已送達的不會重送；交接送達不代表已向主管機關完成預警。舊版 ledger 沒有可信的事件起算點時，必須重新確認，不能直接沿用舊期限。

## 事件確認與追蹤

PSIRT 提供 JSON；以下時間僅為格式示例，不能直接當成組織事件紀錄：

```json
{
  "event_type": "actively_exploited_vulnerability",
  "confirmed_by": "PSIRT operator identity",
  "awareness_at": "2026-09-18T09:00:00+08:00",
  "remediation_available_at": "2026-09-20T09:00:00+08:00"
}
```

另一類事件使用 `event_type: severe_incident` 與 `notification_at`。每個時間都必須有時區。`confirmed_by` 與 `awareness_at` 是必要欄位；修正可用時間或通報時間未知時可先不填。

```bash
python3 scripts/psirt_ops.py confirm-event --key <key> --event event.json --reference PSIRT-123
python3 scripts/psirt_ops.py record --key <key> --stage early_warning --reference SRP-early
python3 scripts/psirt_ops.py record --key <key> --stage notification --reference SRP-notification
python3 scripts/psirt_ops.py record --key <key> --stage final_report --reference SRP-final
python3 scripts/psirt_ops.py status
```

`confirm-event` 可在原交接送達後補登或更新事件，保留歷次事件參考與原送達紀錄。若最終報告起算點稍後才確定，再以完整事件 JSON 更新。`mara review --psirt-event event.json` 可在新交接附上同樣資料。`close --key … --reason …` 由 PSIRT 記錄結案理由；結案的項目之後的審查不再送出（不論當初是否送達），除非加 `--psirt-resend`。

## 握手與驗證界線

`python3 scripts/psirt_ops.py handshake --dry-run` 在 `psirt` 區塊啟用後（`webhook_url`、`product`、`token_env`）只顯示測試 payload；出廠設定關閉 PSIRT，此時它印出 `ERROR: psirt.enabled is false; enable the block ... first` 並要求先啟用。正式握手需要組織提供端點與環境變數中的 token；`send_psirt` 與 `run_handshake` 皆以顯式 `httpx.HTTPTransport()` 停用 `HTTP_PROXY`／`HTTPS_PROXY`／`ALL_PROXY`（同時保留 `SSL_CERT_FILE`／`SSL_CERT_DIR`，避免境內 P9 webhook 被導經外部代理）；回應僅保存狀態碼及固定錯誤碼，不保存遠端回應本文。

G-12 要求設定完整、近期成功的握手及 ledger 無已知逾期階段。這些檢查不證明組織已辨識所有事件，也不證明法定通報已合規完成。`tests/test_psirt.py` 與 `tests/test_security_regressions.py` 使用合成事件和 MockTransport 驗證時鐘、去重、更新與傳送；本 repo 未聯繫過真實 PSIRT 或主管機關，出廠設定的 `psirt.enabled` 為 false。
