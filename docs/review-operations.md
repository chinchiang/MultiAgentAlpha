# 審查運行與正式部署

## 預算

在受信任的工作區設定檔加入以下範例。數值只供測試，正式費率與額度須按實際合約設定。
一美元為一百萬微美元。兩種單價取所有模型的保守上限，向上取整。

```yaml
limits:
  max_exchanges: 100
  max_exchanges_per_model: 50
  max_parallel: 2
  max_consecutive_errors: 3
  max_seconds: 900
  max_total_tokens: 2000000
  output_tokens: 16000
  max_cost_microusd: 5000000
  input_microusd_per_token: 3
  output_microusd_per_token: 12
```

未設定的限制維持關閉。按設定的模型 ID 合併計次。連續呼叫例外達上限後停止該模型的新請求，
正常回覆使連續錯誤歸零。拒答與格式錯誤由既有回覆檢查處理。並行上限只管一次審查內的供應商呼叫。
POSIX CLI 在進入審查時啟動實時計時器，涵蓋工具、模型和報告發布，恢復時沿用原截止時間。
工具子程序群組在逾時後回收。此計時器需要主執行緒，清理、執行中原生程式碼與遠端服務可能延後結束。
直接呼叫 Pipeline 會建立期限並傳給審查及投票工作執行緒。以 pipeline.cancel.set() 要求取消。
非 POSIX 或非主執行緒採協作式取消，無法保證中止阻塞的原生 SDK。

每次送出前按系統、使用者訊息與 JSON schema 的位元組數外加 256，並加上輸出上限預留。
開啟總量或費用限制時，未指定的輸出上限取 16000。收到正數用量後按回報調整，缺少的部分維持預留。
有進階限制或恢復紀錄時，OpenAI 相容及 Gemini 轉接器逐次預留重試，Anthropic SDK 關閉自動重試。
供應商內部計價、分詞差異與額外費率仍須在服務端限制帳單。
查看 `report.json` 的 `execution`，包含累計預留與結算、模型次數、耗時（含恢復前時間）、重播及拒絕原因。
限制觸發後審查標為不完整。費率未提供時費用欄為零，無法據此判定免費。

## 中斷恢復

POSIX CLI 可指定獨立的絕對目錄，放在受信任的本機磁碟，與目標和報告分開。每項新工作使用新目錄。
以下命令在 repo 根目錄執行。

```sh
MARA_RECOVERY_DIR="$PWD/scratch/job-001" .venv/bin/mara review fixtures/vuln-sample \
  --provider mock --sarif-dir fixtures/vuln-sample-sarif --out scratch/job-001-out
```

中斷後以相同設定和目錄重跑。目錄限本人存取，持有排他鎖，發布後拒絕再用。
SQLite 包含原始模型回覆，可能含程式碼與敏感資料。限制存取與保留時間，避免上傳。
內容、設定、版本、部署紀錄或檢查碼不符會中止。模型呼叫前先提交預留，回覆與結算一起提交。
同一工作重建原有的 canary，逐次比對提示、角色、模型及輸出上限，仍執行工具、審查與投票檢查。
請求送出後若回覆尚未提交，重跑可能再送一次並再次計費，原預留仍計入。
發布前先保存發布識別碼及目的地。若寫入完成標記前中斷，既有報告的發布清單仍完整且識別碼相同時拒絕重發。
報告遭覆蓋或外部通知中斷須獨立對帳。PSIRT 通知另依現有帳本管理。

## 正式模型及持續治理

使用 `scripts/ml_bom.py verify-deployment --help` 查看核准基準建立參數。
在受保護位置保存經核准的基準、權重與簽章，服務期間維持唯讀。
在既有的 `ml_bom` 設定保留簽章 bundle、簽署身分與 OIDC issuer，並加入以下欄位。

```yaml
ml_bom:
  required: true
  require_signature: true
  deployments:
    example/model-7b:
      revision: abc
      weights: /srv/models/approved
      baseline: /srv/approvals/model.json
```

啟用後須涵蓋所有自架模型。審查、評測及 G-7 會驗證簽章、來源修訂、完整目錄及核准基準。
這只能證明檢查當下的本機檔案，遠端正在提供的模型仍需閘道的身分與部署證明。
異動時停止放行，核對核准紀錄並還原到前一組已簽署檔案或重新核准新版本。

既有每週治理流程維持原設定。在具備模型檔案與受保護儲存的主機，可由排程器定期執行下列命令。

```sh
.venv/bin/python scripts/governance_check.py --out scratch/governance.md --operations-history scratch/operations
```

每次在專用目錄新增一筆含前筆摘要的 JSON，記錄各項狀態、設定摘要與部署紀錄。
退出碼 1 表示仍有失敗、待人工、狀態退化或本次觀察到異動。退出碼 2 表示檢查或紀錄出錯。
比對前次狀態只能提示當次變更。保留外部受保護的最新摘要以偵測尾端刪除或整串改寫。
遇到中斷造成的不完整紀錄須先保存現場並從可信備份復原。停用恢復可移除環境變數，
既有工作若修改預算須另開目錄並重新核對已發生的費用。

## 跨程序預算與恢復資料

`limits.model_rates` 可用模型 ID 指定個別整數費率，例如 `{example/model-7b: {input: 2, output: 9}}`。
未列出的模型使用全域單價。設定 `limits.daily_cost_microusd` 時須提供兩個全域費率和
`MARA_DAILY_LEDGER`，指向受信任私人目錄中的絕對檔案路徑。各程序要共用同一檔案與額度。
每天按 UTC 換日，每次嘗試先預留，成功後依回報量在預留當日結算。失敗與未回報的用量保留估算。不同專案可使用不同帳本。
每次重試在派送前再次檢查期限與餘額。`execution.attempts` 包含已預留但可能尚未送出的嘗試。

恢復紀錄第 2 版使用 SQLite FULL 同步、啟動檢查及 HMAC 驗證。舊版無法直接續跑。
正式環境將 `MARA_RECOVERY_KEY_FILE` 指向工作目錄外部獨立保管的 32 位元組隨機金鑰檔，
限擁有者讀寫，使用絕對路徑。預設在私人目錄內產生金鑰，能同時改寫該目錄和金鑰的人仍能改寫紀錄。
開發模式單用 HMAC，回覆仍為明文。新舊工作身分不同，升級前須先結清舊工作。

正式 blocking live 啟用恢復或共享帳本時，須將 MARA_STATE_DIR 指向受保護的絕對路徑。
該目錄與資料庫目錄分開，限本人存取。恢復另須外部金鑰及 security 額外套件。
SQLite 的回覆及用量使用 AES-GCM，另以 HMAC 驗證工作身分與索引。
獨立目錄按資料庫路徑保存最新摘要，並在嘗試發布前或清除時永久關閉該工作。
中斷發生在提交與更新摘要之間，或發布結果不確定時，會停止續跑，須對帳。
保護父目錄、環境變數、帳本路徑及摘要免於同時回滾。整組還原、同權限竄改或另開全新帳本仍須外部管控。
金鑰輪替與備份銷毀由保管端處理。

建立滿七天後停止重播。以 `python -m mara.recovery DIRECTORY --age-days 7` 清除指定工作，
DIRECTORY 為私有工作目錄。清理依檔案最後修改時間，無法取得鎖時停止，保留禁止續用的標記。
此操作不保證抹除磁碟及備份中的副本，未自動安裝清理排程。

## 發布准入

- 用 `scripts/supply_chain.py --installed LOCK --out OUT` 檢查套件與 RECORD 所列檔案。
  `--record-baseline FILE` 可比對獨立核准的 `files.json`。相同環境路徑與安裝方式有助於重現啟動腳本。
  site-packages 額外檔案會被記錄，未列入 RECORD 的編譯快取不在檢查範圍。RECORD 本身也可能被一起替換。
- 啟用部署基準時，正式評測須使用全新目錄、隔離模式及全部工具。
  評測前後驗證檔案，正式摘要綁定部署、模型與評測設定。異動後嚴格治理要求重新評測。
- `governance_check.py` 的 `--trusted-head` 可帶入外部保護的上次摘要，驗證成功後才追加紀錄。
- `scripts/release_gate.py` 接受 `--config`、`--candidate`、`--history`、`--approval`、`--trusted-sha256`。
  最後一項來自獨立核准管道，為核准 JSON 原始檔案的 SHA-256。禁止從待驗證目錄自行取值作為信任依據。
  成功退出 0，檢查失敗退出非零。命令只讀取證據，不會自動發布。

核准 JSON 的 `candidate` 為候選產物 SHA-256，`history` 為已核准的治理末筆摘要，
`approved` 與 `expires` 為 ISO 日期，`owner` 為核准者。`evidence` 對應每類同目錄 JSON 的 SHA-256。
名稱清單見 `scripts/release_gate.py` 的 `REQUIRED`。各檔須有 `check`、相同的 `candidate` 與 `history`、
`status` 等於 PASS、正整數 `checked` 以及數值為零的 `unresolved`。SBOM 證據另含 `drift.json` 的完整 `drift` 物件。

## 正式驗收證據

正式入口為 scripts/release_gate.py。另須提供 --revision 完整提交摘要、--public-key 核准者公鑰、
--builder-key 建置者公鑰。兩個不同的 Ed25519 公鑰由受保護的絕對路徑提供，各為 32 原始位元組。
核准檔與 provenance.raw.json 各自附加 .sig 副檔名，存放針對原始位元組的 64 位元組簽章。
候選檔上限 256 MiB。治理紀錄及各項驗收觀測限 24 小時內，並檢查到期日和時區。

核准檔另含 revision、config（設定檔摘要）、builder、trivy_db_sha256、test_jobs、
mutation_cases（突變名稱對應預期 pytest 節點）及 criteria。最低樣本數 minimum、Wilson 95% 下界
precision 與 recall、平均費用上限 max_mean_microusd 均須給出。證據摘要另含 observed、revision、
config、raw_sha256。逐項將 NAME.raw.json 與 NAME.json 放在一起。原始證據的結構見 scripts/release_evidence.py。

- tests 保留各工作 pytest 終端紀錄，mutations 保留 cases 與 results。由核准者確認覆蓋全部工作與案例。
- vulnerabilities 的 osv 包含 runtime 及各工具群未忽略的 SARIF。另須 trivy 的無剩餘發現 SARIF
  與 trivy_db_sha256。以 trivy_db.py download --require-agreement
  取得一致且新鮮的資料層。不同來源可共用上游，雙來源仍須配合核准的資料庫摘要。
- sbom 由 supply_chain.py 加 --wheelhouse 產生 wheels 和 files，另提供 lock 與獨立核准的 approved_files。
- provenance 採 in-toto Statement v1 與 SLSA provenance v1，核對候選摘要、建置者與 externalParameters.revision。
- quality 使用隔離盲測 labels 及 reports，依 calib/partitions.json 及本地裁決重算。human_review.feedback
  必須與重算一致，缺漏必要裁決、關鍵漏判及成本證據不足均阻擋。未自動建立裁決。
- serving_identity 為經核實的 seats。blocking live 需 MARA_SERVING_RECEIPT、其 .sig 及 MARA_SERVING_KEY。
  收據含 observed、expires、config（attestation.config_digest 的有效設定摘要）及以席位名稱為鍵的 seats。
  每席有 family、model、served、revision、deployment、weights。簽署者負責證明遠端實際載入內容。

持續檢查在 governance_check.py 搭配 --operations-history 和 --risk-register NEW_FILE 使用。
風險登錄列出尚未通過項目與例外範圍、理由和期限。保留獨立的前次摘要供下次 --trusted-head 核對。
單次執行不會安裝排程、簽署、核准或發布。

正式盲測須涵蓋關鍵案例，逐份報告比對所有席位實際回報的模型與收據，缺席、版本矛盾或呼叫錯誤均阻擋。
checked 對應各類證據的測試通過數、突變數、掃描數（各 OSV 群組加 Trivy）、wheel 數、盲測樣本數、
人工裁決檢查數、單一建置證明或席位數。每週 CI 產生獨立的當次觀測，跨次保護仍須外部保存摘要。
