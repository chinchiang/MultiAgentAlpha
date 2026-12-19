# 第七階段驗收紀錄

## 7A　弱點例外

[供應鏈檢視](supply-chain-review.md)記載 14 筆例外與套件版本的對應方式、修補限制與重驗命令。
尚未取得獨立核准，正式流程仍會攔阻。

## 7B　單次核准、撤銷與收據

正式執行器必須共用預先配置的 `/var/lib/mara/release-ledger`。由專用帳號持有，權限 0700，
禁止符號連結。儲存系統須支援跨節點排他建立、檔案與目錄同步寫入及一致讀取。不得使用個別執行器的暫存磁碟。
正式工作區、受審專案與帳本必須分開。必須由平台限制刪除與覆寫、另外保存不可變更的稽核副本並驗證還原。
檔案權限本身無法阻止擁有者刪除檔案。缺少帳本時正式審查中止，預檢不會消耗核准。

正式審查以儲存庫、執行編號和重跑序號建立一次使用紀錄。中斷、審查失敗或紀錄不完整時保留原檔，
改用新的重跑序號與獨立簽章核准。審查成功時保存與實際驗證過的報告雜湊綁定的收據。
發布前重驗核准、報告與收據，再排他寫入授權決定。授權不代表部署成功，平台仍須核對收據並記載部署結果。

緊急撤銷時，先由信任政策管理者停用核准。另由受控管理程序以專用帳號執行以下命令，
在共用帳本永久封鎖該次執行。請先確認三個 GitHub 變數取自目標批次，原因只填工單編號。

```sh
GITHUB_REPOSITORY=org/project GITHUB_RUN_ID=123 GITHUB_RUN_ATTEMPT=1 \
  ./python scripts/release_ledger.py --revoke TICKET-123
```

撤銷與授權只有先寫入者生效。若授權已寫入，須由平台立即停止部署或回復版本。
本機測試涵蓋 32 次競爭、撤銷、報告與收據竄改及權限錯誤。正式共用磁碟與獨立保存仍待實機驗證。

## 7C　GitHub 與執行器隔離

2026-12-19 唯讀查核。此公開儲存庫屬於個人帳號。main、work 套用 R1 的刪除、非快轉及更新限制。
R1 有 5 筆 always 例外（2 個角色、1 個整合、2 個使用者）。work 沒有必要狀態檢查，本次推送使用更新例外。
管理者應逐筆確認必要性，分開管理 main 與工作分支的更新權限，並稽核略過紀錄。
main 要求 GitHub Actions 提供兩項必要檢查。詳細分支保護、執行器與預設權杖權限查詢回傳 403。
環境清單只有 github-pages，production 查詢回傳 404。**請維持停用正式發布。**

在有讀取權限的管理工作站執行以下命令，不要將管理權杖交給工作流程。

```sh
repo=repos/chinchiang/MultiAgentAlpha
gh api "$repo/rulesets/25093525" --jq .bypass_actors
gh api "$repo/branches/main/protection"
gh api "$repo/actions/permissions/workflow"
gh api "$repo/actions/runners"
gh api "$repo/environments/production"
gh api "$repo/environments/production/deployment-branch-policies"
```

正式流程先由 GitHub 託管的 Ubuntu 主機查驗受保護的 main 最新版本、必要檢查來源、
同一提交的 mara-review 推送工作流程與兩項成功工作。另確認環境有審核者、禁止自行核准、
只允許 main 分支。權限不足、略過、資料缺漏或不符均中止。驗證工作不取出原始碼。
管理者另須確認禁止管理員略過、預設權杖唯讀且禁止自動核准合併請求。
實際權杖能否查閱環境規則須在正式設定後重驗。禁止以長效管理權杖作為替代。

只有前述工作成功才能要求正式執行器。依[正式發布門檻](phase5e.md)限制群組與工作流程。
個人儲存庫尚未證明能使用受限的組織執行器群組。若無法達成，維持停用，禁止改用共用標籤。
主機須為單次、非 root 的 Linux，使用獨立唯讀掛載的 /opt/mara 與 /etc/mara，
平台程式、專用 Python 執行檔與 promote 由 root 持有，禁止使用符號連結或允許執行帳號寫入。
在啟動前由平台確保映像檔可信、環境乾淨、工作目錄與帳本分離，不得以繫結掛載建立其他別名。
主機檢查無法替代群組存取控制或證明主機只使用一次。平台仍須在實際部署前重查 main 與核准狀態。

## 7D-1　逐批審查與上游追蹤

審查時每次從內容迭代器取一批，讓各模型並行工作，依面向與模型順序記錄回覆後再取下一批。
保留跨批次的發現供排序、去重與投票。估算模型視窗時逐批取最大值。
這一步減少等待記錄的回覆與批次物件，原始內容的記憶體成本另計。

執行 `python scripts/upstream_watch.py` 查詢 PyPI 最新版本並讀取 CyberSecEval 上游兩個模組，
不安裝或執行遠端程式。Semgrep 版本限制或 pkg_resources 匯入狀態改變時發出警告，
須重新解算相依套件、驗證雜湊及執行未過濾掃描後才能調整例外。查詢失敗視為追蹤失敗。
合併至預設分支後由 osv-watch 每日執行。這項查核無法證明候選版本可直接使用。

## 7D-2　限制常駐記憶體

在設定檔的 limits 下加入 `spool_context: true` 可將遮罩後的原始碼存入私有暫存檔。
預設關閉。審查時使用報告輸出目錄，預估工具使用系統暫存目錄，兩者均須在受審目錄以外。
應選擇受保護、有足夠容量的加密磁碟。遮罩不保證移除全部機密，暫存檔不供跨程序續跑。
每次讀取都驗證內容雜湊，資料損毀或寫入失敗時中止。正常結束或例外離開時關閉檔案。
原有字元上限仍然適用。索引、目前批次、模型回覆、發現與工具仍需要記憶體，這個選項無法限制整個程序的用量。

Linux 上以兩個獨立程序建置相同百萬行合成樣本，逐批產生提示用內容後讀取 ru_maxrss。
一般模式 40,940 KiB，暫存檔模式 17,344 KiB。兩者均納入 1,000 檔、84 批，無遺漏且內容雜湊一致。
這次未量測模型或投票。可重驗分批與雜湊：

```sh
MARA_SCALE_LINES=1000000 python -m pytest -q tests/test_report_recovery.py::test_file_backed_scale
```

## 7D-3　中斷續跑

本機 POSIX 環境可選用。每次新審查準備獨立的空目錄，以及目錄外的 32 位元組隨機金鑰。
兩者須由本人持有，禁止群組與其他人存取，位於受審專案、輸出目錄與版本控制之外。
請使用受保護的本機加密磁碟，勿將續跑資料上傳為公開報告。下列指令只在第一次執行時建立目錄與金鑰。

```sh
umask 077
session=$(mktemp -d "$HOME/mara-review.XXXXXXXX")
mkdir "$session/batches"
python -c 'import secrets, sys; open(sys.argv[1], "xb").write(secrets.token_bytes(32))' "$session/key"
printf '%s\n' "$session"
```

保留上述路徑。在同一個工作區使用相同參數執行下列命令。中斷後重新設定 session 指向原路徑並重跑，
不要重新產生金鑰。未指定 MARA_RESUME_DIR 時不會寫入續跑紀錄。

```sh
MARA_RESUME_DIR="$session/batches" MARA_RESUME_KEY_FILE="$session/key" \
  mara review fixtures/vuln-sample --config config/mara.mock.yaml --provider mock \
  --sarif-dir fixtures/vuln-sample-sarif --out "$session/report"
```

每輪先重建內容並執行工具與機密檢查。紀錄綁定程式、提示詞、模型設定、內容、涵蓋範圍、
基準版本及分批限制。模型服務端若更換權重卻沿用識別碼，請另開新審查。
僅重用完成的情境分析與審查批次，審查資料另綁定情境分析結果。供應商錯誤批次重做。
紀錄以 HMAC-SHA256 驗證，使用排他鎖、同步寫入與原子替換。金鑰與紀錄須分開保護。
紀錄包含引文與發現，驗證碼不提供加密。遺失紀錄可能導致重新呼叫，驗證失敗會中止。

投票、評分與報告重新執行。稽核欄位 restored_exchanges 記錄重用次數，已重用的請求照計額度。
中斷時尚未存檔的請求與先前未完成的投票可能重複計費，請以供應商帳單核對實際費用。
審查完成後即封存，若後續發布失敗須走報告復原程序。驗收後依保存政策清除目錄及金鑰。
正式發布執行器會拒絕自訂續跑環境變數，仍須以新的核准與完整審查執行。
