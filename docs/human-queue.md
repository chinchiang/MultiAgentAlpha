# 人工佇列、裁決與版本綁定（G-11）

2026-09-18 起，人工佇列直接使用 L5 的 `needs_human`／`human_reasons`，與閘門共用已套用 backlog 收緊的結果。原因包括獨立 judge 家族不足、缺漏或重複回票、無效 CVSS、意見分歧、正反序不一致、以及高嚴重度 C 級 finding；在政策 P8 允許無監督的不採納之前，每個不採納與剔除的 finding 也為不採納覆核進入佇列（`GLOSSARY.md` 的 Rejection review）。待判項目會阻擋完整審查，不採納覆核不會；兩者都不會因佇列超量而消失。

## 輸出與識別

`out/human_queue.json`、Markdown 與 SARIF 保留發現者、skeptic、red team、正反序評審及待判原因。單筆一致度使用 `agreement_proxy`（v0.3.13 起已移除舊的 `krippendorff_alpha` 欄位）。它不是統計上的 Krippendorff alpha；全語料的 alpha 在偏誤稽核另行呈現。

受審內容完整時，新工單使用 v3 key，將面向與引用是否通過驗證納入識別。同一位置的兩項主張可能各需一張工單。
欄位與舊格式相容規則見 `GLOSSARY.md` 的 Queue key 和 `docs/adr/0011-claim-identity.md`。

目標目錄在 HEAD 中，且能取得相對於儲存庫根目錄的路徑與非空的 `origin` URL 時，target ID 由正規化的 URL 與該相對路徑組成。其餘情況使用目標的絕對路徑。
revision 結合目標目錄在 HEAD 的 tree id 與原始文字快照雜湊，不再綁整個 repo 的 commit：目標目錄以外的 commit（例如另一個樣本，或把裁決同步回 `calib/decisions/` 本身）不會讓既有裁決失效，改到被審查的程式碼才會；commit 本身仍記在報告 coverage 的 `commit` 欄供追溯。context hash 綁定實際遮罩後送入模型的內容。2026-10-05 之前的 key 以絕對路徑與 repo commit 計算，已不會再相符，需重跑審查與工單。不能用檔名或 basename 猜測關係。

舊 12 位 key 不自動同步或套用到新校準。請重新產生審查及工單，保留舊工單作歷史紀錄；不要手動更改舊裁決的 key。v2 工單的處理見上述 Queue key 與 ADR 0011（`legacy_key`）。

## 工單與裁決

```bash
python3 scripts/human_queue_issues.py --queue out/human_queue.json --repo owner/repo --dry-run
python3 scripts/human_queue_issues.py --repo owner/repo --sync-decisions --dry-run
```

移除 `--dry-run` 才會建立或同步真實工單。建立前先驗證全部項目的 v3 身分；工單正文將模型內容當成文字，並以 `mara-meta` metadata 保存機器可核對的原始身分。

人工裁決者只能留下其中一個 `decision:true-positive` 或 `decision:false-positive` label，再關閉工單。同步會分頁讀取 label 事件、重播加入與移除，將目前唯一仍存在的 label 綁定其 event ID、actor 與時間。兩種裁決同時存在、事件缺漏、舊 metadata 或身分不符都不匯入。資格依加上該存續 label 當日的訓練紀錄判定。

不匯入的工單不會默默消失：沒有或同時有兩個裁決 label、label 事件無法解析、`mara-meta` 缺漏、不在正文末行或損壞、身分不符，每張都以 `UNRECORDED #編號: 原因` 列出，同步仍寫完其餘裁決與 backlog，但以 exit code 2 結束，CI job 因此失敗。處理方式是修正 label 後重新關閉，或重新開啟工單。刻意撤回（例如程式已改、finding 不再出現）請以「not planned」關閉且不加裁決 label，這只記錄在 log。

`scripts/human_queue_issues.py` 從設定（`--config`，預設 `<workspace>/config/mara.yaml`）讀取 `human_queue.label`、`backlog_file` 與 `ticketing`：`ticketing: none` 或停用時不開單也不同步；backlog 寫在 `<workspace>/<backlog_file>`，與 pipeline 讀取的位置相同。G-11 只在同步確實執行過（寫過 backlog 或回寫過裁決）時通過，dry-run 期間判定失敗。

同一個 key 只開一張工單：已有開啟中的工單、已關閉且不是撤回的工單（已裁決，或裁決 label 待修正），或 `calib/decisions/` 已有該 key 格式完整（well-formed）的裁決時，都不會再開單（人工裁決者是否受訓都一樣；格式不完整的紀錄不算回答過，該 key 會帶警告重新開單）；只有先前每一張工單都以「not planned」撤回的 key 才會重新開單。過去只比對開啟中的工單，所以 main 每次 push 都會替已裁決的 key 重新開單。同一個 key 有多張已關閉工單時只寫入一份裁決：各張的裁決一致時，優先寫入由受訓的人工裁決者裁決的那一張，否則寫入最早的那一張；裁決互相矛盾時一份都不寫，既有檔案也不修改或刪除，每一張都以 `UNRECORDED` 列出、同步以 exit code 2 結束，須重新開啟這些工單，或只保留其中一張的裁決 label。過去會依清單順序逐一寫入，最後讀到的那一張蓋掉先前的裁決，即使它出自未受訓的人工裁決者，或是相反的裁決。GitHub API 讀取失敗時整個同步中止（exit 1），不會當成「沒有裁決」。

工單清單經 REST API 讀取並跟隨每一頁，沒有筆數上限；過去 `gh issue list --limit 500` 會在超過 500 張時重複建立工單、低估 backlog、漏讀已關閉工單的裁決。dry-run 也會讀取既有的開啟工單，顯示的就是實際會建立的工單。

重新審查同一份內容（target、revision 與 context hash 都相同）時，pipeline 讀回可用裁決，直接定案對應的 finding（human-resolved finding，見 `docs/adr/0003-human-resolution.md`）：人工判定在兩個方向都優先於評審團，判為真陽性即採納（證據層級不變，達阻擋嚴重度時不論證據層級皆阻擋閘門且不依層級折扣計分；PSIRT 觸發仍依設定層級與嚴重度適用），判為誤報即不採納，並在 SARIF 中以 `suppressions`（`kind: external`，理由為工單編號與人工裁決者）輸出，讓 code scanning 記錄關閉的原因。兩種情況下 finding 都離開佇列，也不再使審查不完整（`unresolved_human_review`）。評審團的結論原樣留在 `accepted`／`needs_human`，校準與影子階段基準讀的仍是它；工具警示不受影響。格式完整但不能採用的裁決（例如人工裁決者未受訓）不定案任何東西，finding 留在佇列並帶 `decision_not_usable:<原因>`。完整審查與增量審查的 context hash 不同，彼此的裁決不互相套用。偏誤稽核記錄 `human_decisions_applied` 與 `human_decisions_not_usable[<原因>]`。

`calib/decisions/` 是工單的鏡像。校準標籤、替代標註者測試與影子階段的誤報率只採用可用裁決，判準見 `GLOSSARY.md` 的 Usable decision 與 ADR 0002、0011。

## Backlog 與 CI

開啟的工單數超過 `human_queue.backlog_limit` 才收緊。正式設定的上限為 20，第 21 張起收緊。
`tighten_alpha_step` 為 0，一致度門檻不變。`tighten_exclude_tier_c: true` 使 C 級 finding 不再單因達指定嚴重度而須由人工裁決。
其他須由人工裁決的情況與不採納覆核仍適用。審查報告的 `human_queue_tightening` 記錄當時的 backlog（未知時為 null）、是否收緊與生效的門檻，`report.md` 的 Human queue 一節列出同一行。歷史設定名 `gate.human_threshold_alpha`／`tighten_alpha_step` 暫保留相容性；啟用佇列時，待判結果始終保留在佇列中。`human_queue.enabled: false` 讓審查不建立佇列（報告的 `human_queue` 為空、不寫佇列檔案）、不依 backlog 收緊，工單腳本也不開單、不同步；它不能關閉阻擋判定。

CI 的 human-queue job 僅於 main push、測試通過後執行，具 `issues: write` 而無 `contents: write`。除非儲存庫變數 `MARA_HUMAN_QUEUE_ISSUES=true`，它維持 dry-run。裁決 artifact 必須由負責人核對後保存；本 repo 尚未建立對外工單，訓練登錄表也是空的（`training/records.yaml`）。
