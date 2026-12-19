# 第六階段驗收紀錄與重驗方式

## 6A　發布安全稽核

2026-12-19 以 GitHub REST API 查詢 chinchiang/MultiAgentAlpha 的 branches 與 rules/branches。
main 為 3139ccb，work 起始版本為 7c0e579。兩者均受刪除、非快轉及更新規則保護。
main 對所有人要求 GitHub Actions（應用程式 15368）的 L0 deterministic tools 與 tests + mock review。
work 沒有必要狀態檢查，推送曾使用更新例外。現有權限無法證明所有略過規則的身分與組織設定。
管理者應核對例外名單、保留必要的自動化身分、限制工作流程修改權限並定期檢視稽核紀錄。

| 工作流程 | 寫入範圍與限制 |
|---|---|
| mara-review | 僅獨立上傳 SARIF 的工作可寫安全事件。人工佇列只讀工單，僅 main 推送時執行 |
| scorecard | 公開儲存庫的評分工作可寫安全事件 |
| governance、osv-watch | 只在受保護的 main 以排程或手動執行時寫入追蹤工單 |
| docs-check、compatibility、production | 權杖只有內容讀取權。正式部署還須獨立管控執行器及平台身分 |

每次重驗先記下合併請求的完整提交雜湊。執行以下命令，對照本次提交、事件與工作流程。
只採認最新一次執行。待處理、取消、逾時、失敗或必要工作略過都不得視為成功。

    gh pr view 647 --json headRefOid,baseRefName,isDraft
    gh pr checks 647
    gh api repos/chinchiang/MultiAgentAlpha/branches/main
    gh api repos/chinchiang/MultiAgentAlpha/rules/branches/work
    python -m pytest -q tests/test_ci_permissions.py tests/test_release_workflow.py

另查 Python 3.12、3.13、三平台、文件及 SARIF 上傳結果。這些是本階段驗收項目，並非全部由分支規則強制。
正式部署、工單寫入及排程不在合併請求中實演。手動執行條件無法防止能改寫工作流程者移除條件。

## 6B　相依套件與清單簽章

2026-12-19 在 81999db 以沒有忽略項目的 tools/osv-scanner.toml 分別掃描兩個鎖定檔。
Semgrep 回報 6 筆，CyberSecEval 回報 9 筆（CVE-2026-59890 重複一次）。依工具、公告去重後共 14 筆。
原有例外均至 2027-03-31，未展延或核准。每日 osv-watch 另查到期與 Trivy 一致性，提前 30 天警告。

| 公告 | 影響範圍及處置 |
|---|---|
| CVE-2026-59951、116684、116685、116686、115563（均為 2026 年） | 兩工具均由 Semgrep 1.190.0 固定 mcp 1.29.0，需 1.30.0 以上。禁止啟動 MCP 服務 |
| CVE-2026-132276 | 兩工具的 wcmatch 8.5.2 受限於 Semgrep 的 ~=8.3，需 11.2 以上。限用核准規則 |
| CVE-2026-59890、GHSA-xmj3-9gf7-h52w | CyberSecEval 的 setuptools 81.0.0，兩者一併修補需至少 84.1.0。現行上游仍匯入 82 起移除的 pkg_resources |

本次查詢 PyPI 的 Semgrep 最新版仍為 1.190.0。不得強制覆寫相依限制。兩者分開使用 Linux 單次環境，
只裝雜湊鎖定的 wheel，禁止建置來源套件、掛載部署憑證或沿用正式服務身分。由平台隔離網路與可寫磁碟，
只開放必要的評測端點。平台隔離及例外核准仍須獨立驗收。升級上游後先不帶例外重掃，再移除失效條目。

獨立簽署人先在可信工作區審核清單與來源，再以經驗證的 cosign 簽署。下列命令會使用外部身分與透明度服務。
僅在核准的環境執行。簽章套件隨唯讀審查映像檔提供，更新清單後須重新簽署。

    python scripts/supply_bom.py --baseline sbom/tools.cdx.json --verify-index
    .mara-tools/bin/cosign sign-blob --bundle sbom/tools.cdx.json.sigstore.json sbom/tools.cdx.json

在 /etc/mara/approvals.toml 的 [sbom] 表填入核准的 identity 與 issuer 完整字串。
正式流程在核對清單前執行 `python scripts/supply_signature.py`，缺檔、簽署人不符、驗證失敗或內容變更均停止。
這是審查工具的清單簽章。待部署產出物仍須由平台驗證其來源證明。

## 6C　全專案覆蓋率

使用 Linux x86_64、CPython 3.11 或 3.12 的獨立開發環境，先安裝鎖定的開發與建置相依套件、專案及外部工具。
以下命令須在同一個 Bash 工作階段執行。每次使用新的暫存目錄，避免合併歷史執行資料。

    set -e
    export GITHUB_WORKSPACE="$PWD" RUNNER_TEMP="$(mktemp -d)"
    export COVERAGE_RCFILE="$PWD/tools/coverage.ini"
    python -m pip install --require-hashes --only-binary=:all: -r tools/coverage-requirements.txt
    COVERAGE_PROCESS_START="$COVERAGE_RCFILE" MARA_REQUIRE_LOCKED_TOOLS=1 python -m pytest -q -rs
    python -m coverage combine
    python -m coverage json -o "$RUNNER_TEMP/coverage.json"
    python scripts/coverage_gate.py "$RUNNER_TEMP/coverage.json"

CI 在安裝鎖定工具的測試工作執行。依實際敘述數加權，核心至少 97%、腳本 85%、整體 90%，分支另計至少 85%。
缺少任何 Python 模組或沒有分支資料均失敗。子程序須使用已安裝量測工具的 Python 且繼承啟動設定。
隔離環境及遭強制終止的程序可能不回報。覆蓋率不代表每項安全性質均經驗證。
