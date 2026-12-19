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
