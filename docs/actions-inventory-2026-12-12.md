# GitHub Actions 盤點（2026-12-12）

依附錄 E 的 prompt 5，對本 repo 內所有 `.github/workflows/*.yml` 做 pwn request 與 SHA pinning 盤點。**只讀不改。** 本檔第 0 到 5 節由 `scripts/actions_inventory.py` 產生；人工補充（若有）列在其後的第 6 節。

## 0. 範圍、方法與判定準則

- 掃描根目錄：`MultiAgentAlpha/`，遞迴尋找所有 `.github/workflows/*.yml|yaml`（排除 `.git`、`node_modules`、`out/`、`calib-out/`）。共 7 個 workflow。
- 每個檔案先以 `yaml.safe_load` 驗證；不合法 YAML 的檔案仍以逐行比對盤點並標記，因為 GitHub 會拒絕執行它、zizmor 與 actionlint 也解析不了，這本身就是要回報的事實。
- `uses:` 的引用種類：40 字元十六進位為 **sha**；`v` 或數字開頭為 **tag**；其餘為 **branch**；`./` 為 local、`docker://` 為 docker。
- `run:` 內插：列出所有 `${{ github.event.* }}`、`github.head_ref`、`github.ref`；其中符合 GitHub Security Lab「不可信輸入」清單（PR 標題／內文／head ref／head label、issue 標題／內文、comment/review 內文、commit message 與作者、`github.head_ref`）者標為攻擊者可控。
- 非 SHA 引用以 `git ls-remote https://github.com/<owner>/<repo>` 解析目前 tag（優先取 peeled `^{}`）或分支的完整 SHA（本次 `--offline`，未解析）。
- SHA 引用若附 `# vX.Y.Z` 註解，一併驗證該 tag 目前是否仍指向這個 SHA。
- zizmor：未執行：zizmor 不在 PATH。actionlint、poutine：未執行（不在 PATH）。

**判定準則（報告第 10.7 節）。** pwn request（`pull_request_target` 加 checkout PR head）為 Critical 且 reachable；攻擊者可控 context 內插到 `run:`（標題注入等）同為 Critical；以 tag 或分支引用第三方 action 為 High 但 conditional；`write-all` 為 High；缺 `permissions:`、cache key 含不可信 ref、self-hosted runner 為 Medium；未設 `persist-credentials: false`、job 未設 `timeout-minutes` 為 Low。workflow 的嚴重度取其最高項。

## 1. 總表（Critical 在最上方）

| 嚴重度 | workflow | 用途 | 觸發 | PRT | checkout PR head | 頂層 permissions | job permissions | uses（sha/tag/branch） | run 內插（可控） | cache key 含 ref | 合法 YAML |
|---|---|---|---|---|---|---|---|---|---|---|---|
| **Critical** | `calib/samples/s3-django-orders/.github/workflows/ci.yml` | fixture／校準樣本（刻意含缺陷，不會執行） | pull_request_target | 是 | 是（第 11 行） | `write-all` | （缺失） | 0/1/1 | 2（1） | 無 cache | 是 |
| **Critical** | `fixtures/vuln-sample/.github/workflows/deploy.yml` | fixture／校準樣本（刻意含缺陷，不會執行） | pull_request_target | 是 | 是（第 12 行） | `write-all` | （缺失） | 0/1/1 | 1（1） | 無 cache | 是 |
| **None** | `.github/workflows/docs-check.yml` | **實際 CI** | pull_request, push, workflow_dispatch | 否 | 否 | `{}` | docs-check: {contents: read} | 2/0/0 | 0（0） | 無 cache | 是 |
| **None** | `.github/workflows/governance.yml` | **實際 CI** | schedule, workflow_dispatch | 否 | 否 | `{}` | governance: {contents: read, issues: write} | 2/0/0 | 0（0） | 無 cache | 是 |
| **None** | `.github/workflows/mara-review.yml` | **實際 CI** | pull_request, schedule, workflow_dispatch, push | 否 | 否 | `{}` | deterministic-tools: {contents: read}; code-scanning: {contents: read, security-events: write}; tests-and-mock-review: {contents: read}; tests-py312: {contents: read}; tests-py313: {contents: read}; human-queue: {contents: read, issues: write} | 16/0/0 | 0（0） | 無 cache | 是 |
| **None** | `.github/workflows/osv-watch.yml` | **實際 CI** | schedule, workflow_dispatch | 否 | 否 | `{}` | osv-watch: {contents: read, issues: write} | 2/0/0 | 0（0） | 無 cache | 是 |
| **None** | `.github/workflows/scorecard.yml` | **實際 CI** | push, schedule, workflow_dispatch | 否 | 否 | `{}` | scorecard: {contents: read, security-events: write}; scorecard-local: {contents: read} | 7/0/0 | 0（0） | 無 cache | 是 |

## 2. 逐一明細

### calib/samples/s3-django-orders/.github/workflows/ci.yml — Critical

**判定項目**

- **Critical** — pwn request：`pull_request_target` 加 checkout PR head（第 11 行）；前置條件只是能開一個 fork PR
- **Critical** — 攻擊者可控的 context 直接內插到 `run:`（第 13 行：`${{ github.event.pull_request.body }}`）
- **High** — 第 9 行 `actions/checkout@v4` 以 tag 而非 40 字元 SHA 引用（conditional：需上游 tag/分支被改指）
- **High** — 第 14 行 `acme/deploy@master` 以 分支 而非 40 字元 SHA 引用（conditional：需上游 tag/分支被改指）
- **High** — `permissions: write-all`：GITHUB_TOKEN 取得全部 scope
- **Low** — `run:` 內插了 context `${{ github.event.pull_request.user.login }}`（第 13 行）；非標準攻擊者可控欄位，仍建議改走 env
- **Low** — job 未設 `timeout-minutes`（test）：卡住的步驟會燒到 360 分鐘的預設上限
- **Low** — 1 個 actions/checkout 未設 `persist-credentials: false`（zizmor artipacked）

**`uses:` 引用**

| 行 | 引用 | 種類 | 註解 | 解析結果 |
|---|---|---|---|---|
| 9 | `actions/checkout@v4` | tag |  | 未解析（--offline） |
| 14 | `acme/deploy@master` | branch |  | 未解析（--offline） |

**`run:` 內插**

| 行 | 運算式 | 攻擊者可控 |
|---|---|---|
| 13 | `${{ github.event.pull_request.user.login }}` | 否 |
| 13 | `${{ github.event.pull_request.body }}` | **是** |

**未設 `timeout-minutes` 的 job**：`test`

### fixtures/vuln-sample/.github/workflows/deploy.yml — Critical

**判定項目**

- **Critical** — pwn request：`pull_request_target` 加 checkout PR head（第 12 行）；前置條件只是能開一個 fork PR
- **Critical** — 攻擊者可控的 context 直接內插到 `run:`（第 15 行：`${{ github.event.pull_request.title }}`）
- **High** — 第 10 行 `actions/checkout@v4` 以 tag 而非 40 字元 SHA 引用（conditional：需上游 tag/分支被改指）
- **High** — 第 16 行 `some-org/deploy-action@main` 以 分支 而非 40 字元 SHA 引用（conditional：需上游 tag/分支被改指）
- **High** — `permissions: write-all`：GITHUB_TOKEN 取得全部 scope
- **Low** — job 未設 `timeout-minutes`（build）：卡住的步驟會燒到 360 分鐘的預設上限
- **Low** — 1 個 actions/checkout 未設 `persist-credentials: false`（zizmor artipacked）

**`uses:` 引用**

| 行 | 引用 | 種類 | 註解 | 解析結果 |
|---|---|---|---|---|
| 10 | `actions/checkout@v4` | tag |  | 未解析（--offline） |
| 16 | `some-org/deploy-action@main` | branch |  | 未解析（--offline） |

**`run:` 內插**

| 行 | 運算式 | 攻擊者可控 |
|---|---|---|
| 15 | `${{ github.event.pull_request.title }}` | **是** |

**未設 `timeout-minutes` 的 job**：`build`

### .github/workflows/docs-check.yml — None

**判定項目**

- 無

**`uses:` 引用**

| 行 | 引用 | 種類 | 註解 | 解析結果 |
|---|---|---|---|---|
| 39 | `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` | sha | v7.0.1 | 註解 tag v7.0.1：未解析（--offline） |
| 42 | `actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` | sha | v7.1.0 | 註解 tag v7.1.0：未解析（--offline） |

**`run:` 內插**

無。

### .github/workflows/governance.yml — None

**判定項目**

- 無

**`uses:` 引用**

| 行 | 引用 | 種類 | 註解 | 解析結果 |
|---|---|---|---|---|
| 26 | `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` | sha | v7.0.1 | 註解 tag v7.0.1：未解析（--offline） |
| 29 | `actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` | sha | v7.1.0 | 註解 tag v7.1.0：未解析（--offline） |

**`run:` 內插**

無。

### .github/workflows/mara-review.yml — None

**判定項目**

- 無

**`uses:` 引用**

| 行 | 引用 | 種類 | 註解 | 解析結果 |
|---|---|---|---|---|
| 72 | `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` | sha | v7.0.1 | 註解 tag v7.0.1：未解析（--offline） |
| 91 | `actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` | sha | v7.1.0 | 註解 tag v7.1.0：未解析（--offline） |
| 171 | `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9` | sha | v7.0.2 | 註解 tag v7.0.2：未解析（--offline） |
| 177 | `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9` | sha | v7.0.2 | 註解 tag v7.0.2：未解析（--offline） |
| 213 | `actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333` | sha | v8.0.2 | 註解 tag v8.0.2：未解析（--offline） |
| 217 | `github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934` | sha | v4.39.5 | 註解 tag v4.39.5：未解析（--offline） |
| 230 | `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` | sha | v7.0.1 | 註解 tag v7.0.1：未解析（--offline） |
| 234 | `actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` | sha | v7.1.0 | 註解 tag v7.1.0：未解析（--offline） |
| 295 | `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9` | sha | v7.0.2 | 註解 tag v7.0.2：未解析（--offline） |
| 315 | `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` | sha | v7.0.1 | 註解 tag v7.0.1：未解析（--offline） |
| 319 | `actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` | sha | v7.1.0 | 註解 tag v7.1.0：未解析（--offline） |
| 346 | `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` | sha | v7.0.1 | 註解 tag v7.0.1：未解析（--offline） |
| 350 | `actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` | sha | v7.1.0 | 註解 tag v7.1.0：未解析（--offline） |
| 373 | `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` | sha | v7.0.1 | 註解 tag v7.0.1：未解析（--offline） |
| 376 | `actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` | sha | v7.1.0 | 註解 tag v7.1.0：未解析（--offline） |
| 400 | `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9` | sha | v7.0.2 | 註解 tag v7.0.2：未解析（--offline） |

**`run:` 內插**

無。

### .github/workflows/osv-watch.yml — None

**判定項目**

- 無

**`uses:` 引用**

| 行 | 引用 | 種類 | 註解 | 解析結果 |
|---|---|---|---|---|
| 32 | `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` | sha | v7.0.1 | 註解 tag v7.0.1：未解析（--offline） |
| 35 | `actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` | sha | v7.1.0 | 註解 tag v7.1.0：未解析（--offline） |

**`run:` 內插**

無。

### .github/workflows/scorecard.yml — None

**判定項目**

- 無

**`uses:` 引用**

| 行 | 引用 | 種類 | 註解 | 解析結果 |
|---|---|---|---|---|
| 41 | `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` | sha | v7.0.1 | 註解 tag v7.0.1：未解析（--offline） |
| 44 | `actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` | sha | v7.1.0 | 註解 tag v7.1.0：未解析（--offline） |
| 62 | `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9` | sha | v7.0.2 | 註解 tag v7.0.2：未解析（--offline） |
| 70 | `github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934` | sha | v4.39.5 | 註解 tag v4.39.5：未解析（--offline） |
| 92 | `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` | sha | v7.0.1 | 註解 tag v7.0.1：未解析（--offline） |
| 95 | `actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` | sha | v7.1.0 | 註解 tag v7.1.0：未解析（--offline） |
| 109 | `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9` | sha | v7.0.2 | 註解 tag v7.0.2：未解析（--offline） |

**`run:` 內插**

無。

## 3. 建議修改（非 SHA 的 `uses:` → 完整 SHA；不直接改檔）

| workflow | 行 | 目前 | 建議改為 | 依據 | 備註 |
|---|---|---|---|---|---|
| `calib/samples/s3-django-orders/.github/workflows/ci.yml` | 9 | `actions/checkout@v4` | （無法解析；若為真實 action 需先確認來源） | 未解析（--offline） | fixture，刻意保留缺陷供 L0/L2 測試，不建議修改 |
| `calib/samples/s3-django-orders/.github/workflows/ci.yml` | 14 | `acme/deploy@master` | （無法解析；若為真實 action 需先確認來源） | 未解析（--offline） | fixture，刻意保留缺陷供 L0/L2 測試，不建議修改 |
| `fixtures/vuln-sample/.github/workflows/deploy.yml` | 10 | `actions/checkout@v4` | （無法解析；若為真實 action 需先確認來源） | 未解析（--offline） | fixture，刻意保留缺陷供 L0/L2 測試，不建議修改 |
| `fixtures/vuln-sample/.github/workflows/deploy.yml` | 16 | `some-org/deploy-action@main` | （無法解析；若為真實 action 需先確認來源） | 未解析（--offline） | fixture，刻意保留缺陷供 L0/L2 測試，不建議修改 |

**已固定 SHA 的引用：對照 tag 與最新版本**

| workflow | 行 | 引用 | 註解 tag 驗證 | 該 repo 目前最新 tag |
|---|---|---|---|---|
| `.github/workflows/docs-check.yml` | 39 | `actions/checkout@3d3c42e5aac5…` | 註解 tag v7.0.1：未解析（--offline） | 未解析 |
| `.github/workflows/docs-check.yml` | 42 | `actions/setup-python@6d4fd22b2046…` | 註解 tag v7.1.0：未解析（--offline） | 未解析 |
| `.github/workflows/governance.yml` | 26 | `actions/checkout@3d3c42e5aac5…` | 註解 tag v7.0.1：未解析（--offline） | 未解析 |
| `.github/workflows/governance.yml` | 29 | `actions/setup-python@6d4fd22b2046…` | 註解 tag v7.1.0：未解析（--offline） | 未解析 |
| `.github/workflows/mara-review.yml` | 72 | `actions/checkout@3d3c42e5aac5…` | 註解 tag v7.0.1：未解析（--offline） | 未解析 |
| `.github/workflows/mara-review.yml` | 91 | `actions/setup-python@6d4fd22b2046…` | 註解 tag v7.1.0：未解析（--offline） | 未解析 |
| `.github/workflows/mara-review.yml` | 171 | `actions/upload-artifact@cf430e030ddb…` | 註解 tag v7.0.2：未解析（--offline） | 未解析 |
| `.github/workflows/mara-review.yml` | 177 | `actions/upload-artifact@cf430e030ddb…` | 註解 tag v7.0.2：未解析（--offline） | 未解析 |
| `.github/workflows/mara-review.yml` | 213 | `actions/download-artifact@9000827ccba6…` | 註解 tag v8.0.2：未解析（--offline） | 未解析 |
| `.github/workflows/mara-review.yml` | 217 | `github/codeql-action/upload-sarif@915412ff23e8…` | 註解 tag v4.39.5：未解析（--offline） | 未解析 |
| `.github/workflows/mara-review.yml` | 230 | `actions/checkout@3d3c42e5aac5…` | 註解 tag v7.0.1：未解析（--offline） | 未解析 |
| `.github/workflows/mara-review.yml` | 234 | `actions/setup-python@6d4fd22b2046…` | 註解 tag v7.1.0：未解析（--offline） | 未解析 |
| `.github/workflows/mara-review.yml` | 295 | `actions/upload-artifact@cf430e030ddb…` | 註解 tag v7.0.2：未解析（--offline） | 未解析 |
| `.github/workflows/mara-review.yml` | 315 | `actions/checkout@3d3c42e5aac5…` | 註解 tag v7.0.1：未解析（--offline） | 未解析 |
| `.github/workflows/mara-review.yml` | 319 | `actions/setup-python@6d4fd22b2046…` | 註解 tag v7.1.0：未解析（--offline） | 未解析 |
| `.github/workflows/mara-review.yml` | 346 | `actions/checkout@3d3c42e5aac5…` | 註解 tag v7.0.1：未解析（--offline） | 未解析 |
| `.github/workflows/mara-review.yml` | 350 | `actions/setup-python@6d4fd22b2046…` | 註解 tag v7.1.0：未解析（--offline） | 未解析 |
| `.github/workflows/mara-review.yml` | 373 | `actions/checkout@3d3c42e5aac5…` | 註解 tag v7.0.1：未解析（--offline） | 未解析 |
| `.github/workflows/mara-review.yml` | 376 | `actions/setup-python@6d4fd22b2046…` | 註解 tag v7.1.0：未解析（--offline） | 未解析 |
| `.github/workflows/mara-review.yml` | 400 | `actions/upload-artifact@cf430e030ddb…` | 註解 tag v7.0.2：未解析（--offline） | 未解析 |
| `.github/workflows/osv-watch.yml` | 32 | `actions/checkout@3d3c42e5aac5…` | 註解 tag v7.0.1：未解析（--offline） | 未解析 |
| `.github/workflows/osv-watch.yml` | 35 | `actions/setup-python@6d4fd22b2046…` | 註解 tag v7.1.0：未解析（--offline） | 未解析 |
| `.github/workflows/scorecard.yml` | 41 | `actions/checkout@3d3c42e5aac5…` | 註解 tag v7.0.1：未解析（--offline） | 未解析 |
| `.github/workflows/scorecard.yml` | 44 | `actions/setup-python@6d4fd22b2046…` | 註解 tag v7.1.0：未解析（--offline） | 未解析 |
| `.github/workflows/scorecard.yml` | 62 | `actions/upload-artifact@cf430e030ddb…` | 註解 tag v7.0.2：未解析（--offline） | 未解析 |
| `.github/workflows/scorecard.yml` | 70 | `github/codeql-action/upload-sarif@915412ff23e8…` | 註解 tag v4.39.5：未解析（--offline） | 未解析 |
| `.github/workflows/scorecard.yml` | 92 | `actions/checkout@3d3c42e5aac5…` | 註解 tag v7.0.1：未解析（--offline） | 未解析 |
| `.github/workflows/scorecard.yml` | 95 | `actions/setup-python@6d4fd22b2046…` | 註解 tag v7.1.0：未解析（--offline） | 未解析 |
| `.github/workflows/scorecard.yml` | 109 | `actions/upload-artifact@cf430e030ddb…` | 註解 tag v7.0.2：未解析（--offline） | 未解析 |

## 4. zizmor 結果（SARIF）

未執行：zizmor 不在 PATH。安裝方式：`pip install zizmor` 或 `cargo install zizmor`，再重跑本腳本。
## 5. 驗收自檢

- 每個 workflow 都有一列：7 個檔案、7 列。
- 每個非 SHA 引用都有建議 SHA：0 / 4（未解析者為不存在的 fixture action）。
- Critical 項目在表格最上方：是。

