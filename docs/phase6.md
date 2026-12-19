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

## 6D　離線負載與復原演練

在 Linux、Python 3.12，以 ec18a93 加上本階段的負載測試執行。每次作業依序模擬讀取逾時、HTTP 503、
成功回應，寫入同一報告目錄，每批完成後檢查最新發布識別碼、摘要及所有必要檔案內容。
每 15 秒以 ps 取樣程序的常駐記憶體與平均 CPU 使用率。8 與 16 執行緒測試和長測初期重疊，吞吐量不宜直接比較。

| 執行緒 | 持續時間 | 作業數 | 模擬請求數 | 每秒作業 | 常駐記憶體取樣峰值 | 平均 CPU |
|---:|---:|---:|---:|---:|---:|---:|
| 8 | 15 分鐘 | 99,040 | 297,120 | 110.04 | 100.86 MiB | 20.8% |
| 16 | 15 分鐘 | 169,408 | 508,224 | 188.20 | 119.58 MiB | 36.4% |
| 32 | 8 小時 | 8,532,096 | 25,596,288 | 296.25 | 194.97 MiB | 62.5% |

三組皆通過。長測第 1、4、8 小時常駐記憶體約 170、190、195 MiB，增長趨緩，仍須追蹤。
測試未連線外部服務，不能據以推算正式吞吐量或排除記憶體洩漏。72 小時列為延伸驗證。

    MARA_SOAK_WORKERS=32 MARA_SOAK_SECONDS=28800 python -m pytest -qs tests/test_operational_recovery.py
    MARA_SCALE_LINES=1000000 python -m pytest -qs tests/test_report_recovery.py

合成 Python 檔案各 1,000 行，量測讀取及建立審查內容的時間。10 萬行全數讀取約 0.14 秒。
100 萬行約 1.21 秒，因 1,600 萬字元限制納入 640 個檔案、略過 360 個，正確標為不完整。
這是內容整理的測試，未執行百萬行的模型審查。

### 備份與還原

停寫後在受控主機使用可信目錄。來源不得由外部人員寫入，目的路徑須不存在。先加密保存備份，
將輸出的 SHA-256 另存於獨立受保護的紀錄。還原時從該紀錄取得 RECEIPT，驗證成功後才切換讀取路徑。

    python scripts/report_recovery.py backup out/review /secure/backup/review-01
    python scripts/report_recovery.py restore /secure/backup/review-01 out/recovered --sha256 "$RECEIPT"

模擬 ENOSPC 與子程序突然結束後，殘缺報告未獲採認。從本機備份還原上一份完整小型報告均約 2 毫秒。
復原點為最後備份的發布批次，未備份的後續批次須重跑。若失敗，隔離目的目錄並改用全新目錄重試。
此工具僅複製報告及發布紀錄。權重、稽核與工單資料庫、憑證須分開備份，依平台規範管理。
另以 git bundle create project.bundle work 備份完整提交歷史，重新複製後通過 git fsck 與檔案樹比對。

## 6E　多模型效益與成本

### 歷史實測

從[十月](calibration-2026-10-08.md)與[十二月](calibration-2026-12-08.md)真實模型校準報告第 1 節，
按家族加總各 CWE 的 TP、FP、FN，以 2TP / (2TP + FP + FN) 重算 F1。兩期各使用同一組五個合成樣本的 51 筆標記。

| 家族 | 十月 TP／FP／FN | 十二月 TP／FP／FN | 十月 F1 | 十二月 F1 | 變化 |
|---|---|---|---:|---:|---:|
| Anthropic | 42／52／9 | 41／54／10 | 0.5793 | 0.5616 | −0.0177 |
| Gemini | 28／20／23 | 28／18／23 | 0.5657 | 0.5773 | +0.0116 |
| GLM | 41／60／10 | 39／72／12 | 0.5395 | 0.4815 | −0.0580 |

GLM 的誤報從 60 增至 72，應優先重測。缺逐案配對預測、真陰性、實際費用與重複試驗，
無法據此計算誤報率、判定版本造成退化或證明多模型優於單一模型。

### 比較協定

    mkdir -p scratch
    python scripts/panel_experiment.py --example > scratch/example.json
    python scripts/panel_experiment.py --input scratch/example.json > scratch/comparison.json
    python scripts/panel_experiment.py --input /secure/observed.json --check > scratch/observed-result.json

以範例作為資料格式。正式資料的 source 使用 observed，labels 以不重複的案例代號對應專案、主要語言、
布林真值及獨立人工覆核證據編號。固定資料集後再收集預測，不將真值交給模型。同源衍生專案用相同代號。
baseline 和 candidate 填入不同的不可變版本識別碼。runs 按版本分組，各版依相同順序收集至少三輪獨立測試。
每輪涵蓋完整資料集，案例順序不限。模型家族代號固定，更新前後以版本紀錄映射實際模型。
每種方法每案均須記錄分攤後的美元費用與毫秒延遲，含重試與人工成本，避免重複計入整次審查費用。
配對順序、證據真實性、費用與身分須由外部覆核。報告內含案例代號，應限制讀取權限。

至少 500 案、20 個專案、5 種主要語言，各語言至少兩個專案。按各語言內專案代號 SHA-256 排序，
取前五分之一（無條件進位）整個專案作保留集。保留案例不足兩成或缺任一類真值均拒絕。
應在調參前凍結分組，保留集不參與調整。報告只計入保留集。各輪分別列出條件錯誤相關性與配對 F1 區間，
再比較各輪指標平均值。區間按案例重抽，未校正同專案相關性，勿視為跨專案顯著性證明。
誤報率分母包含所有真陰性標記案例，棄權另列並同時檢查覆蓋率。每個正確命中的成本為總費用除以 TP。
加上 --check 時，合成資料、未定義指標或任一方法的平均指標變差均回傳 1。微小波動也會提醒，需人工判讀。

### 合成流程驗證

固定種子 647，500 案、25 個模擬專案、五種語言代號、兩版各三輪，保留五個專案共 100 案。
輸入 SHA-256 為 bdc32f07b5931f82369cbedc265abea63b350e150828640dbd2a9b80f8129899。重跑結果逐位元組一致。
十種方法含三個單一家族、三個家族分別與靜態工具聯集、靜態工具、多數決、評審及評審加人工。
以下僅選列部分結果。美元、延遲、模型輸出與人工判斷均為模擬，人工判斷直接使用真值以驗證計算。

| 方法 | 基準精確率 | 召回率 | 誤報率 | 判定覆蓋率 | 基準 F1 | 候選 F1 | 每輪模擬美元 |
|---|---:|---:|---:|---:|---:|---:|---:|
| 靜態工具 | 0.6971 | 0.6467 | 0.2800 | 1 | 0.6701 | 0.6701 | 0.10 |
| 單一家族 a | 0.7932 | 0.8467 | 0.2267 | 1 | 0.8154 | 0.4892 | 1 |
| 工具與 a 聯集 | 0.6804 | 0.9467 | 0.4467 | 1 | 0.7911 | 0.7041 | 1 |
| 多數決 | 0.8934 | 0.9467 | 0.1133 | 1 | 0.9191 | 0.5725 | 1 |
| 評審 | 0.9750 | 0.5133 | 0.0133 | 0.5233 | 0.6664 | 0.3975 | 4 |
| 評審加人工 | 0.9868 | 0.9933 | 0.0133 | 1 | 0.9900 | 0.9402 | 8 |

刻意讓候選版本的兩個家族共同漏報部分正例，成功偵測退化。這些數字不能用於採購或發布決策。
尚待取得獨立標記的真實資料、實際端點與帳單後，依上列協定重新驗收。

## 6F　一次發布的獨立核准

正式流程要求平台在受保護的 main 進入 production 等候核准時，提供本次執行專屬的唯讀檔案。
由獨立管理者維護 /etc/mara/approval-trust.toml。其 [approver] 表含 login（核准人的 GitHub 帳號）、
identity（簽章憑證的精確身分）、issuer（OIDC 簽發者）、active（布林值）及 sha256（本次登錄檔摘要）。
平台須核實身分與帳號對應，限制管理權並提供即時撤銷，禁止由受審專案設定。核准人不得是觸發或重跑者。

在原 /etc/mara/approvals.toml 新增 [release] 表。repository、commit、run、attempt 分別為 GitHub 的
儲存庫全名、完整提交雜湊、執行編號與重跑序號，均為字串。approver 須符合上述 login。
issued、expires 使用含時區的 TOML 日期時間，有效期不超過 24 小時。config、tools、models 為核准工作區
config/mara.yaml、sbom/tools.cdx.json 與設定指定的模型清單檔案 SHA-256。使用獨立簽署環境執行下列命令。

    .mara-tools/bin/cosign sign-blob --bundle approvals.toml.sigstore.json approvals.toml

將簽章與登錄檔一同部署至 /etc/mara。工作流程先驗證簽署人與登錄檔，保留摘要，
再驗證工具清單與治理證據。正式審查在執行前後核對簽章、期限、執行身分與檔案摘要。
撤銷時由管理者設定 active = false 並停止進行中的部署。更換提交或重新執行須重新簽署。
平台須以儲存庫、執行編號及重跑序號作為唯一鍵，原子登記已使用的核准，拒絕同一次執行重複部署。
正式審查成功時產生 approval-receipt.json，平台須驗證其報告及核准摘要並存入獨立唯讀稽核儲存區。
收據本身沒有獨立簽章，不可單獨授權發布。實際的身分管理、稽核保存及一次性登記由平台驗收。

## 6G　安裝與回復

依[安裝指南](../INSTALL.md)用 CPython 3.12 安裝。平台矩陣在不同的中文空白路徑第一次安裝、離線重建、
執行無金鑰示範，解除安裝第二個環境的 MARA 後，確認第一個仍可啟動。Linux 另以兩份原始碼及各自獨立的
虛擬環境切換 0.21.59、0.21.60、0.21.59，驗證版本回復。離線模式仍須預先備妥平台相符的安裝檔。

Windows 首次驗證發現，使用 Python 隔離模式時，重新導向的輸出可能使用 CP1252，無法印出中文路徑。
命令列現在於執行命令前將重新導向的文字串流切換為 UTF-8。接收端應以 UTF-8 讀取。

### 大型專案容量與費用預估

先在設定檔既有的 `limits` 下設定 `max_repository_chars: 32000000` 和 `max_exchanges: 4000`，
再執行下列命令。請依預算調整，範例值並非保證足夠。

```sh
python scripts/review_plan.py --config config/mara.mock.yaml --target fixtures/vuln-sample
```

工具只列統計，不呼叫模型。整個專案經遮罩後預設保留 1,600 萬字元，最多可設定 6,400 萬。
增量重讀沿用同一限制。單檔 200,000 位元組與每批 400,000 字元的限制仍有效。
空集合、遺漏或初始請求超出限制時結束碼為 2。排除的檔案另計，請確認排除範圍。
百萬行合成樣本預設納入 640 檔、遺漏 360 檔。調高至 3,200 萬後，1,000 檔分成 84 批，
範例設定每批 34 次，共預估 2,856 次初始請求。後續投票、重試與費用另計。
內容仍保留在記憶體，字元數不等於記憶體占用量或模型詞元數。此測試僅驗證分批及涵蓋率。

## 6H　正式環境驗收

**暫緩上線。** 2026-12-19 查核時，受保護的 main 仍為 3139ccb。GitHub 查詢 production 環境回傳
404，列舉自管執行器回傳 403，無法證明環境與執行器群組已妥善配置。本機沒有正式平台程式、
提升版本的程式、外部信任政策與核准清單。對乾淨的 33e6b59 副本執行預檢，缺少核准清單時回傳 1，
沒有建立報告目錄。測試替身涵蓋驗證成功及核准、工具簽章、政策、再次核准失敗的路徑。

| 負責人 | 上線前應補齊的證據 |
|---|---|
| GitHub 管理者 | 核對 production 環境審核者、禁止自行核准、只允許受保護的 main，確認 mara-production 群組隔離及工作流程權限 |
| 平台與核准人 | 安裝獨立受管的 MARA 與提升版本程式，配置信任政策、具簽章的外部核准清單、工具及模型清單，驗證撤銷、單次使用及收據保存 |
| 資安與法遵 | 核定政策與訓練紀錄，逐項修補或核准 Semgrep 6 項與 CyberSecEval 8 項例外，啟用 PSIRT 並演練通報 |
| 模型與營運團隊 | 補齊 GLM 權重雜湊、授權、來源與簽章，演練冷備切換、季度安全評測、分階段導入、工單同步與裁決回寫 |

企業治理檢查通過 G-2、3、5、6、9，失敗 G-1、4、7、8、10、11、12、13，G-14 待人工判讀。
可先用 `python scripts/governance_check.py --profile enterprise --out /tmp/governance.md` 重驗。
模型清單未強制驗證時即使命令成功，也不符合正式門檻。

在可信任的執行器依 production.yml 準備獨立工作區、執行批次環境變數及已驗證的核准摘要後，
於 MARA_HOME 內執行下列命令。預檢會驗證輸出路徑但不會建立目錄、呼叫模型、寫入核准收據或部署。

```sh
./python scripts/review_gate.py preflight --config config/mara.yaml \
  --commit "$GITHUB_SHA" --target "$GITHUB_WORKSPACE" --out "$RUNNER_TEMP/review"
```

預檢成功僅表示通過審查前置條件。仍須由受保護的正式工作流程重新查驗所有證據、驗證套件索引、
執行真實模型審查，並核對報告與核准收據。不同執行批次或重跑須重新核准。
