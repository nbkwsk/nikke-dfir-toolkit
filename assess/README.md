# NIKKE DFIR STEP 2 — Sprint A: Assess 判定エンジン

STEP 2計画v1.1「段階A」の実装。**事前に構成された検出所見（§0.3aの規範レコード）とスコープ情報から**、命題別の集約、XU/X0/X1〜X4、`assessment_reason`、`coverage_warning`、推奨行動コードを決める純粋関数です。

- **PCを調べるツールではありません。** ファイル・レジストリ・ネットワーク・プロセスにアクセスしません（`ENG-P01`でASTの許可リスト検査）。
- 感染疑いPCや実際の保全データは使っていません。テストはすべて合成Fixtureです。
- Parser（debug/tinyget/Code Cache/HSTS/LevelDB）とEnvironment試験は**未着手**です。

## 構成

| パス | 内容 |
|---|---|
| `src/Assess.psm1` | `Invoke-NikkeAssess`（判定）、`Test-NikkeAssessLedger`、`Get-NikkeAssessEnum`、`Get-NikkeAssessCatalog` |
| `config/schema.json` | §0.3の閉じた列挙値と入出力契約 |
| `config/ioc-ledger.json` | 固定`check_id`/`finding_code`、命題、上限強度、出典区分 |
| `config/README.md` | 最小JSON形式と台帳ルール |
| `tests/Test-Assess.ps1` | Pester不要のテストランナー（失敗時は終了コード1）。**内部開発用の試験で、公開セットには含まれません** |
| `tests/fixtures/*.json` | `ConvertFrom-Json`経路の合成Fixture |
| `tests/golden/fixture_digests.json` | Fixture出力の正規化ダイジェスト（PS5.1／7照合用） |
| `tests/Invoke-MutationCheck.ps1` | ミューテーション検査。**内部開発用の試験で、公開セットには含まれません** |
| `src/AssessJson.psm1` | `ConvertFrom-NikkeAssessJson`：日付を文字列のまま読むJSONリーダー（PS5.1／7.5以降で同一の入力） |
| `Invoke-Assess.ps1` | 入力JSON 1件を判定してstdoutにJSON（ASCIIのみ）を出す薄いCLI。書き込みなし。ローカルのFileSystemパスのみ（UNC・プロバイダー修飾UNC・ネットワークドライブ・リパースポイント・非FileSystemプロバイダーを拒否）。終了コード：0=成功、2=パス拒否、3=入力読取不可／JSON不正、4=台帳不正、5=内部エラー／未対応PowerShell。標準エラーには固定コードだけを出す |
| `tests/Test-AssessCli.ps1` | CLIの子プロセステスト（終了コード、標準出力、標準エラーの漏洩） |
| `tests/Invoke-FuzzCheck.ps1` | 固定シードの性質テスト（決定性、順序非依存、秘密値非出力、X3/X4、致命的不足でX0なし、陽性維持、スキーマ適合、JSON経路一致、計算量）。出力ダイジェストをPS5.1／7で照合 |
| `tests/SchemaCheck.ps1` | 依存なしの出力スキーマ型検査器と正規化JSON |

設計v1.3.1との差分の記録（変更票）と、試験の一覧との対応表は内部の文書で、公開セットには含まれません。

## 使い方

```powershell
# テスト（64-bit Windows PowerShell 5.1、一般ユーザーで可）
# （tests/Test-Assess.ps1 は内部開発用の試験で、公開セットには含まれません）
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\assess\tests\Test-AssessCli.ps1
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\assess\tests\Invoke-FuzzCheck.ps1

# 入力JSON 1件の判定
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\assess\Invoke-Assess.ps1 -InputPath .\assess\tests\fixtures\x0_phase1_contact.json

# モジュールとして
Import-Module .\assess\src\Assess.psm1
$ledger = Get-Content .\assess\config\ioc-ledger.json -Raw -Encoding UTF8 | ConvertFrom-Json
Invoke-NikkeAssess -InputObject $inputObject -Ledger $ledger
```

`-ExecutionPolicy RemoteSigned`は、そのPowerShellのプロセスだけに効く指定です（PCの設定は変えません）。インターネットから入手した印（MOTW）の付いた署名のないスクリプトは、RemoteSignedでは実行されません。

## 判定の要点（§4.3bを上から評価）

1. `exfiltration_content=observed` → X4
2. X3：**現行版ではFail-Closed（返さない）**。§4.3bは同一端末・SID・時刻・プロセス／セッションの相関を要求するが、現行入力モデルでは証明できないため、`check_id`/`implied_by`の一致では昇格しない（errata E-04、相関モデルは提案のみ）。収集＋送信所見はX2とし、送信所見は独立して保持・表示する
3. `collection>=probable` → X2（名前だけの`suspected`は不可）
4. `agent_execution` / `agent_stage_reached` / `persistence_install` のいずれか`>=probable`、または攻撃固有DLLの信頼できるロード記録（`persistence_load>=probable`かつ`load_observed`、Q-01）→ X1（根拠ごとに文言を分け、Lua実行・完全起動・流出を断定しない。DLLロードから`agent_execution`は推論しない）
5. 攻撃特有のE2以上・`suspected`以上の所見（`payload_download`, `agent_stage_reached`, `agent_execution`, `persistence_*`, `collection`, `c2_contact`, `upload_observed`, `exfiltration_content`, 攻撃特有の`cleanup`）→ XU/`suspicious_unresolved`
6. §4.3aの最低条件を満たさない → XU/`coverage_insufficient`
7. それ以外 → X0/`not_detected_within_scope`（Phase 1接触があれば「接触痕跡あり・第2段階以降は未検出」と表示）

陽性（X1以上）はカバレッジ不足でもXUへ下げず、`coverage_warning=true`を付けます。

送信の表示（Q-07）：攻撃固有の送信所見があり収集との相関が未成立なら、X1・X2・XUで「相関未検証・外部送信は未確定」を表示します。SRUMの送信量・HSTS・WFP許可などの弱い通信所見は「これだけでは外部送信の証拠にならない」と別に表示し、送信の痕跡としては扱いません。

X0を禁止する追加条件（PR #2レビューA-03／A-04、errata §7）：`verified_*`根拠なのに`verified_first_use_utc`が欠落・null・形式不正（`PERIOD_START_TIME_UNVERIFIED`、日時は補完しない）。`partial`のうち許可リスト（`compressed_unparsed`、findingは`source_kind`が`leveldb`/`http_cache`かつ`detected`/`not_detected`、Core scopeは`local_storage`のみ。A-05）以外のもの（`parser_error`、`limit_reached`、`indeterminate`等）。

入力 0.2（errata CR-A-13、§12）：X0 を返すのは、入力 0.2 で次がすべて確認できた場合だけです。索引と SUMMARY の両方の外部ハッシュが一致していること、ケースの完全性（索引、コピー、manifest、issue、Collector のバージョン）、収集の完了（中断なし、10 工程すべて完了）。0.1 の入力は受理しますが、X0 にはなりません。証拠の完全性を確認できない E3/E4 の所見は E2 として評価し、元の等級は `input_evidence_grade` に残します。

## 実行結果（2026-11-07）

| 環境 | 結果 |
|---|---|
| Windows 10 Pro 19045 / Windows PowerShell 5.1.19041 x64 / FullLanguage / 一般ユーザー（ローカル、2026-11-08） | Test-Assess **135ケース PASS=134 FAIL=0 PENDING=1 SKIP=0**（PENDING＝T34のX3受入、PASSに数えない）。Test-AssessCli 15件 PASS=14 SKIP=1（ネットワークドライブ）。Fuzz 120ケース×10性質 失敗0。ミューテーション21件すべてKILLED |
| PowerShell 7（ローカル） | **未実施**（未導入） |
| GitHub Actions `windows-latest`（Windows NT 10.0.26100）/ Windows PowerShell 5.1.26100 | 上記と同じ結果（run 42426619263、commit 0b24e55、2026-11-08）。ミューテーション21/21 KILLED（5.1のジョブで実施） |
| GitHub Actions `windows-latest`（Windows NT 10.0.26100）/ PowerShell 7.6.9 | Test-Assess・CLI・Fuzzとも同じ結果。Fixture 9件の正規化出力ダイジェスト（ENG-X01）とFuzz 120ケースの出力ダイジェストがPS5.1と一致 |
| Windows 11 / 32-bit / 制約言語モード / 別ユーザー / PowerShell 6.0〜7.4 | **未実施**（6.0〜7.4はJSONリーダーとCLIが拒否する仕様） |

ミューテーション検査（`tests/Invoke-MutationCheck.ps1`。内部開発用の試験で、公開セットには含まれません）：（一時フォルダのモジュールのコピーに既知の誤判定を入れ、テストが失敗することを確認する。本体は変更しない）。

PS5.1／7の同一性：`tests/golden/fixture_digests.json`にPS5.1で生成した正規化出力のSHA-256を固定し、両版で照合する（ENG-X01）。

全ケース共通の不変条件：2回実行で同一出力（決定性）、出力の全文字列が許可リスト内（列挙値・台帳コード・別名・UTC時刻・固定文言）、秘密値の模擬文字列が出力に現れない、禁止表現（「流出確定」「未感染」「すべてのIOC未検出」等）を含まない、レベルと`assessment_reason`の整合、X0に致命的なカバレッジ不足がない、X1未満で再構築を勧めない。

## 既知の限界

- 判定の正しさは入力所見の正しさに依存します。Parserが未実装のため、実アーティファクトからの所見生成は未検証です。
- IOC台帳は網羅的ではありません。本実装で再検証した項目はありません（`validation_status`は`reported`/`unverified`）。
- 文言（日本語）は暫定の固定文です。利用者テストは未実施です。
- 対象SIDの照合（所見のSIDと実行アカウントの一致）はスコープ入力に委ねています（`target_scope_status`）。
- v1.3.1との差分は内部の文書（変更票）で管理しています（採否保留。公開セットには含まれません）。
