# NIKKE DFIR STEP 2 — Sprint C0：B0 ケースの読み込みと Assess への受け渡し

B0 Collector（v0.2.1-rc1）の保全ケースをオフラインかつ読み取り専用で読み込み、Assess 判定エンジンの入力（`nikke-dfir-assess-input/0.1`）を作る準備段階の実装です。

- **実際の保全データは使っていません。** テストは、Collector のコードから導いた形式の合成ケースだけを使います。ケースはテストの実行時に一時フォルダに作り、終了時に削除します。
- **感染疑いの PC では実行しません。** Collector も、NIKKE Launcher も、検体も起動しません。ネットワークにもアクセスしません。
- ケースの完全性（ルートハッシュ、索引の構文、索引の内容、コピーのハッシュ）が 1 つでも確認できない場合、完全な陰性の根拠を Assess に渡しません（C0-R01）。
- 形式が未確認のログやキャッシュの中身（debug.log、tinyget、Code Cache のヘッダー、HTTP Cache、LevelDB、TransportSecurity）は、まだ解析しません。これらは `indeterminate`（解析していない）として Assess に渡します。そのため C0 では **X0 になりません**。

## 構成
| パス | 内容 |
|---|---|
| `src/B0Case.psm1` | `Read-NikkeB0Case`：ケースの検証、ルートハッシュと case index、manifest の解決（移動したケースや名前を変えたケースにも対応）、別名の帰属。ほかに `Get-NikkeCodeCacheEntryName` と `Get-NikkeHstsHostKey`（設計の導出式を再現する純粋関数） |
| `src/B0ToAssess.psm1` | `ConvertTo-NikkeAssessInput`（純粋関数）：B0 のカバレッジを設計の列挙値に読み替える。「収集」と「解析」を分けて扱い、Assess の入力と、許可リストで構成したパーサーレポートを作る |
| `tests/B0Fixture.ps1` | 合成 B0 ケースの生成器（rc1 の配置、manifest、index、SUMMARY） |
| `tests/Test-B0Parser.ps1` | テスト（PASS / FAIL / PENDING / SKIP を区別して数える） |
| `tests/Invoke-ParserMutationCheck.ps1` | ミューテーションテスト（既知の誤った判定を 25 件埋め込み、すべて検出されることを確かめる） |

設計・作業の文書（形式の調査、受け渡しの条件、変更票、状態と計画）は内部の文書で、公開セットには含まれません。

## 使い方
```powershell
# テスト（64 ビットの Windows PowerShell 5.1。一般ユーザーで実行できる。PowerShell 7.5 以降でも動く）
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\parser\tests\Test-B0Parser.ps1
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\parser\tests\Invoke-ParserMutationCheck.ps1

# モジュールとして（安全な開発環境で、保全済みのコピーに対して使う。感染疑いの PC では使わない）
Import-Module .\parser\src\B0Case.psm1, .\parser\src\B0ToAssess.psm1, .\assess\src\Assess.psm1
$m = Read-NikkeB0Case -CaseRoot 'E:\cases\NIKKE_B0_20261108T010203Z_0a1b2c3d' -ExternalRootHash '<ケースとは別の手段で控えた case_index_sha256>'
$b = ConvertTo-NikkeAssessInput -Model $m
Invoke-NikkeAssess -InputObject $b.AssessInput -Ledger (Get-Content .\assess\config\ioc-ledger.json -Raw -Encoding UTF8 | ConvertFrom-Json)
```

- `Read-NikkeB0Case` が返す内部モデルには、ケース内の相対パスやファイル名が含まれます。共有してはいけません。
- 共有の候補になるのは `AssessInput` と `Report` だけです。どちらも許可リストで構成されています。
