# DEPENDENCIES（依存関係）

NIKKE DFIR Toolkit は、Windows に最初から入っている機能だけで動きます。**利用者が追加でインストールするソフトウェアはありません。** 配布物に入っているのは、PowerShell のスクリプト、CMD ファイル、テキストだけです（GUI の画像を同梱する場合は、その画像も入ります）。第三者のプログラム（DLL、EXE など）は入っていません。

## 1. 動作環境
- Windows 10 または Windows 11（64 ビット）
- Windows PowerShell 5.1（Windows に付属するもの）
- .NET Framework 4.x（Windows に付属するもの）
- SRUM の取得（SRUM B）を使う場合は、管理者の承認が必要です。

## 2. 実行時に使う Windows の機能（配布物には含めず、再配布もしません）
| 機能 | 用途 |
|---|---|
| Windows PowerShell 5.1 と、その標準モジュール（Microsoft.PowerShell.Utility / Management / Security、CimCmdlets） | 全体の実行環境、基本のコマンド |
| DnsClient、NetTCPIP、ScheduledTasks、Get-WinEvent | DNS キャッシュ、通信の状況、タスク、イベントの記録の収集 |
| WMI / CIM（Win32_Volume、Win32_Process、Win32_Service、Win32_ShadowCopy、Win32_ShadowStorage） | ボリューム、プロセス、サービス、ボリュームシャドウコピー |
| wevtutil.exe | イベントログの書き出し |
| vssadmin.exe | ボリュームシャドウコピーの writer の確認（SRUM B） |
| cmd.exe | GUI から CLI を起動する |
| Shell.Application（COM） | フォルダを選ぶ画面 |
| .NET Framework のクラスライブラリ | ハッシュの計算、ファイル、プロセス |
| System.Windows.Forms、System.Drawing、インストール済みのフォント | GUI（フォントは名前で指定するだけで、同梱しません） |
| Add-Type（.NET Framework の C# コンパイラ） | Windows API の宣言（SRUM A、SRUM B） |

## 3. 呼び出している Windows の API（再配布しません）
| DLL | 関数 | 用途 |
|---|---|---|
| kernel32.dll | QueryDosDeviceW | ドライブの種類の確認（SRUM A） |
| kernel32.dll | FindFirstFileW、FindNextFileW、FindClose、CreateFileW（読み取りのみ） | シャドウコピーの中のファイルを読む（SRUM B） |
| esent.dll | Jet API の読み取り系 | SRUM のデータベースを読む（SRUM A） |

## 4. 第三者のコード（THIRD_PARTY_NOTICES.md を見てください）
| 名称 | 場所 | ライセンス |
|---|---|---|
| SuperFastHash（Paul Hsieh）を PowerShell に訳したもの | parser/src/CodeCache.psm1 の Get-NikkeSuperFastHash | Paul Hsieh OLD BSD license |

## 5. 開発・試験・ビルドで使うもの（配布物には含めません）
| 名称 | 用途 | 時期 |
|---|---|---|
| Python 3（標準ライブラリだけ） | 静的な検査、配布パッケージの生成 | 開発時、ビルド時 |
| esent.dll の書き込み系 API | 試験用の合成データベースの作成 | 試験時 |
| user32、コンソール API、UI Automation | 起動画面の試験（試験のときだけ DLL を生成し、配布物には入れません） | 試験時 |
| System.IO.Compression | 単体キットの ZIP の作成 | ビルド時、試験時 |
| GitHub Actions（actions/checkout、windows-latest、PowerShell 7） | 自動試験 | 試験時 |
| Visual Studio Code の推奨拡張 | 開発環境 | 開発時 |

試験の枠組み（Pester など）は使っていません。試験は、独自の実行スクリプトで行っています。
