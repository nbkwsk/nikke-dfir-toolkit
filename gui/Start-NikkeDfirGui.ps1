#requires -Version 5.1
<#
NIKKE DFIR Toolkit v1.0 RC1 - simple GUI (unofficial tool). PM-EI-GUI-UX-002: every normal step is done in this window (gui-v1).
The GUI never collects, analyses, judges infection or elevates. It is a front end of the ONE launcher of the kit:

  1. The user picks a mode ONCE on the first screen. The GUI checks the launcher pair (Start-NikkeDfir.ps1 + NIKKE_DFIRを起動.cmd):
     both SHA-256 values must be ONE approved pair of the same build (GuiApprovedLauncherSha); a mixed or unknown pair is refused.
  2. It starts "<kit>\NIKKE_DFIRを起動.cmd --gui-v1" through cmd.exe of the Windows system folder (/d /e:on /v:off /s /c), without a window
     of its own, with stdin / stdout / stderr connected to this GUI. No elevation verb, no SendKeys, no keystrokes fed to any console.
  3. gui-v1: the launcher writes one JSON object per line ('@NIKKEGUI1 ' + ASCII JSON) and asks; this GUI shows each question as a
     screen (buttons, check box for warnings and consents, folder selection, period) and answers with one JSON line. Every value is
     checked again by the launcher; the GUI never decides what is safe. Japanese console text is never parsed: decisions use fixed ids /
     answer tokens only; the launcher's texts are shown as they are (warnings and consents ON the question screen, never only in details).
  4. Reading is asynchronous (WinForms timer polls ReadLineAsync), lines longer than GuiMaxLine or outside the protocol end the
     connection: the GUI closes the launcher's input (the launcher then answers every later question with its safe answer, so nothing
     new starts) and waits for its end. Nothing is ever killed. While the launcher runs, a normal close of this window is refused.
  5. The result screen comes from the launcher's 'result' line (fixed words). Exit 0 alone is never "success": complete / partial /
     failed / not evaluable / clean-up not confirmed / not started / unknown are kept apart. A new run from the same window is allowed
     only when the launcher confirmed that nothing was started.
Kept from the I FINAL-LOGO GUI: banner check (pinned SHA-256, PNG checks before decoding), layout width adaptation, environment checks,
single-instance mutex, fixed result texts without paths in the support dialog.
Safety: no network, no elevation, no Invoke-Expression, no Add-Type of source code, no file writes, no deletion, no process termination.
Files read: the launcher pair, gui\assets\banner.png (checked before decoding). Folders opened only on this PC (local, no reparse point).
Execution policy: this file sets none; the starter .cmd decides (see its header).
QF3 (PM-I-RC1-QF3-GUI-UX-AUTO-001, H FINAL d50d7c33 + R1 1766f9f3 + ADDENDUM-01 + E SUPPLEMENT_01): GUI-only wording, paragraphs, layout and input assistance (period time zone, SRUM source text,
evidence-preservation question, equal answer buttons on the SRUM source screen). gui-v1, question ids, answers and their order, the
approved launcher pairs, result categories and every safety rule are unchanged.
#>
Set-StrictMode -Version 2.0
$ErrorActionPreference='Stop'

# ================================================================ state / fixed data
function Initialize-GuiState {
    $script:GuiVersion='NIKKE DFIR Toolkit v1.0 RC1'
    $script:GuiRoot=$PSScriptRoot
    $script:GuiLauncherCmdName='NIKKE_DFIRを起動.cmd'
    $script:GuiLauncherPs1Name='Start-NikkeDfir.ps1'
    $script:GuiMockMarker='MOCK_LAUNCHER_NOT_REAL.txt'
    $script:GuiStarterName='NIKKE_DFIR_GUIを起動.cmd'
    $script:GuiEnvName='NIKKE_DFIR_GUI_MODE'   # old env-v1 name: always cleared, never used
    $script:GuiProtocolToken='--gui-v1'
    $script:GuiLinePrefix='@NIKKEGUI1 '
    $script:GuiMaxLine=65536
    # U-3: the approved launcher builds. Key '<Start-NikkeDfir.ps1 SHA-256>|<NIKKE_DFIRを起動.cmd SHA-256>' -> build of that pair
    # (product / acceptance / review). The launcher's 'hello' must name the same build. Filled with the values of THIS integration.
    $script:GuiApprovedLauncherSha=@{
        '837d0d3c8ab53ad95afd28e8859e7c536d6449105b740e8ea38ab39a7e9fc635|b03d929e2f08e89042a7d5c1073812ec54e60328b30fbb3fdfbc715db86891cb'='product'
        'fa6548d4c4849e35dd710bdd94bddde8bd4088c2670350b01f74e725e0bf4520|0499aa1f763b86fb9ee8098630755b78fc2334e763fbf54489bcb5ec7a750d37'='acceptance'
        'e034c0f4d9e48d886830780930f6365233ebcefc34e21ebfc570dabfbfb34db6|1e5949ca1eee0761418a301ef94a142c3b7ad8f06b032b0f6566333b45a09f1b'='review'
    }
    $script:GuiBannerRel='assets\banner.png'
    $script:GuiBannerSha='8816a57bc5bc26c3ee118cf6819d49ebbde4614903e20d688c8e135ff58386fe'
    $script:GuiBannerMaxBytes=4MB
    $script:GuiBannerEnabled=$true
    $script:GuiTzOverride=$null   # QF3: tests only (another TimeZoneInfo for the period screen); the product always uses this PC's zone
    $script:GuiModeKeys=@('1','2','3','S')
    $script:GuiModes=[ordered]@{
        '1'=[pscustomobject]@{ key='1'; title='証拠保全 → 調査（おすすめ）'; short='証拠保全 → 調査'; recommended=$true; desc=@('調査に必要な記録を保存し、その記録を調べてレポートを作成します。') }
        '2'=[pscustomobject]@{ key='2'; title='証拠保全のみ'; short='証拠保全のみ'; recommended=$false; desc=@('今回は記録を保存します。','後で「調査のみ」を選ぶと、保存した記録を調べられます。') }
        '3'=[pscustomobject]@{ key='3'; title='調査のみ'; short='調査のみ'; recommended=$false; desc=@('以前に保存した記録を調べて、レポートを作成します。') }
        'S'=[pscustomobject]@{ key='S'; title='アプリの通信量の記録（SRUM）を調べる【任意】'; short='アプリの通信量の記録（SRUM）を調べる'; recommended=$false; desc=@('Windows に残っている通信量の記録を、アプリごとに調べます。','新しく取得するときだけ、管理者の確認（UAC）が表示されます。') }
    }
    # Question screens: id -> title, labels of the answer tokens, check = text of the confirmation box that must be ticked before the
    # NON-safe answer can be pressed (warnings / consents). The first token sent by the launcher is always the safe one.
    # QF3 (display only; QF3-002 F01-F06 / K B01-B02): body = the GUI's own lead, shown ABOVE the launcher's texts, which stay in full below ('' = paragraph gap,
    # '■ ' = heading, '!' = caution line, '{NAME}' = a line made from values the GUI already has: Get-GuiLeadLines); ctxHead = a heading
    # shown above the launcher's texts; equal = both answer buttons drawn with the same weight and width (no colour emphasis).
    $script:GuiAsk=@{
        'prev_abnormal'=@{ title='前回の処理が終わっていない可能性があります'; labels=@{ N='やめる'; Y='続ける' }; check='上の内容を読み、どれにも当てはまらないことを確かめました'
            body=@('次の 4 項目を確認してください。1 つでも当てはまる場合は「やめる」を選び、専門家に相談してください。どれにも当てはまらない場合だけ続けてください。') }
        'acceptance_confirm'=@{ title='最終実機受入の専用版です'; labels=@{ N='やめる'; Y='続ける' }; check='受入の担当者として使います' }
        'kit_cloud'=@{ title='ツールの置き場所についての注意（クラウド同期）'; labels=@{ N='やめる'; Y='このまま続ける' }; check='上の注意を確認しました' }
        'programs_close'=@{ title='NIKKE と Chrome を閉じてください'; labels=@{ Q='やめる（何も保存しません）'; R='閉じました（もう一度確認）' }; check=''
            body=@('記録を正しく保存するため、NIKKE のランチャーと Chrome をすべて終了してから「閉じました（もう一度確認）」を押してください。','Chrome が見つからないときは、画面右下の「^」を押して出るアイコンの中を確認し、Chrome があれば右クリックして「終了」を選んでください。') }
        'launcher_roots'=@{ title='NIKKE のフォルダを確認してください'; labels=@{ Q='やめる（何も保存しません）'; '2'='この内容で次へ'; '1'='別のフォルダを追加する…' }; check='' }
        'launcher_roots_none'=@{ title='NIKKE のフォルダが見つかりませんでした'; labels=@{ Q='やめる（何も保存しません）'; '2'='選ばずに次へ'; '1'='フォルダを選ぶ…' }; check=''
            body=@('インストール先が分かる場合は「フォルダを選ぶ…」で NIKKE のフォルダを選んでください。','分からない場合は「選ばずに次へ」で進めます。NIKKE の記録（debug.log と tinyget）は保存できません。結果に「一部だけ」と表示されたら、ほかにも問題がないか確認してください。') }
        'dest_choice'=@{ title='記録の保存先を選んでください'; labels=@{}; check=''
            body=@('NTFS 形式の外付けドライブ（USB メモリなど）をおすすめします。内蔵ドライブにも保存できます。記録の保存や Windows の動作で削除済みファイルの痕跡が上書きされることがあります。外付けを選んでも PC 内の書き込みはなくなりません。') }
        'dest_low'=@{ title='この保存先についての注意（空き容量）'; labels=@{ N='選び直す'; Y='このまま使う' }; check='上の注意を読みました'
            body=@('空き容量が少ないため、すべての記録を保存できない可能性があります。') }
        'dest_fixed'=@{ title='この保存先についての注意（ドライブ）'; labels=@{ N='選び直す'; Y='このまま使う' }; check='上の注意を読みました'
            body=@('このドライブに保存すると、削除したファイルの痕跡が上書きされ、復元が難しくなることがあります。下の注意を読んで保存先を決めてください。') }
        'dest_acl'=@{ title='この保存先についての注意（読める人）'; labels=@{ N='選び直す'; Y='このまま使う' }; check='上の注意を読みました'
            body=@('この保存先では、この PC を使うほかの人も記録を読める可能性があります。') }
        'collect_consent'=@{ title='内容を確認して、記録の保存を始めてください'; labels=@{ N='やめる（何も保存しません）'; Y='同意して保存を始める' }; check='上の内容を確認し、同意します'
            body=@('{COLLECT_SUMMARY}') }
        'srumb_acquire'=@{ title='SRUM をいま取得しますか？（取得の直前の確認）'; labels=@{ N='取得しない'; Y='取得する（このあと UAC が出ます）' }; check='上の注意を最後まで読みました。このあと管理者の確認（UAC）が表示されます'
            body=@('{S09_FIRST}'
                   'バックアップ、復元、シャドウコピーの作成、Windows Update のインストールが進行中の場合は「取得しない」を選んでください。実行中かどうか分からない場合も同じです。',''
                   '「取得する」を押すと、管理者の確認（UAC）が表示されます。次の 4 つがすべて当てはまるときだけ「はい」を押してください。'
                   '1．自分で「取得する」を押した直後に表示された','2．プログラム名が「Windows PowerShell」','3．確認済みの発行元が「Microsoft Windows」'
                   '4．パスワードなどの入力を求められていない（「はい」か「いいえ」を選ぶだけ）','1 つでも違う場合や、判断できない場合は「いいえ」を押してください。'
                   '{PS_LOC}','4 つがすべて合っていても、安全を保証するものではありません。不安があるときは「いいえ」を押してください。',''
                   '取得するかどうかは、下の「取得についての詳しい注意」を最後まで読んでから決めてください。')
            ctxHead='■ 取得についての詳しい注意（このツールの説明です。注意の行には【注意】の印を付けています）' }
        'analysis_gate'=@{ title='一部の記録がそろっていません。調査を続けますか？'; labels=@{ N='調査しない（記録は残ります）'; Y='残っている記録で調査する' }; check='上の内容を確認しました' }
        'analysis_start'=@{ title='調査を始めます'; labels=@{ N='やめる（記録は残ります）'; Y='調査を始める' }; check='' }
        'srum_source'=@{ title='調べる SRUM を選んでください'; labels=@{ P='保存済みの記録を使う'; N='新しく取得する' }; check=''; equal=$true
            body=@('■ 保存済みの記録を使う','以前にこのツールで取得した SRUM を使います。','管理者の確認（UAC）は出ません。シャドウコピーも作りません。',''
                   '■ 新しく取得する','この PC に現在残っている SRUM を取得します。','管理者の確認（UAC）の後、このツールは Windows のシャドウコピーを一時的に作成し、そこから SRUM をコピーします。この操作で PC にデータが書き込まれます。'
                   '次の画面で注意を確認してから、取得するかどうかを決めます。') }
        'srum_cloud'=@{ title='フォルダの場所についての注意（クラウド同期）'; labels=@{ N='選び直す'; Y='このフォルダを使う' }; check='上の注意を確認しました' }
        'srum_import_start'=@{ title='内容を確認して、SRUM の解析を始めてください'; labels=@{ N='やめる（解析は始めません）'; Y='解析を始める' }; check=''
            body=@('{TZ_IMPORT}','「おわり」に指定した時刻ちょうどの記録は含まれません。') }
        'srum_link'=@{ title='保存済みの SRUM も解析しますか？'; labels=@{ N='解析しない'; Y='解析する' }; check='' }
        'srum_l4_consent'=@{ title='SRUM の解析を始める前の同意'; labels=@{ N='やめる（解析は行いません）'; Y='同意して続ける' }; check='原文を読み、同意します'
            body=@('下の説明の要点です。解析はこの PC 内で行います。保存した原本は変更しませんが、解析結果や一時ファイルが作成されます。結果の正しさは保証できません。'
                   '原文の「B0 ケース」は記録フォルダ、「B0 証拠収集ツール」はこのツールの証拠保全、「統合ランチャー」はこのツールのことです。')
            ctxHead='▼ 解析ツールの説明（原文。注意の行に【注意】の印を付けるほかは、変えていません）' }
        'srum_b0_declared'=@{ title='調査用の記録は保存できていますか？'; labels=@{ N='いいえ・分からない（解析しない）'; Y='はい、保存できています' }; check='ツールが確かめないことを理解したうえで、自分で判断して答えます'
            body=@('SRUM の解析でも PC にデータが書き込まれます。画面上部に「はい」を選べない理由が赤字で表示されている場合は「いいえ」を選んでください。それ以外の場合は、次の 3 つをすべて確認できたときだけ「はい」を選んでください。迷う場合は「いいえ」を選んでください。',''
                   '{B0_CHOICES}','','NIKKE_B0_ で始まるフォルダがあるだけでは、正しく保存できたか分かりません。このツールは、回答が正しいかどうかまでは確認しません。')
            ctxHead='▼ 解析ツールの確認の文（原文。注意の行に【注意】の印を付けるほかは、変えていません）' }
    }
    $script:GuiPathAsk=@{
        'launcher_root'=@{ title='NIKKE の Launcher フォルダ'; hint='NIKKE の Launcher フォルダ（またはその 1 つ上のフォルダ）を「参照…」で選んでください。'; newFolder=$false; pickOnly=$true }
        'dest'=@{ title='証拠の保存先のフォルダ'; hint='調査記録を保存するフォルダを「参照…」で選んでください。'; newFolder=$true; pickOnly=$true }
        'case'=@{ title='調査する記録'; hint='以前に保存した調査記録のフォルダ（名前が NIKKE_B0_ で始まるもの）を 1 つ選んでください。中の記録は変更しません。'; newFolder=$false }
        'report_dir'=@{ title='調査レポートの保存先を選んでください'; hint='調査レポートの保存先を選んでください。調査記録とは別に、自分だけが読めるフォルダを使ってください。'; newFolder=$true; cancel='やめる（記録は残ります）'
            body=@('自分だけが読める、同期されていないフォルダを選んでください。記録フォルダの中や、OneDrive などの同期先は選べません。「ドキュメント」も同期されていることがあります。') }
        'srum_case'=@{ title='SRUM と組み合わせる記録フォルダを選んでください'; hint='SRUM と組み合わせる記録フォルダ（名前が NIKKE_B0_ で始まるフォルダ）を選んでください。'; newFolder=$false
            body=@('名前が NIKKE_B0_ で始まる記録フォルダを 1 つ選びます。記録は読み取るだけで、変えません。') }
        'srum_import'=@{ title='保存済みの SRUM のフォルダを選んでください'; hint='保存済みの SRUM のファイルが入ったフォルダを選んでください（読み取るだけです）。このツールで取得した SRUM は、C:\NIKKE_SRUM_ACQ_U… の中の「srum_files」フォルダにあります。'; newFolder=$false
            body=@('このツールで取得した SRUM は、C:\NIKKE_SRUM_ACQ_U… の中の「srum_files」フォルダにあります。','この PC で取得した記録で、取得日時が調べたい期間の終了後であることを確認してください。分からない場合は「やめる」を押してください。') }
        'srum_output'=@{ title='SRUM の解析結果を入れるフォルダを選んでください'; hint='解析結果の保存先として、既にあるフォルダを選んでください。その中にツールが新しいフォルダを作り、結果を保存します。'; newFolder=$false
            body=@('既にあるフォルダを選びます。その中に、ツールが新しいフォルダを作って結果を入れます。','ほかの人が読めない、この PC の内蔵ドライブの場所を選んでください。') }
    }
    # words of the collection result (Get-B0Result of the launcher) -> @(what, what to do). '' = nothing to add ('lost' has its own warning)
    $script:GuiProblemText=@{
        'lost'=@('',''); 'close_unchecked'=@('保存したファイルの確認を、最後まで行えませんでした。','記録フォルダは消さずに保管し、「調査」で内容をもう一度比べてください。不安がある場合は、詳しい人や専門家に相談してください。')
        'path_too_long'=@('保存先までのパスが長すぎて、一部のファイルを保存できませんでした。','短い場所（例：C:\NIKKE_IR）を保存先に選んで、もう一度、証拠保全を行うと、保存できることがあります。')
        'failed_files'=@('使用中、または読み取りが許可されていないなどの理由で、コピーできなかったファイルがあります。',''); 'unstable'=@('コピー中に内容が変わったファイルがあります。','')
        'av_blocked'=@('セキュリティソフトが読み取りを止めたファイルがあります。','セキュリティソフトの履歴を確認してください（隔離されたファイルを元に戻したり、設定を変えたりしないでください）。')
        'space'=@('保存先の空き容量が足りず、保存しなかったファイルがあります。','空きの多い保存先を選んで、もう一度、証拠保全を行うと、保存できることがあります。')
        'budget'=@('大きさ・数・時間の上限のため、保存しなかった記録があります。',''); 'skipped'=@('コピーしなかったファイルがあります（大きすぎる、特殊なファイルなど）。','')
        'debug_log'=@('NIKKE の最も重要な記録（debug.log）を保存できませんでした。',''); 'debug_some_roots'=@('NIKKE のフォルダの一部で、debug.log を保存できませんでした。',''); 'tinyget'=@('NIKKE の通信記録（tinyget）を保存できませんでした。','')
        'case_index'=@('保存した記録を後で確認するための一覧を、完全には作れませんでした。',''); 'coverage'=@('一部の記録を読み取れませんでした。',''); 'event_logs'=@('Windows の動作記録（イベントログ）の一部を保存できませんでした。','')
        'temp_scope'=@('一時フォルダ（Temp）のうち、調べられなかった場所があります。','')
    }
    $script:GuiValueAsk=@{
        'srum_period_start'=@{ title='調べたい期間の「はじめ」を選んでください'; hint='調べたい期間の「はじめ」の日時を選んでください。'; cancel='やめる（SRUM の解析は行いません）'
            body=@('{TZ_LEAD}','','NIKKE の PC 版ランチャーを使った時期や、異変に気付いた時期を含めてください。初めに表示される日時は仮の値です。') }
        'srum_period_end'=@{ title='調べたい期間の「おわり」を選んでください'; hint='調べたい期間の「おわり」の日時を選んでください。'; cancel='やめる（SRUM の解析は行いません）'
            body=@('{TZ_LEAD}','','「おわり」に選んだ日時ちょうどの記録は含みません。','例：12 月 20 日（日）の終わりまで調べる場合は、「おわり」を 12 月 21 日（月）0:00 にします。') }
    }
    # QF3: a GUI note added right AFTER one known console-only sentence of the launcher (exact text after Trim) for one question id.
    # Nothing of the launcher is replaced or left out: every line (unknown texts, warnings, values, paths, errors) is shown in full.
    $script:GuiPeriodErrText='日時の形式が正しくないか、開始が終了より後です。タイムゾーン（Z や +09:00）を付けて入力してください。'
    $script:GuiCtxNote=@{
        'srum_period_start'=@{
            ($script:GuiPeriodErrText)='（この画面では）「はじめ」が「おわり」と同じか、それより後になっていると、この表示になります。もう一度、「はじめ」から選んでください。'
        }
    }
    # QF3-002 K-Q3-B01 / B02 (K PRELIM): fixed problem lines of the collection result (Show-Result of the approved launchers, one line each,
    # compared after Trim with or without the leading '・'). Received in this run -> marks for S09 / S17 (display and answer gating only).
    $script:GuiColMarkText=[ordered]@{
        lost='結果：保存した記録の一部が、保存の後に消えたか変わっています'
        close_unchecked='保存したファイルの内容・有無・大きさの確認を、保存の最後にすべては行えませんでした。'
        case_index='保存した記録を後で確認するための一覧を、完全には作れませんでした。'
    }
    $script:GuiColMark=$null   # @{ run; open (between step collect begin / end); marks; lines (received in that window) }
    $script:GuiStepText=@{ startup='開始の確認'; collect='証拠の保存（収集）'; analysis='調査（解析）'; srum_import='SRUM の取り込みと解析' }
    $script:GuiRun=$null
    $script:GuiStartCount=0
    $script:GuiLastError=''
    $script:GuiTickStats=[pscustomobject]@{ count=0; lastMs=0; maxMs=0 }
}

# ================================================================ pure helpers (tested without UI)
function Test-GuiModeKey($Key) {
    if ($null -eq $Key -or -not ($Key -is [string])) { return $false }
    foreach($k in $script:GuiModeKeys) { if ($Key -ceq $k) { return $true } }
    return $false
}
function Test-GuiKitPathString([string]$Path) {
    # The kit path is handed to cmd.exe: refuse what cmd.exe would expand or split, and non-local forms.
    if ([string]::IsNullOrEmpty($Path)) { return 'empty' }
    if ($Path.Length -gt 220) { return 'too_long' }
    if ($Path -match '[\x00-\x1F"%\^!]') { return 'bad_char' }
    if ($Path.StartsWith('\\')) { return 'not_local' }
    if ($Path -notmatch '^[A-Za-z]:\\') { return 'not_rooted' }
    return ''
}
function Test-GuiNoReparse([string]$Full) {
    try {
        $p=[IO.Path]::GetFullPath($Full).TrimEnd('\'); $root=[IO.Path]::GetPathRoot($p).TrimEnd('\')
        while ($p.Length -gt $root.Length) {
            if (-not ([IO.File]::Exists($p) -or [IO.Directory]::Exists($p))) { return $false }
            if (([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
            $p=[IO.Path]::GetDirectoryName($p); if ($null -eq $p) { break }; $p=$p.TrimEnd('\')
        }
        return $true
    } catch { return $false }
}
function Get-GuiFileSha256([string]$Path) {
    $s=[IO.File]::OpenRead($Path)
    try { $h=[Security.Cryptography.SHA256]::Create(); try { return ([BitConverter]::ToString($h.ComputeHash($s))).Replace('-','').ToLowerInvariant() } finally { $h.Dispose() } } finally { $s.Dispose() }
}
function Test-GuiStarterAllowed([string]$Ps1) {
    $tok=$null; $err=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($Ps1,[ref]$tok,[ref]$err)
    if ($null -ne $err -and $err.Count -gt 0) { return $false }
    foreach($a in $ast.FindAll({ param($x) $x -is [Management.Automation.Language.AssignmentStatementAst] },$true)) {
        if (-not ($a.Left -is [Management.Automation.Language.VariableExpressionAst])) { continue }
        if (($a.Left.VariablePath.UserPath -replace '^(?i)script:','') -cne 'KitTopAllowed') { continue }
        foreach($s in $a.Right.FindAll({ param($x) $x -is [Management.Automation.Language.StringConstantExpressionAst] },$true)) { if ($s.Value -ceq $script:GuiStarterName) { return $true } }
    }
    return $false
}
function Get-GuiLauncherTarget([string]$KitRoot) {
    # The ONLY program this GUI ever starts: <kit>\NIKKE_DFIRを起動.cmd, next to Start-NikkeDfir.ps1. Fixed names, no search.
    $r=[ordered]@{ ok=$false; code=''; kitRoot=''; cmdPath=''; ps1Path=''; isMock=$false }
    $c=Test-GuiKitPathString $KitRoot
    if ($c) { $r.code=$c; return [pscustomobject]$r }
    try { $full=[IO.Path]::GetFullPath($KitRoot).TrimEnd('\') } catch { $r.code='bad_path'; return [pscustomobject]$r }
    if ($full -match '^[A-Za-z]:$') { $r.code='drive_root'; return [pscustomobject]$r }   # C1a-04: <drive>:\ itself, not a folder
    $c=Test-GuiKitPathString $full; if ($c) { $r.code=$c; return [pscustomobject]$r }
    if (-not [IO.Directory]::Exists($full)) { $r.code='kit_missing'; return [pscustomobject]$r }
    $cmd=[IO.Path]::Combine($full,$script:GuiLauncherCmdName); $ps1=[IO.Path]::Combine($full,$script:GuiLauncherPs1Name)
    if (-not [IO.File]::Exists($cmd)) { $r.code='cmd_missing'; return [pscustomobject]$r }
    if (-not [IO.File]::Exists($ps1)) { $r.code='ps1_missing'; return [pscustomobject]$r }
    if (-not (Test-GuiNoReparse $cmd) -or -not (Test-GuiNoReparse $ps1)) { $r.code='reparse'; return [pscustomobject]$r }
    if ([IO.File]::Exists([IO.Path]::Combine($full,$script:GuiStarterName))) {
        $allowed=$false; try { $allowed=Test-GuiStarterAllowed $ps1 } catch { $allowed=$false }
        if (-not $allowed) { $r.code='starter_not_allowed'; return [pscustomobject]$r }
    }
    $r.ok=$true; $r.kitRoot=$full; $r.cmdPath=$cmd; $r.ps1Path=$ps1
    $r.isMock=[IO.File]::Exists([IO.Path]::Combine($full,$script:GuiMockMarker))
    return [pscustomobject]$r
}
function Get-GuiLauncherPair($Target) {
    # U-3 (read only): both SHA-256 values must form ONE approved pair. ok=$false -> nothing is started. Not a proof of authenticity.
    $r=[ordered]@{ ok=$false; code='no_target'; build=''; launcherSha=''; cmdSha='' }
    if ($null -eq $Target -or -not $Target.ok) { return [pscustomobject]$r }
    try { $r.launcherSha=Get-GuiFileSha256 $Target.ps1Path } catch { $r.code='ps1_unreadable'; return [pscustomobject]$r }
    try { $r.cmdSha=Get-GuiFileSha256 $Target.cmdPath } catch { $r.code='cmd_unreadable'; return [pscustomobject]$r }
    $k=$r.launcherSha+'|'+$r.cmdSha
    if (-not $script:GuiApprovedLauncherSha.ContainsKey($k)) { $r.code='pair_not_approved'; return [pscustomobject]$r }
    $b=[string]$script:GuiApprovedLauncherSha[$k]
    if (@('product','acceptance','review') -cnotcontains $b) { $r.code='pair_not_approved'; return [pscustomobject]$r }
    $r.ok=$true; $r.code=''; $r.build=$b
    return [pscustomobject]$r
}
function ConvertTo-GuiJson($V) {
    # ASCII JSON (non-ASCII and control characters as \uXXXX). Used for the GUI's own answer lines only.
    if ($null -eq $V) { return 'null' }
    if ($V -is [bool]) { if ($V) { return 'true' }; return 'false' }
    if ($V -is [int] -or $V -is [long]) { return ([long]$V).ToString([Globalization.CultureInfo]::InvariantCulture) }
    if ($V -is [string]) {
        $sb=New-Object Text.StringBuilder; [void]$sb.Append('"')
        foreach($ch in $V.ToCharArray()) { $c=[int]$ch; if ($c -eq 34) { [void]$sb.Append('\"') } elseif ($c -eq 92) { [void]$sb.Append('\\') } elseif ($c -lt 32 -or $c -gt 126) { [void]$sb.Append(('\u{0:x4}' -f $c)) } else { [void]$sb.Append($ch) } }
        [void]$sb.Append('"'); return $sb.ToString()
    }
    if ($V -is [Collections.IDictionary]) { $p=New-Object Collections.ArrayList; foreach($k in $V.Keys) { [void]$p.Add((ConvertTo-GuiJson ([string]$k))+':'+(ConvertTo-GuiJson $V[$k])) }; return '{'+($p -join ',')+'}' }
    return (ConvertTo-GuiJson ([string]$V))
}
function New-GuiProtoState { return [pscustomobject]@{ seqIn=0; seqOut=0; run=''; build=''; expectBuild=''; hello=$false; ready=$false; lastReq=0; pending=$null; result=$null; bye=$null; broken=$false; why=''; noise=0; mode=''; modeSent=''; modeUnavailable=$false; modes=@(); resultCheck='' } }
function Get-GuiField($O,[string]$Name) { $p=$O.PSObject.Properties[$Name]; if ($null -eq $p) { return $null }; return $p.Value }
function Test-GuiStrArray($V,[int]$Min,[int]$Max,[string]$Pattern) {
    if ($null -eq $V) { return ($Min -eq 0) }   # an empty JSON array comes back as nothing from a function
    $a=@($V); if ($a.Count -lt $Min -or $a.Count -gt $Max) { return $false }
    foreach($x in $a) { if (-not ($x -is [string])) { return $false }; if ($Pattern -and $x -cnotmatch $Pattern) { return $false } }
    return $true
}
function Read-GuiProtocolLine([string]$Line,$St) {
    # PURE check of one stdout line. Returns @{kind='noise'} (not a protocol line, ignored and counted), @{kind='msg'; msg=...} or
    # @{kind='error'; code=...}. Checks: prefix, length, printable ASCII, JSON object, v=1, next seq, run id, type, fields per type.
    if ($null -eq $Line) { return @{ kind='error'; code='null' } }
    if (-not $Line.StartsWith($script:GuiLinePrefix,[StringComparison]::Ordinal)) { if ($Line.Contains('@NIKKEGUI1')) { return @{ kind='error'; code='marker_not_at_start' } }; return @{ kind='noise' } }
    $j=$Line.Substring($script:GuiLinePrefix.Length)
    if ($j.Length -gt $script:GuiMaxLine) { return @{ kind='error'; code='too_long' } }
    if ($j -cnotmatch '^\{[\x20-\x7E]*\}$') { return @{ kind='error'; code='not_ascii_json' } }
    if (-not (Test-GuiJsonNoDuplicateKeys $j)) { return @{ kind='error'; code='duplicate_key' } }
    $o=$null; try { $o=ConvertFrom-Json $j } catch { $o=$null }
    if ($null -eq $o -or -not ($o -is [Management.Automation.PSCustomObject])) { return @{ kind='error'; code='bad_json' } }
    $v=Get-GuiField $o 'v'; if (-not ($v -is [int]) -or $v -ne 1) { return @{ kind='error'; code='bad_version' } }
    $sq=Get-GuiField $o 'seq'; if (-not ($sq -is [int]) -or $sq -ne ($St.seqIn+1)) { return @{ kind='error'; code='bad_seq' } }
    $t=Get-GuiField $o 't'; if (-not ($t -is [string])) { return @{ kind='error'; code='bad_type' } }
    $rn=Get-GuiField $o 'run'; if (-not ($rn -is [string]) -or $rn -cnotmatch '^[0-9a-f]{32}$') { return @{ kind='error'; code='bad_run' } }
    if ($St.hello) { if ($rn -cne $St.run) { return @{ kind='error'; code='bad_run' } } } elseif ($t -cne 'hello') { return @{ kind='error'; code='no_hello' } }
    $ok=$true
    switch -CaseSensitive ($t) {
        'hello' { $ok=(-not $St.hello) -and ((Get-GuiField $o 'protocol') -is [int]) -and ((Get-GuiField $o 'protocol') -eq 1) -and (@('product','acceptance','review') -ccontains [string](Get-GuiField $o 'build')) -and ((Get-GuiField $o 'launcher_version') -is [string]) }
        'ready' { $ok=$St.hello -and (-not $St.ready) -and (Test-GuiStrArray (Get-GuiField $o 'modes') 1 5 '^[123SQ]$') -and ((Get-GuiField $o 'srum_acquire') -is [bool]) -and ((Get-GuiField $o 'prev_abnormal') -is [bool]) }
        'msg' { $ok=(@('info','warn','error','head','ok','detail') -ccontains [string](Get-GuiField $o 'level')) -and ((Get-GuiField $o 'text') -is [string]) }
        'step' { $ok=((Get-GuiField $o 'id') -is [string]) -and ((Get-GuiField $o 'state') -is [string]) }
        'child' { $ok=(@('collector','core','srum_a','srum_b') -ccontains [string](Get-GuiField $o 'kind')) -and (@('starting','started','ended','unknown') -ccontains [string](Get-GuiField $o 'state')) -and ((Get-GuiField $o 'window') -is [string]) }
        'uac' { $rq=Get-GuiField $o 'req'; $ok=($null -eq $St.pending) -and ($rq -is [int]) -and ($rq -eq ($St.lastReq+1)) -and ((Get-GuiField $o 'program') -is [string]) -and ((Get-GuiField $o 'publisher') -is [string]) }
        'start' { $rq=Get-GuiField $o 'req'; $ok=($null -eq $St.pending) -and ($rq -is [int]) -and ($rq -eq ($St.lastReq+1)) -and (@('collector','core','srum_a') -ccontains [string](Get-GuiField $o 'kind')) -and ((Get-GuiField $o 'window') -is [string]) }
        { @('ask','ask_path','ask_value') -ccontains $_ } {
            $rq=Get-GuiField $o 'req'; $id=Get-GuiField $o 'id'
            $ok=($null -eq $St.pending) -and ($rq -is [int]) -and ($rq -eq ($St.lastReq+1)) -and ($id -is [string]) -and ((Get-GuiField $o 'prompt') -is [string])
            if ($ok -and $t -ceq 'ask') {
                $ch=Get-GuiField $o 'choices'; $lb=Get-GuiField $o 'labels'
                $ok=$script:GuiAsk.ContainsKey([string]$id) -and (Test-GuiStrArray $ch 1 30 '^[A-Za-z0-9]{1,4}$') -and (Test-GuiStrArray $lb 0 30 '') -and (@($lb).Count -eq 0 -or @($lb).Count -eq @($ch).Count) -and ([string](Get-GuiField $o 'default') -ceq [string]@($ch)[0])
            }
            if ($ok -and $t -ceq 'ask_path') { $ok=$script:GuiPathAsk.ContainsKey([string]$id) }
            if ($ok -and $t -ceq 'ask_value') { $ok=$script:GuiValueAsk.ContainsKey([string]$id) }
        }
        'result' { $ok=$St.hello -and ($null -eq $St.result) -and ($null -eq $St.pending) }
        'bye' { $ok=$St.hello -and ($null -eq $St.bye) -and ((Get-GuiField $o 'exit') -is [int]) }
        default { $ok=$false }
    }
    if (-not $ok) { return @{ kind='error'; code=('bad_'+$t) } }
    return @{ kind='msg'; msg=$o; type=$t }
}
function New-GuiAnswerLine($St,[string]$Type,$Fields) {
    # One answer line (the caller sends it). seq counts the GUI's own lines; the run id is echoed.
    $St.seqOut++
    $m=[ordered]@{ v=1; t=$Type; seq=$St.seqOut; run=$St.run }
    if ($null -ne $Fields) { foreach($k in @($Fields.Keys)) { $m[[string]$k]=$Fields[$k] } }
    return (ConvertTo-GuiJson $m)
}
function Test-GuiValueText([string]$Text) { return ((-not [string]::IsNullOrEmpty($Text)) -and $Text.Length -le 1024 -and $Text -notmatch '[\x00-\x1F\x7F-\x9F\u061C\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u180E\u2028\u2029]') }
function ConvertTo-GuiSafeText([string]$Text) { if ($null -eq $Text) { return '' }; return [regex]::Replace($Text,'[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F\u061C\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u180E\u2028\u2029]','?') }
function Test-GuiJsonNoDuplicateKeys([string]$J) {
    # R-06: ConvertFrom-Json keeps the LAST value of a repeated key; a repeated key (case-insensitive, per object) is a protocol fault.
    $stack=New-Object System.Collections.Stack; $i=0; $n=$J.Length
    while ($i -lt $n) {
        $ch=[char]$J[$i]
        if ($ch -eq [char]34) {
            $sb=New-Object Text.StringBuilder; $i++
            while ($i -lt $n -and [char]$J[$i] -ne [char]34) { if ([char]$J[$i] -eq [char]92) { [void]$sb.Append($J[$i]); $i++ }; if ($i -lt $n) { [void]$sb.Append($J[$i]) }; $i++ }
            $i++; $k=$i; while ($k -lt $n -and [char]$J[$k] -eq [char]32) { $k++ }
            if ($k -lt $n -and [char]$J[$k] -eq [char]58 -and $stack.Count -gt 0 -and $null -ne $stack.Peek()) { if ($sb.ToString().Contains('\')) { return $false }; if (-not $stack.Peek().Add($sb.ToString().ToLowerInvariant())) { return $false } }   # review K P1-3: no escapes in key names
            continue
        }
        if ($ch -eq [char]123) { $stack.Push((New-Object 'System.Collections.Generic.HashSet[string]')) }
        elseif ($ch -eq [char]91) { $stack.Push($null) }
        elseif ($ch -eq [char]125 -or $ch -eq [char]93) { if ($stack.Count -eq 0) { return $false }; [void]$stack.Pop() }
        $i++
    }
    return ($stack.Count -eq 0)
}
function Get-GuiTimeZone {
    # QF3: the zone of the period screen. Product: always this PC's own zone. Tests may set $script:GuiTzOverride (no OS setting is changed).
    if ((Test-Path variable:script:GuiTzOverride) -and $null -ne $script:GuiTzOverride) { return $script:GuiTzOverride }
    return [TimeZoneInfo]::Local
}
function ConvertTo-GuiIsoLocal([DateTime]$Local,$Zone=$null) {
    # A local time as ISO 8601 with the offset of this PC at that time (e.g. 2026-11-01T00:00+09:00). The launcher checks it again.
    # QF3: same rule as before; the zone can be injected for tests only ($Zone / GuiTzOverride).
    $z=$(if($null -ne $Zone){$Zone}else{Get-GuiTimeZone})
    $off=$z.GetUtcOffset($Local)
    $sign=$(if($off.Ticks -lt 0){'-'}else{'+'}); $a=$off.Duration()
    return ($Local.ToString('yyyy-MM-ddTHH:mm',[Globalization.CultureInfo]::InvariantCulture)+$sign+('{0:00}:{1:00}' -f $a.Hours,$a.Minutes))
}
function Get-GuiPeriodInfo([DateTime]$Local,$Zone=$null) {
    # QF3 (PURE): what the period screen explains for one chosen date and time. The value that is SENT is still ConvertTo-GuiIsoLocal
    # (unchanged rule). Japan is recognised by the Windows zone id only (never by the offset alone); the offset is the one AT that time
    # (daylight saving aware, the same GetUtcOffset as the sent value); UTC is for reference; invalid / ambiguous local times (DST) are told.
    $z=$(if($null -ne $Zone){$Zone}else{Get-GuiTimeZone})
    $d=New-Object DateTime($Local.Year,$Local.Month,$Local.Day,$Local.Hour,$Local.Minute,0)
    $off=$z.GetUtcOffset($d); $sign=$(if($off.Ticks -lt 0){'-'}else{'+'}); $a=$off.Duration()
    $jp=([string]$z.Id -ceq 'Tokyo Standard Time')
    $dst=$false; try { $dst=[bool]$z.IsDaylightSavingTime($d) } catch { $dst=$false }
    $nm=$(if($jp){'日本時間'}elseif($dst){[string]$z.DaylightName}else{[string]$z.StandardName})
    $ja=[Globalization.CultureInfo]::GetCultureInfo('ja-JP'); $utc=$d.Subtract($off)
    return [pscustomobject]@{ iso=(ConvertTo-GuiIsoLocal $d $z); isJapan=$jp; zoneName=$nm; offset=('UTC'+$sign+('{0:00}:{1:00}' -f $a.Hours,$a.Minutes)); utc=$utc
        localText=$d.ToString('yyyy年M月d日（ddd） H:mm',$ja); utcText=$utc.ToString('yyyy-MM-dd HH:mm',[Globalization.CultureInfo]::InvariantCulture)
        invalid=[bool]$z.IsInvalidTime($d); ambiguous=[bool]$z.IsAmbiguousTime($d)
        takenText=([TimeZoneInfo]::ConvertTimeFromUtc((New-Object DateTime($utc.Ticks,[DateTimeKind]::Utc)),$z)).ToString('yyyy年M月d日（ddd） H:mm',$ja) }   # QF3-002 U-01: the local time the SENT value means
}
function Get-GuiLeadLines([string]$Id,[string]$Mode,[string]$Intent,$Zone=$null) {
    # QF3 (PURE, display only): the GUI's lead of a question screen. Static lines come from the question tables; '{NAME}' lines are made
    # here from values the GUI already has (the chosen use, the SRUM wish, this PC's time zone). Never sent, never part of a decision.
    $def=$null; foreach($tb in @($script:GuiAsk,$script:GuiPathAsk,$script:GuiValueAsk)) { if ($tb.ContainsKey($Id)) { $def=$tb[$Id]; break } }
    if ($null -eq $def -or -not $def.ContainsKey('body')) { return @() }
    $z=$(if($null -ne $Zone){$Zone}else{Get-GuiTimeZone}); $jp=([string]$z.Id -ceq 'Tokyo Standard Time')
    $out=New-Object System.Collections.ArrayList
    foreach($x in @($def.body)) {
        switch -CaseSensitive ([string]$x) {
            '{COLLECT_SUMMARY}' {
                $mn=$(if($script:GuiModes.Contains($Mode)){[string]$script:GuiModes[$Mode].short}else{'（確認できません）'})
                [void]$out.Add('選んだ使い方：'+$mn)
                if ($Intent -ceq 'yes') { [void]$out.Add('SRUM の取得：取得したい（保存の後にもう一度確認します）') } elseif ($Intent -ceq 'no') { [void]$out.Add('SRUM の取得：取得しない') }
                [void]$out.Add('記録の保存先：下の「保存先」の行を確認してください。'); [void]$out.Add('')
                [void]$out.Add('内容を変えたい場合は「やめる」を押し、最初の画面からやり直してください。まだ何も保存していません。')
                if ($Mode -ceq '1') { [void]$out.Add('調査に進むと、レポートの保存先を選ぶ画面が表示されます。') }
            }
            '{B0_CHOICES}' {
                # QF3-002 H R2-G05 / G06 (F02 / F06 / K-Q3-F04): the same three conditions in every use; how to check differs. Nothing the GUI
                # has not received is stated as checked; "【一部だけ】" or "no warning seen" alone is never a reason for "yes".
                foreach($y in @('①必要な記録の保存を終えている（保存の処理が正常に最後まで終わった）。','②保存した記録の確認（完全性の確認）が最後まで済み、消失・変化などの問題が見つかっていない。','③保存できなかった記録を、取り直す予定がない（取り直す場合は、SRUM の解析の前に行ってください）。','')) { [void]$out.Add($y) }
                if ($Mode -ceq '1') {
                    foreach($y in @('■ 確かめ方（今回保存した記録）','・下の「今回の保存の結果」を確認してください。表示がない場合は「いいえ」を選んでください。「結果：調査記録の保存が完了しました」なら、①と②を満たします。'
                        '・「結果：調査記録を保存しましたが、一部の記録を保存できませんでした」の場合は「■ 問題」を最後まで確認してください。「消えたか、内容が変わっています」「確認を、保存の最後にすべては行えませんでした」「一覧を、完全には作れませんでした」のどれかがある場合や、判断できない場合は「いいえ」を選んでください。これらの問題がなく、保存と確認を最後まで終えていれば①と②を満たします。')) { [void]$out.Add($y) }
                } else {
                    foreach($y in @('■ 確かめ方（以前に保存した記録）','・その記録を保存したときの結果の画面の「証拠保全の確認」で、「保存の処理」が「最後まで終わりました」、「保存した記録の消失・変化」が「保存の最後の確認では見つかりませんでした」だった場合は、①と②を満たします。'
                        '・この欄がない以前の版で保存した記録は、記録フォルダの隣の「（記録フォルダの名前）_verification.txt」に「result=COMPLETED」と「collection_aborted=False」の両方があれば、①と②を満たします。それ以外の場合は、docs フォルダの FAQ_JA.md の Q33d を見てください。')) { [void]$out.Add($y) }
                }
                foreach($y in @('・NIKKE のフォルダがなく、debug.log と tinyget を保存できなかっただけの場合は、③の取り直しは要りません。',''
                    '「一部だけ」と表示されたことや、警告が出なかったことだけでは判断できません。結果を確認できない場合、覚えていない場合、対象の記録フォルダが分からない場合は「いいえ」を選んでください。'
                    '「いいえ」を選んでも取得済みの SRUM は残ります。取得に成功し、取得結果のフォルダを移動・コピーしていなければ、記録の保存状態を確認した後で解析できる場合があります。「アプリの通信量の記録（SRUM）を調べる」から「保存済みの記録を使う」を選んでください。')) { [void]$out.Add($y) }
            }
            '{PS_LOC}' { [void]$out.Add('さらに確かめたい場合：「詳細を表示」を押し、「プログラムの場所」の先頭（「"」が付いている場合はその次）から「powershell.exe」までが、「'+[IO.Path]::Combine([Environment]::SystemDirectory,'WindowsPowerShell\v1.0\powershell.exe')+'」と一致することを確認してください。大文字と小文字の違いは区別しません。「powershell.exe」の後ろに処理を指定する文字が続くことがあります。場所が一致しても、実行される処理の安全性は保証されません。ファイル名が同じでもフォルダが違う場合や、表示が想定と違う場合、不安な場合は「いいえ」を押してください。') }   # QF3-002-R2 F04
            '{S09_FIRST}' { [void]$out.Add($(switch -CaseSensitive ($Mode) { '1' { '迷う場合は「取得しない」を選んでください。SRUM を取得しなくても、基本の調査に進めます。' } '2' { '迷う場合は「取得しない」を選んでください。すでに保存したほかの記録は残ります。' } default { '迷う場合は「取得しない」を選んでください。SRUM は取得されず、シャドウコピーも作られません。' } })) }   # QF3-002 H R2-G08
            '{TZ_LEAD}' {
                if ($jp) { [void]$out.Add('日付と時刻は、日本時間のまま選んでください。UTC への換算や、時差（+09:00 など）の入力は要りません。') }   # QF3-002 H R2-G10
                else { [void]$out.Add('!日付と時刻は、この PC のタイムゾーン（'+[string]$z.DisplayName+'）の時刻で選んでください。日本時間ではありません。'); [void]$out.Add('日本時間で分かっている日時は、この PC の時刻に直して選んでください。UTC への換算や、時差の入力は要りません。') }   # QF3-002 H R2-G11
                if ($Id -ceq 'srum_period_start') { [void]$out.Add('下の「タイムゾーン付きで入力」は、キーボードで入力する場合の説明です。この画面では、選ぶだけで構いません。') }
            }
            '{TZ_IMPORT}' { if ($jp) { [void]$out.Add('選択した期間は日本時間で扱われます。時刻を換算する必要はありません。') } else { [void]$out.Add('選択した期間は、この PC のタイムゾーン（'+[string]$z.DisplayName+'）の時刻として扱われます。日本時間ではありません。') } }
            default { [void]$out.Add([string]$x) }
        }
    }
    return @($out.ToArray())
}
function Set-GuiCollectPhase($Run,[string]$Id,[string]$State) {
    # QF3-002 K-Q3-B01: 'step collect begin' opens a new record for THIS run (marks and lines start empty); 'step collect end' closes it.
    try {
        if ($null -eq $Run -or $Id -cne 'collect') { return }
        if ($State -ceq 'begin') { $script:GuiColMark=@{ run=$Run; open=$true; recv=0; ok=0; marks=(New-Object System.Collections.ArrayList); lines=(New-Object System.Collections.ArrayList) } }   # R2-F02: recv / ok count the lines received / fully checked
        elseif ($State -ceq 'end' -and $null -ne $script:GuiColMark -and [object]::ReferenceEquals($script:GuiColMark.run,$Run)) { $script:GuiColMark.open=$false }
    } catch {}
}
function Add-GuiCollectionMark($Run,[string]$Level,[string]$Text) {
    # QF3-002 K-Q3-B01 / B02: a line received between step collect begin and end of THIS run is kept (for the S17 display) and compared,
    # after Trim (with or without the leading '・'), with the fixed problem lines; only an exact match marks. Never throws, never sends.
    try {
        if ($null -eq $Run -or $null -eq $script:GuiColMark -or -not [object]::ReferenceEquals($script:GuiColMark.run,$Run) -or -not [bool]$script:GuiColMark.open) { return }
        $script:GuiColMark.recv=[int]$script:GuiColMark.recv+1
        [void]$script:GuiColMark.lines.Add([pscustomobject]@{ level=$Level; text=$Text }); if ($script:GuiColMark.lines.Count -gt 400) { $script:GuiColMark.lines.RemoveAt(0) }
        $t0=([string]$Text).Trim(); if ($t0.StartsWith('・')) { $t0=$t0.Substring(1) }
        $k=''; foreach($e in $script:GuiColMarkText.GetEnumerator()) { if ($t0 -ceq [string]$e.Value) { $k=[string]$e.Key } }
        if ($k -and -not $script:GuiColMark.marks.Contains($k)) { [void]$script:GuiColMark.marks.Add($k) }
        $script:GuiColMark.ok=[int]$script:GuiColMark.ok+1
    } catch { try { if ($null -ne $script:GuiColMark -and [object]::ReferenceEquals($script:GuiColMark.run,$Run) -and [bool]$script:GuiColMark.open -and -not $script:GuiColMark.marks.Contains('check_error')) { [void]$script:GuiColMark.marks.Add('check_error') } } catch {} }   # QF3-002-R1 review SF-1: fail closed
}
function Get-GuiCollectResultLines($Run) {
    # QF3-002 (H X-01): the collection result as the launcher showed it in THIS run's collection window: from the last line that starts
    # with '結果：' to the end of the window, verbatim (console rulers left out, blank lines -> gaps). Display only; @() when not found.
    if ($null -eq $Run -or $null -eq $script:GuiColMark -or -not [object]::ReferenceEquals($script:GuiColMark.run,$Run)) { return @() }
    $ls=@($script:GuiColMark.lines.ToArray()); $ri=-1
    for($i=0; $i -lt $ls.Count; $i++) { if (([string]$ls[$i].text).Trim().StartsWith('結果：')) { $ri=$i } }
    if ($ri -lt 0) { return @() }
    $out=New-Object System.Collections.ArrayList
    foreach($m in @($ls[$ri..($ls.Count-1)])) { $tx=([string]$m.text).Trim(); if ($tx -match '^=+$') { continue }; if ($tx -eq '') { if ($out.Count -gt 0 -and [string]$out[$out.Count-1].level -cne 'gap') { [void]$out.Add([pscustomobject]@{ level='gap'; text='' }) }; continue }; [void]$out.Add($m) }
    while ($out.Count -gt 0 -and [string]$out[$out.Count-1].level -ceq 'gap') { $out.RemoveAt($out.Count-1) }
    return @($out.ToArray())
}
function Get-GuiCollectionState($Run) {
    # QF3-002-R2 F02 (PURE): THIS run's collection check. 'problem' = an exact problem line was received in the window; 'check_failed' = no record
    # of this run, the window still open, a received line not fully checked, or check_error; 'clean' = every line checked and none matched.
    # "No match" alone is 'clean' (never a failure). Callers treat an exception as 'check_failed'.
    $g=$script:GuiColMark
    if ($null -eq $Run -or $null -eq $g -or -not [object]::ReferenceEquals($g.run,$Run)) { return 'check_failed' }
    foreach($k in @($script:GuiColMarkText.Keys)) { if ($g.marks.Contains([string]$k)) { return 'problem' } }
    if ([bool]$g.open -or $g.marks.Contains('check_error') -or [int]$g.recv -ne [int]$g.ok) { return 'check_failed' }
    return 'clean'
}
function Test-GuiAnswerAllowed([string]$Token) {
    # QF3-002-R2 F01: checked right before a choice answer leaves the GUI (button click), independent of the check box and of the screen state.
    # S17 (srum_b0_declared) in use 1, current run / current question: a token other than the safe first one is refused unless THIS run's
    # collection check is 'clean'. Other questions and the safe first token: allowed. An exception refuses everything except 'N'.
    try {
        $r=$script:GuiRun; $p=$r.proto.pending
        if ($null -eq $p -or [string]$p.type -cne 'ask') { return $true }
        $ch=@($p.msg.choices); if ($ch.Count -gt 0 -and $Token -ceq [string]$ch[0]) { return $true }
        if ([string]$p.id -cne 'srum_b0_declared' -or [string]$r.mode -cne '1') { return $true }
        return ([string](Get-GuiCollectionState $r) -ceq 'clean')
    } catch { return ($Token -ceq 'N') }
}
function Get-GuiCollectionMarks($Run) {
    # QF3-002: the marks of THIS run (another run's marks never count). In fixed order lost, close_unchecked, case_index.
    if ($null -eq $Run -or $null -eq $script:GuiColMark -or -not [object]::ReferenceEquals($script:GuiColMark.run,$Run)) { return @() }
    return @(@(@($script:GuiColMarkText.Keys)+@('check_error')) | Where-Object { $script:GuiColMark.marks.Contains([string]$_) })
}
function Get-GuiMarkLines([string]$Id,[string]$Mode,$Marks) {
    # QF3-002 K-Q3-B01 / B02 / F01 (PURE, display only); R2: H R3-G01..G04 / G06 texts; check_error alone (the result could not be read) is told
    # apart from a detected problem (R2-F03); both present: the detected problem first, then one line about the unread part.
    $m=@($Marks); if ($m.Count -eq 0) { return @() }
    $real=@($m | Where-Object { [string]$_ -cne 'check_error' }); $ce=($m -ccontains 'check_error')
    $seen=@($real | ForEach-Object { $s0=[string]$script:GuiColMarkText[[string]$_]; if ($s0.StartsWith('結果：')) { $s0=$s0.Substring(3) }; '・'+$s0 })   # H R3-G06 (display only)
    if ($ce -and $real.Count -gt 0) { $seen=@($seen)+@('・（このほかに、受け取った保存の結果の行の一部を、この画面で読み取れませんでした）') }
    if ($Id -ceq 'srum_b0_declared' -and $Mode -ceq '1') {
        if ($real.Count -gt 0) { return @(@('【「はい」を選べません】今回の証拠保全で、次の表示がありました。保存した記録が完全かどうか確かめられないため、SRUM の解析には進めません。')+$seen+@('「いいえ」を選んでください。取得済みの SRUM は消えません。記録フォルダは消さずに、この後の結果の画面で「証拠保全の確認」と「次にすること」を確かめ、記録を取り直すか、詳しい人や専門家に相談してください。')) }
        return @('【「はい」を選べません】保存した記録の確認結果を読み取れませんでした。記録に異常があるとは限りませんが、正しく保存できたか判断できないため、SRUM の解析には進めません。','「いいえ」を選び、次の結果画面で保存状況を確認してください。取得済みの SRUM は残ります。')
    }
    if ($Id -ceq 'srumb_acquire' -and @('1','2') -ccontains $Mode) {
        if ($real.Count -gt 0) { return @(@('【取得しないことをおすすめします】先ほど保存した記録に問題があるか、確認が終わっていません。下に理由を表示しています。取得時にシャドウコピーが作られ、調査の手がかりが上書きされるおそれがあります。記録を取り直す場合や専門家に相談する場合は「取得しない」を選んでください。')+$seen) }
        return @('【取得しないことをおすすめします】先ほど保存した記録の確認結果を読み取れませんでした。異常が見つかったとは限りませんが、正しく保存できたか判断できません。取得時のシャドウコピー作成で調査の手がかりが上書きされるおそれがあります。「取得しない」を選んでください。')
    }
    if ($Id -ceq 'analysis_gate' -and @('1','2') -ccontains $Mode) {
        if ($real.Count -gt 0) { return @(@('【注意】保存した記録に問題があるか、確認が終わっていません。下の理由を確認してください。記録が完全な写しでない可能性があります。残った記録で調査しても結果をそのまま信頼しないでください。記録フォルダを消さずに専門家に相談してください。')+$seen) }
        return @('【注意】保存した記録の確認結果を読み取れませんでした。記録に異常があるとは限りませんが、正しく保存できたか分かりません。残っている記録で調査しても、結果をそのまま信頼しないでください。')
    }
    return @()
}
function Get-GuiCollectionCheck($Res) {
    # QF3 UX-04 (PURE, display only): the "証拠保全の確認" lines from a CHECKED result line, for a run that saved records (use 1 / 2).
    # Fail closed: a value that is missing, or not from a normal end with a confirmed case, is shown as "確認できませんでした" (never as fine).
    # Uses only collection.cls / case_confirmed / problems (the fixed words of the launcher's Get-B0Result); categories are not touched.
    if ($null -eq $Res) { return @() }
    $g={ param($o,$n,$d) if ($null -eq $o) { return $d }; $p=$o.PSObject.Properties[$n]; if ($null -eq $p -or $null -eq $p.Value) { return $d }; return $p.Value }
    if (@('1','2') -cnotcontains [string](& $g $Res 'mode' '')) { return @() }
    $col=& $g $Res 'collection' $null
    if (-not [bool](& $g $col 'ran' $false) -or -not [bool](& $g $col 'started' $false)) { return @() }
    $cls=[string](& $g $col 'cls' ''); $conf=[bool](& $g $col 'case_confirmed' $false); $pb=@(& $g $col 'problems' @())
    if (@('NOT_STARTED','CANCELLED','not_run') -ccontains $cls) { return @() }
    $done=(@('COMPLETED','PARTIAL') -ccontains $cls); $norm=($done -and $conf); $nc='確認できませんでした'
    $l=New-Object System.Collections.ArrayList
    # E SUPPLEMENT_01 3.3: COMPLETED / PARTIAL with a confirmed case = every problem word was examined, so a missing word means "not found";
    # FAILED = only 'lost' was examined; unconfirmed / UNKNOWN = nothing can be said
    [void]$l.Add('記録フォルダ：'+$(if($conf -and ($done -or $cls -ceq 'FAILED')){'確認できました'}else{$nc}))
    [void]$l.Add('保存の処理：'+$(if($norm){'最後まで終わりました'}elseif($cls -ceq 'FAILED'){'正常に終了したことを確認できませんでした'}else{$nc}))
    [void]$l.Add('NIKKE の記録（debug.log）：'+$(if(-not $norm){$nc}elseif($pb -ccontains 'debug_log'){'保存できませんでした'}elseif($pb -ccontains 'debug_some_roots'){'一部の NIKKE フォルダで保存できませんでした'}else{'保存しました'}))
    [void]$l.Add('保存した記録の消失・変化：'+$(if(($norm -or $cls -ceq 'FAILED') -and $pb -ccontains 'lost'){'見つかりました'}elseif(-not $norm){$nc}elseif($pb -ccontains 'close_unchecked' -or $pb -ccontains 'case_index'){'確認を最後まで行えませんでした'}else{'保存の最後の確認では見つかりませんでした'}))
    if ($norm -and $cls -ceq 'COMPLETED') { [void]$l.Add('「【完了】証拠保全」は、上の 4 つに問題がなく、ほかの保存の問題も見つからなかった状態です。') }
    [void]$l.Add('PC のすべての記録を保存できたという意味ではありません。')
    if ($norm -and $pb -ccontains 'debug_log') { [void]$l.Add('NIKKE のフォルダが見つからなかった場合や、選ばずに進んだ場合にも、この表示が出ます。') }
    return @($l.ToArray())
}
function Get-GuiResultView($Res,[bool]$Broken,$ExitCode,[bool]$HelloSeen,[bool]$ModeUnavailable,[bool]$ModeSent=$true,[string]$SrumbIntent='') {
    # PURE: the result screen from a CHECKED result line (Test-GuiResult). category = ok | partial | not_evaluable | failed |
    # cleanup_unconfirmed | unknown | not_started; the worst one is the title, every part is listed. "not started" needs an explicit basis
    # (nothing of collection / analysis / SRUM started, exit 0 / 11 / 12 / 30); restart only then. Broken / unchecked -> unknown.
    # Reading order of the screen: verdict (conclusion of the investigation, never mixed up with the state of the tool) -> title / detail -> warnings
    # (only the most important ones) -> items (what was done / not done, each with a fixed status word) -> next (what to do now).
    # 'integrity' = saved records are missing / changed, or the preserved SRUM originals failed their re-check: worse than every other category.
    $items=New-Object System.Collections.ArrayList; $warns=New-Object System.Collections.ArrayList; $next=New-Object System.Collections.ArrayList; $verdict=''; $vlevel=''
    $todo={ param($t) if ($t -and -not $next.Contains([string]$t)) { [void]$next.Add([string]$t) } }
    $keep='保存先のフォルダやシャドウコピーは、削除しないでください。'
    $mk={ param($cat,$title,$detail) [pscustomobject]@{ category=$cat; title=$title; detail=$detail; items=@($items); warnings=@($warns); next=@($next); verdict=$verdict; verdictLevel=$vlevel; restart=($cat -ceq 'not_started'); report=$null; caseDir=$null; dest=$null } }
    if (-not $HelloSeen) {
        if ($ExitCode -eq 2) { return (& $mk 'not_started' 'ツールのファイルが見つかりません' 'ZIP ファイルをすべて展開してから、もう一度お試しください。') }
        return (& $mk 'not_started' 'ツールを起動できませんでした' 'このツールは何も始めていません。ZIP ファイルをすべて展開した場所から、もう一度お試しください。それでも起動しない場合は、NIKKE_DFIRを起動.cmd をお使いください。')
    }
    if (($Broken -or $null -eq $Res) -and -not $ModeSent) {
        return (& $mk 'not_started' '開始しませんでした' 'この画面とツールの間のやり取りを確認できなかったため、収集・調査・SRUM の処理は始めていません。ZIP ファイルを展開し直してから、もう一度お試しください。')
    }
    if ($Broken -or $null -eq $Res) {
        [void]$items.Add('この画面とツールの間のやり取りが途切れたか、結果の通知を確認できませんでした（途切れた後は、新しい処理を始めていません）。')
        $v0=& $mk 'unknown' '処理の状態を確認できません' ('処理が残っている可能性があります。別のウィンドウが開いている場合は、閉じるまで待ってください。'+$keep+'もう一度実行する前に、詳しい人や専門家に相談してください。')
        $v0.restart=$false; return $v0
    }
    $g={ param($o,$n,$d) if ($null -eq $o) { return $d }; $p=$o.PSObject.Properties[$n]; if ($null -eq $p -or $null -eq $p.Value) { return $d }; return $p.Value }
    $cats=New-Object System.Collections.ArrayList
    $ex=[int](& $g $Res 'exit' 13)
    $col=& $g $Res 'collection' $null; $an=& $g $Res 'analysis' $null; $sb=& $g $Res 'srumb' $null; $sa=& $g $Res 'srum_a' $null
    $started=$false; $imp=''
    if ([bool](& $g $col 'ran' $false)) {
        $cls=[string](& $g $col 'cls' 'UNKNOWN'); $conf=[bool](& $g $col 'case_confirmed' $false)
        if ([bool](& $g $col 'started' $false) -and @('NOT_STARTED','CANCELLED') -cnotcontains $cls) { $started=$true }   # review K P2-4: no case made = nothing kept
        switch -CaseSensitive ($cls) {
            'COMPLETED' { if ($conf) { [void]$items.Add('【完了】証拠保全：記録を保存しました（保存の処理は最後まで終わりました）。') } else { [void]$items.Add('【未確認】証拠保全：処理は終わりましたが、保存された記録を確認できませんでした。'); [void]$cats.Add('unknown') } }
            'PARTIAL' { if ($conf) {
                    $pb=@(& $g $col 'problems' @())
                    if ($pb -ccontains 'lost') {
                        [void]$items.Add('【異常あり】証拠保全：保存した記録の一部が、保存の後に消えたか変わっています。この記録は、完全な写しではありません。'); [void]$cats.Add('integrity')
                        [void]$warns.Add('保存した記録の一部が、消えたか変わっています。セキュリティソフトが隔離した可能性があります。記録フォルダは消さずに、セキュリティソフトの履歴を確認してください。')
                        & $todo '駆除や初期化の前に、詳しい人や専門家に相談してください（残っている記録が、調査の手がかりになります）。'
                    } else { [void]$items.Add('【一部だけ】証拠保全：保存の処理は最後まで終わりましたが、一部の記録を保存できませんでした（部分取得）。保存できなかった記録は調べられません。NIKKE のフォルダが見つからない PC や、フォルダを選ばなかった場合も、この表示になります。'); [void]$cats.Add('partial') }
                    foreach($w in $pb) { if ($script:GuiProblemText.ContainsKey([string]$w)) { $pt=$script:GuiProblemText[[string]$w]; if ([string]$pt[0]) { [void]$items.Add('　証拠保全の問題：'+[string]$pt[0]) }; & $todo ([string]$pt[1]) } elseif ([string]$w -cne 'lost') { [void]$items.Add('　証拠保全の問題：そのほかの問題（'+[string]$w+'）。詳しくは「経過の詳細」を確認してください。') } }
                } else { [void]$items.Add('【未確認】証拠保全：処理は終わりましたが、保存された記録を確認できませんでした。'); [void]$cats.Add('unknown') } }
            'FAILED' {
                if (@(& $g $col 'problems' @()) -ccontains 'lost') {   # R3 F-01: also after a stop half-way
                    [void]$items.Add('【異常あり】証拠保全：保存した記録の一部が、保存の後に消えたか変わっています。'); [void]$cats.Add('integrity')
                    [void]$warns.Add('保存した記録の一部が、消えたか変わっています。セキュリティソフトが隔離した可能性があります。記録フォルダは消さずに、セキュリティソフトの履歴を確認してください。')
                    & $todo '駆除や初期化の前に、詳しい人や専門家に相談してください（残っている記録が、調査の手がかりになります）。'
                }
                [void]$items.Add('【未完了】証拠保全：保存の処理が正常に終了したことを確認できませんでした（途中で止まった場合や、終わり方を確かめられなかった場合です）。途中までの記録だけが残っている可能性があります。もう一度起動する前に、収集用の黒いウィンドウが残っていないことを確かめてください（記録は消さないでください）。'); [void]$cats.Add('failed') }
            'NOT_STARTED' { [void]$items.Add('【失敗】証拠保全：開始できませんでした。何も保存されていません。') }
            'CANCELLED' { [void]$items.Add('【未実施】証拠保全：開始前にやめました。何も保存していません。') }
            default { [void]$items.Add('【未確認】証拠保全：状態を確認できませんでした。'); [void]$cats.Add('unknown'); $started=$true }
        }
    }
    $ast=[string](& $g $an 'state' 'not_run'); $mode=[string](& $g $Res 'mode' 'none')
    switch -CaseSensitive ($ast) {
        'succeeded' {
            [void]$items.Add('【完了】調査：レポートを作成しました。侵害の判定は、レポートで確認してください。'); $started=$true
            $vw=[string](& $g $an 'verdict' 'none'); $verdict=[string](& $g $an 'verdict_ja' ''); if ($verdict) { $verdict='調査の結論：'+$verdict }
            $vlevel=$(if(@('X1','X2','X4') -ccontains $vw){'positive'}elseif($vw -ceq 'XU_suspicious'){'suspicious'}elseif(@('X0','X0_low') -ccontains $vw){'none_found'}else{'undetermined'})
            & $todo 'レポートを開き、最初の「結果のまとめ」にある結論と「今後の対応」を確認してください。'
            if ([bool](& $g $an 'report_warnings' $false)) { [void]$warns.Add('レポートの最初に「重要な警告」があります。必ず確認してください。') }
        }
        'not_run' { if ($mode -ceq '2' -and $started) {
            # R3 F-04: "only the evidence was saved" is said only when the saved case was confirmed
            $sv=([bool](& $g $col 'case_confirmed' $false) -and @('COMPLETED','PARTIAL') -ccontains [string](& $g $col 'cls' ''))
            [void]$items.Add('【未実施】調査：今回は行っていません（「証拠保全のみ」を選んだため）。'); $vlevel='undetermined'
            $verdict=$(if($sv){'調査の結論：まだありません。証拠の保存だけを行いました。感染の有無は調べていません。'}else{'調査の結論：まだありません。感染の有無は調べていません。'}); if ($sv) { & $todo '調査をするときは、このツールを起動し直して「調査のみ」を選び、保存した記録フォルダを指定してください。' } } }
        'failed' { [void]$items.Add('【失敗】調査：レポートを作成できませんでした（正常なレポートを確認できませんでした）。保存した記録は、後から「調査のみ」で調査できます。'); [void]$cats.Add('failed'); $started=$true }
        'not_allowed' { [void]$items.Add('【未実施】調査：保存した記録を確認できなかったため、自動では調査していません。'); [void]$cats.Add('failed') }
        'declined' { [void]$items.Add('【未実施】調査：行っていません（やめました）。記録は後から「調査のみ」で調査できます。') }
        'not_started' { [void]$items.Add('【失敗】調査：開始できませんでした。'); [void]$cats.Add('failed') }
        'unknown' { [void]$items.Add('【未確認】調査：終了を確認できませんでした。'); [void]$cats.Add('unknown'); $started=$true }
    }
    # GUI-R03: SRUM B contract states S0..S7 (J final hand-off sec. 6)
    $sbl=@(@(& $g $sb 'lines_ja' @()) | ForEach-Object { ConvertTo-GuiSafeText ([string]$_) })   # reason / next lines of the launcher (fixed sentences)
    $sbs=[string](& $g $sb 'state' 'none'); $sar=[bool](& $g $sa 'ran' $false)
    switch -CaseSensitive ($sbs) {
        'none' { if ($SrumbIntent -ceq 'yes' -and -not $sar) { [void]$items.Add('【未実施】SRUM の取得：行っていません（SRUM の取得は始まりませんでした。理由は「経過の詳細」で確認してください）。「通信なし」「問題なし」という意味ではありません。') } }   # R6 UXREV D2-2: the none state alone does not tell why
        'S0' { [void]$items.Add('【未実施】SRUM の取得：行っていません（開始していないことを確認しました）。') }
        'S1' { [void]$items.Add('【安全のため停止】SRUM の取得：取得の前の安全の確認で止まりました（シャドウコピーは作っていません）。'); [void]$cats.Add('not_evaluable'); $started=$true }
        'S2' { [void]$items.Add('【失敗・後処理は未確認】SRUM の取得：開始した後に失敗しました。後処理（シャドウコピーの削除など）が終わったことを確認できていません。'); [void]$cats.Add('failed'); [void]$cats.Add('cleanup_unconfirmed'); $started=$true }
        'S3' { [void]$items.Add('【一部だけ】SRUM の取得：一部だけ取得しました（部分取得。後処理は確認済み）。'); [void]$cats.Add('partial'); $started=$true }
        'S4' { [void]$items.Add('【安全のため停止・後処理は未確認】SRUM の取得：安全のため途中で止まり、取得結果は使いません（HOLD）。後処理（シャドウコピーの削除など）が終わったことを確認できていません。'); [void]$cats.Add('cleanup_unconfirmed'); $started=$true }
        'S5' { [void]$items.Add('【完了】SRUM の取得：取得しました（後処理は確認済み）。'); $started=$true }
        'S6' { [void]$items.Add('【後処理は未確認】SRUM の取得：後処理（シャドウコピーの削除など）が終わっていないか、確認できていません。'); [void]$cats.Add('cleanup_unconfirmed'); $started=$true }
        default { [void]$items.Add('【未確認】SRUM の取得：状態を確認できませんでした。'); [void]$cats.Add('unknown'); $started=$true }
    }
    if (@('S1','S2','S4','S6','S7') -ccontains $sbs) {
        foreach($x in $sbl) { if ($x.StartsWith('次にすること：',[StringComparison]::Ordinal)) { & $todo $x.Substring(7) } else { [void]$items.Add('　'+$x) } }
        if ($sbl.Count -eq 0) { [void]$items.Add('　止まった理由を確認できませんでした。') }
    }
    if (@('S2','S4','S6','S7') -ccontains $sbs) { [void]$warns.Add('SRUM の取得の後処理（一時的なシャドウコピーの削除など）が終わったことを確認できていません。シャドウコピーは、手で削除しないでください。') }
    if (@('S3','S5') -ccontains $sbs -and -not $sar) {
        # C1a-05: in mode 2 ("preserve only") the import is not part of what was chosen: listed, not counted as an incomplete evaluation
        if ($mode -ceq '2') { [void]$items.Add('【未実施】SRUM の取り込み（解析）：今回は行っていません（「証拠保全のみ」を選んだため）。取得した SRUM は保存されています。'); & $todo '取得した SRUM は、後から「アプリの通信量の記録（SRUM）を調べる」で調べられます。' }
        else { [void]$items.Add('【未実施】SRUM の取り込み（解析）：行っていません。取得した SRUM は保存されています（後から「アプリの通信量の記録（SRUM）を調べる」で取り込めます）。'); [void]$cats.Add('not_evaluable') }
    }
    if ($sar) {
        $started=$true
        $imp=[string](& $g $sa 'import' 'unknown'); $par=[string](& $g $sa 'parser' 'unconfirmed'); $wa=[string](& $g $sa 'work_area' 'unknown'); $sre=[string](& $g $sa 'sre' 'not_run')
        $srw=[string](& $g $sa 'reason' 'none'); $srt=ConvertTo-GuiSafeText ([string](& $g $sa 'reason_ja' '')); $srn=ConvertTo-GuiSafeText ([string](& $g $sa 'next_ja' ''))
        if ([string](& $g $sa 'source_recheck' 'unknown') -ceq 'mismatch') {
            # C3b-01: shown first, in the result screen itself
            $warns.Insert(0,'【最優先の警告】保全した SRUM のファイルが、解析の間に変わったか、壊れています。この SRUM の解析結果は信頼できません。')
            [void]$items.Add('【異常あり】SRUM の保全した原本：完全性の確認で、不一致が見つかりました。'); [void]$cats.Add('integrity')
            & $todo '保全した SRUM の記録とフォルダは、消したり動かしたりせずに、詳しい人や専門家に相談してください。'
        }
        if ($srw -ceq 'index_mismatch') {
            # R2 F-3: the hash list of the imported set differs: an integrity problem, not only "the record could not be finalized"
            $warns.Insert(0,'【最優先の警告】取り込んだ SRUM のファイルの一覧が、確認した値と一致しません。この SRUM の解析結果は信頼できません。')
            [void]$items.Add('【異常あり】SRUM の取り込み：完全性の確認で、不一致が見つかりました。'); [void]$cats.Add('integrity')
        }
        switch -CaseSensitive ($imp) {
            'partial' { [void]$items.Add('【一部だけ】SRUM の取り込み：取り込みましたが、保全した SRUM のファイルが完全であることを確認できていません。'); [void]$cats.Add('partial') }
            'complete' { [void]$items.Add('【完了】SRUM の取り込み：完了しました。') }
            'not_started' { [void]$items.Add('【未実施】SRUM の取り込み：開始していません。'); [void]$cats.Add('not_evaluable') }
            'failed' { [void]$items.Add('【失敗】SRUM の取り込み：失敗しました。'); [void]$cats.Add('failed') }
            default { [void]$items.Add('【未確認】SRUM の取り込み：終了を確認できませんでした。'); [void]$cats.Add('unknown') }
        }
        if (@('complete','partial') -ccontains $imp) {
            switch -CaseSensitive ($par) {
                'parsed' { [void]$items.Add('【完了】SRUM の解析：最後まで行われたと報告されています。') }
                'partial' { [void]$items.Add('【一部だけ】SRUM の解析：すべての記録を解析し終えたとは確認できていません（アプリやユーザーを特定できない記録がある場合などを含みます）。確認できた記録を使っています。'); [void]$cats.Add('partial') }
                'failed' { [void]$items.Add('【失敗】SRUM の解析：失敗、または信頼できない結果と報告されています。'); [void]$cats.Add('failed') }
                'not_parsed' { [void]$items.Add('【判定不能】SRUM の解析：正常な解析結果はありません。'); [void]$cats.Add('not_evaluable') }
                default { [void]$items.Add('【未確認】SRUM の解析：解析結果を確認できませんでした。'); [void]$cats.Add('unknown') }
            }
            switch -CaseSensitive ($sre) {
                'evaluated' { if ([string](& $g $sa 'preserved' 'unknown') -ceq 'complete') { [void]$items.Add('【完了】SRUM の評価：確認できた記録で評価しました。すべての記録を確認したという意味ではなく、感染や通信の有無の証明でもありません。') } else { [void]$items.Add('【一部だけ】SRUM の評価：評価しましたが、保存した SRUM のファイルが完全かどうかを確認できていません。結果は、確認できた範囲だけのものです。'); [void]$cats.Add('partial') } }   # C3b-03
                'evaluated_partial' { [void]$items.Add('【一部だけ】SRUM の評価：一部の記録だけで評価しました。評価に使えなかった記録は調べられていません。「問題なし」という意味ではありません。'); [void]$cats.Add('partial') }
                'not_evaluable' { [void]$items.Add('【判定不能】SRUM の評価：評価できませんでした（「通信なし」「問題なし」という意味ではありません）。'); [void]$cats.Add('not_evaluable') }
                default { [void]$items.Add('【未確認】SRUM の評価：評価は完了していません（未確認）。'); [void]$cats.Add('not_evaluable') }
            }
        }
        # C3b-02: why the SRUM A tool stopped. 'none' after an unsuccessful run = the reason could not be learned, and that is said.
        if (@('none','unknown') -cnotcontains $srw -and $srt) { [void]$items.Add('　SRUM の処理の状況：'+$srt); & $todo $srn }
        elseif ($srw -ceq 'unknown' -or @('failed','unknown') -ccontains $imp -or ($imp -ceq 'complete' -and @('failed','unconfirmed') -ccontains $par)) { [void]$items.Add('　SRUM の処理の状況：止まった理由を確認できませんでした。調査記録と、作られている SRUM のフォルダやファイルは、消さずにそのままにしてください。') }
        if ([bool](& $g $sa 'partial' $false)) { [void]$items.Add('SRUM：一部の記録しか取得できませんでした。結果は取得できた範囲に限られます。'); [void]$cats.Add('partial') }
        if (@('left','unconfirmed','unknown') -ccontains $wa) { [void]$items.Add('SRUM：解析用の一時的な作業領域が残っている可能性があります（共有しないでください。削除はしていません）。'); [void]$cats.Add('cleanup_unconfirmed') }
        if ([string](& $g $sa 'source_recheck' 'unknown') -ceq 'unknown' -and $srw -cne 'index_mismatch' -and (@('complete','partial') -ccontains $imp -or ($imp -ceq 'failed' -and $wa -cne 'clean'))) {
            # R3 F-03: without the completion record this screen cannot know the result of the re-check of the originals
            & $todo 'SRUM の解析結果のフォルダに srum_result_ja.txt がある場合は、必ず開いてください。この画面に出ていない警告（【最優先の警告】など）が書かれていることがあります。保全した原本の完全性の不一致が書かれている場合は、その SRUM の結果を使わず、何も消さずに専門家に相談してください。'
        }
        if ($imp -ceq 'complete') { & $todo 'SRUM の詳しい結果は、SRUM の解析結果のフォルダの srum_result_ja.txt（作られている場合）で確認してください（場所は「経過の詳細」に表示しています）。' }   # the warnings themselves are shown on this screen (C3b-01 / 02)
    }
    if ($ex -eq 30 -and -not $started) { [void]$items.Add('SRUM の処理：開始しませんでした（理由は経過の詳細を確認してください）。') }
    if ($ex -eq 13) { [void]$cats.Add('unknown') }
    if ($ex -eq 31 -and $imp -cne 'partial' -and @($cats | Where-Object { @('integrity','unknown','cleanup_unconfirmed','failed','not_evaluable') -ccontains $_ }).Count -eq 0) { [void]$cats.Add('unknown') }   # 31 always has a reason; none found -> unknown
    if ($ModeUnavailable) { [void]$items.Add('選んだ内容は、この版またはこの PC では使えません。') }
    $order=@('integrity','unknown','cleanup_unconfirmed','failed','not_evaluable','partial')
    $cat=''; foreach($c in $order) { if ($cats -ccontains $c) { $cat=$c; break } }
    if (-not $cat) { if (-not $started -and @(0,11,12,30) -contains $ex) { $cat='not_started' } elseif (-not $started) { $cat='unknown' } else { $cat='ok' } }
    if ($cats -ccontains 'unknown') { & $todo '別のウィンドウ（黒い画面や SRUM の画面）が開いている場合は、閉じるまで待ってください。' }
    if ($cats -ccontains 'cleanup_unconfirmed' -or $cats -ccontains 'unknown') { & $todo ($keep+'もう一度実行する前に、詳しい人や専門家に相談してください。') }
    if ($cats -ccontains 'failed') { & $todo '保存先のフォルダは消さずに、そのままにしてください。' }
    $v=switch -CaseSensitive ($cat) {
        'integrity' { & $mk 'integrity' '保存した記録に異常があります' '記録の一部が、消えたか変わっています。この結果をそのまま信頼しないでください。記録は消さずに、詳しい人や専門家に相談してください。' }
        'unknown' { & $mk 'unknown' '処理の状態を確認できません' ('処理が残っている可能性があります。別のウィンドウが開いている場合は、閉じるまで待ってください。'+$keep+'もう一度実行する前に、詳しい人や専門家に相談してください。') }
        'cleanup_unconfirmed' { & $mk 'cleanup_unconfirmed' '後片付けが終わったか確認できません' ($keep+'もう一度実行する前に、詳しい人や専門家に相談してください。') }
        'failed' { & $mk 'failed' '正常に終了したことを確認できなかった処理があります' '保存先のフォルダは消さずに、そのままにしてください。自動ではやり直しません。必要な場合は、詳しい人や専門家に相談してください。' }
        'not_evaluable' { & $mk 'not_evaluable' 'SRUM（アプリの通信量の記録）は調べられませんでした' '「通信がなかった」「問題なし」という意味ではありません。ほかの結果は下の一覧を見てください。' }   # D2 UAT-UX-002/003: only SRUM items set not_evaluable
        'partial' { & $mk 'partial' '確認できた範囲での調査結果です' '確認できなかった部分があります。その部分は「問題なし」の根拠になりません。下の一覧を見てください。' }
        'not_started' { & $mk 'not_started' '開始しませんでした' '収集・調査・SRUM の処理は始めていません。' }
        default { & $mk 'ok' '終わりました' '結果は下の一覧で確認してください。感染していないことの保証ではありません。' }
    }
    if ($cat -ceq 'ok' -and $ast -cne 'succeeded') { $v.detail=('結果は下の一覧で確認してください。感染していないことや、通信がなかったことの保証ではありません。'+$(if($sar){'SRUM の解析結果は、選んだ保存先のフォルダにあります。'}else{''})) }   # H P1-3: no report -> no report wording
    if ($ast -ceq 'succeeded') { $rp=& $g $an 'report' $null; if ($rp -is [string]) { $v.report=$rp } }
    $cd=& $g $Res 'case_dir' $null; if ($cd -is [string] -and $cd) { $v.caseDir=$cd }
    $ds=& $g $col 'dest' $null; if ($ds -is [string] -and $ds) { $v.dest=$ds }
    return $v
}
function Test-GuiResult($Res) {
    # GUI-R02 (PURE): '' = the launcher's result line has every field with an allowed type / value and its parts agree; else a code.
    # Anything not '' makes the end "state not confirmed" (never "nothing started", never restartable).
    if ($null -eq $Res) { return 'missing' }
    $f={ param($o,$n) if ($null -eq $o) { return $null }; $p=$o.PSObject.Properties[$n]; if ($null -eq $p) { return $null }; return $p.Value }
    $has={ param($o,$n) ($null -ne $o) -and ($null -ne $o.PSObject.Properties[$n]) }
    $isS={ param($v) ($v -is [string]) }
    $isB={ param($v) ($v -is [bool]) }
    if (& $has $Res 'error') { return 'result_unavailable' }
    foreach($k in @('exit','basic_exit','mode','collection','case_dir','analysis','srumb','srum_a','final_record','prev_abnormal')) { if (-not (& $has $Res $k)) { return ('missing_'+$k) } }
    $ex=& $f $Res 'exit'; if (-not ($ex -is [int])) { return 'bad_exit' }
    $be=& $f $Res 'basic_exit'; if ($null -ne $be -and -not ($be -is [int])) { return 'bad_basic_exit' }
    $mo=& $f $Res 'mode'; if (@('none','1','2','3','S') -cnotcontains [string]$mo -or -not (& $isS $mo)) { return 'bad_mode' }
    $c=& $f $Res 'collection'; if (-not ($c -is [Management.Automation.PSCustomObject])) { return 'bad_collection' }
    foreach($k in @('ran','started','cls','case_confirmed','dest','problems')) { if (-not (& $has $c $k)) { return ('missing_collection_'+$k) } }
    $cr=& $f $c 'ran'; $cs=& $f $c 'started'; $cc=& $f $c 'cls'; $cf=& $f $c 'case_confirmed'; $cd=& $f $c 'dest'
    if (-not (& $isB $cr) -or -not (& $isB $cs) -or -not (& $isB $cf) -or ($null -ne $cd -and -not (& $isS $cd))) { return 'bad_collection_types' }
    if (@('not_run','COMPLETED','PARTIAL','FAILED','NOT_STARTED','CANCELLED','UNKNOWN') -cnotcontains [string]$cc) { return 'bad_collection_cls' }
    $cp=& $f $c 'problems'; if (-not (Test-GuiStrArray $cp 0 20 '^[a-z_]{2,32}$')) { return 'bad_collection_problems' }
    if (@(@($cp) | Where-Object { $_ }).Count -gt 0 -and [string]$cc -ceq 'COMPLETED') { return 'collection_problems_inconsistent' }
    if (-not $cr -and ($cs -or [string]$cc -cne 'not_run' -or $cf)) { return 'collection_not_run_inconsistent' }
    if ($cr -and [string]$cc -ceq 'not_run') { return 'collection_ran_inconsistent' }
    if (@('COMPLETED','PARTIAL') -ccontains [string]$cc -and -not $cs) { return 'collection_complete_not_started' }
    if (@('CANCELLED') -ccontains [string]$cc -and $cs) { return 'collection_cancelled_started' }
    $cdir=& $f $Res 'case_dir'; if ($null -ne $cdir -and -not (& $isS $cdir)) { return 'bad_case_dir' }
    $a=& $f $Res 'analysis'; if (-not ($a -is [Management.Automation.PSCustomObject]) -or -not (& $has $a 'state') -or -not (& $has $a 'report')) { return 'bad_analysis' }
    foreach($k in @('verdict','verdict_ja','report_warnings')) { if (-not (& $has $a $k)) { return ('missing_analysis_'+$k) } }
    $av=& $f $a 'verdict'; $at=& $f $a 'verdict_ja'
    if (@('none','unknown','X0','X0_contact','X0_low','X1','X2','X4','XU_suspicious','XU_coverage') -cnotcontains [string]$av -or -not (& $isS $av) -or -not (& $isS $at) -or $at.Length -gt 400 -or -not (& $isB (& $f $a 'report_warnings'))) { return 'bad_analysis_verdict' }
    if (([string](& $f $a 'state') -cne 'succeeded') -and [string]$av -cne 'none') { return 'analysis_verdict_inconsistent' }
    $as=& $f $a 'state'; $ar=& $f $a 'report'
    if (@('not_run','declined','not_allowed','not_started','succeeded','failed','unknown') -cnotcontains [string]$as) { return 'bad_analysis_state' }
    if (([string]$as -ceq 'succeeded') -ne (& $isS $ar)) { return 'analysis_report_inconsistent' }
    if ($null -ne $ar -and -not (& $isS $ar)) { return 'bad_analysis_report' }
    $b=& $f $Res 'srumb'; if (-not ($b -is [Management.Automation.PSCustomObject]) -or -not (& $has $b 'state') -or -not (& $has $b 'cleanup')) { return 'bad_srumb' }
    foreach($k in @('record','codes','lines_ja','shadow','preexisting')) { if (-not (& $has $b $k)) { return ('missing_srumb_'+$k) } }
    if (@('none','found','ambiguous','root_unchecked','untrusted','unreadable','invalid') -cnotcontains [string](& $f $b 'record')) { return 'bad_srumb_record' }
    if (-not (Test-GuiStrArray (& $f $b 'codes') 0 17 '^[A-Z][A-Z0-9_]{2,63}$') -or -not (Test-GuiStrArray (& $f $b 'lines_ja') 0 20 '^[^\x00-\x1F]{1,800}$')) { return 'bad_srumb_reason' }
    if (@('n/a','not_created','creation_unknown','deleted','kept_uncertain','failed','unknown') -cnotcontains [string](& $f $b 'shadow') -or @('n/a','true','false','unknown') -cnotcontains [string](& $f $b 'preexisting')) { return 'bad_srumb_facts' }
    $bs=[string](& $f $b 'state'); $bc=[string](& $f $b 'cleanup')
    if (@('none','S0','S1','S2','S3','S4','S5','S6','S7') -cnotcontains $bs) { return 'bad_srumb_state' }
    $bcx=$(if(@('S2','S4','S6','S7') -ccontains $bs){'unconfirmed'}elseif($bs -ceq 'none'){'n/a'}else{'confirmed'})
    if ($bc -cne $bcx) { return 'srumb_cleanup_inconsistent' }
    if ($bc -ceq 'unconfirmed' -and $ex -ne 31) { return 'srumb_exit_inconsistent' }
    $s=& $f $Res 'srum_a'; if (-not ($s -is [Management.Automation.PSCustomObject])) { return 'bad_srum_a' }
    foreach($k in @('ran','import','parser','work_area','partial','sre','reason','reason_ja','next_ja','source_recheck','preserved')) { if (-not (& $has $s $k)) { return ('missing_srum_a_'+$k) } }
    $sr=& $f $s 'ran'; if (-not (& $isB $sr) -or -not (& $isB (& $f $s 'partial'))) { return 'bad_srum_a_types' }
    $si=[string](& $f $s 'import'); $sp=[string](& $f $s 'parser'); $sw=[string](& $f $s 'work_area'); $se=[string](& $f $s 'sre')
    $sn=& $f $s 'reason'; $sj=& $f $s 'reason_ja'; $sx=& $f $s 'next_ja'
    if (-not (& $isS $sn) -or $sn -cnotmatch '^[a-z_]{2,32}$' -or -not (& $isS $sj) -or $sj.Length -gt 800 -or -not (& $isS $sx) -or $sx.Length -gt 800) { return 'bad_srum_a_reason' }
    if (@('n/a','match','mismatch','not_performed','unknown') -cnotcontains [string](& $f $s 'source_recheck') -or @('n/a','complete','incomplete','unknown') -cnotcontains [string](& $f $s 'preserved')) { return 'bad_srum_a_integrity' }
    if ($sr -and ([string](& $f $s 'source_recheck') -ceq 'n/a' -or [string](& $f $s 'preserved') -ceq 'n/a')) { return 'srum_a_integrity_inconsistent' }
    if (-not $sr) { if ($si -cne 'not_run' -or $sp -cne 'n/a' -or $sw -cne 'n/a' -or $se -cne 'n/a' -or [bool](& $f $s 'partial')) { return 'srum_a_not_run_inconsistent' } }
    else {
        if (@('complete','partial','not_started','failed','unknown') -cnotcontains $si) { return 'bad_srum_a_import' }
        if (@('parsed','partial','not_parsed','failed','unconfirmed') -cnotcontains $sp) { return 'bad_srum_a_parser' }
        if (@('clean','left','unconfirmed','unknown') -cnotcontains $sw) { return 'bad_srum_a_work_area' }
        if (@('not_run','evaluated','evaluated_partial','not_evaluable','stopped') -cnotcontains $se) { return 'bad_srum_a_sre' }
    }
    if (@('written','no_destination','exists','write_failed','not_attempted') -cnotcontains [string](& $f $Res 'final_record')) { return 'bad_final_record' }
    if (-not (& $isB (& $f $Res 'prev_abnormal'))) { return 'bad_prev_abnormal' }
    if ([string]$mo -ceq 'none' -and ($cr -or [string]$as -cne 'not_run' -or $sr -or $bs -cne 'none')) { return 'mode_none_inconsistent' }
    return ''
}
function Test-GuiResultFolder([string]$Path) {
    if ([string]::IsNullOrEmpty($Path)) { return 'cancelled' }
    if ($Path.StartsWith('\\')) { return 'not_local' }
    if ($Path -notmatch '^[A-Za-z]:\\') { return 'not_rooted' }
    if ($Path -match '["\x00-\x1F]') { return 'bad_char' }
    if (-not [IO.Directory]::Exists($Path)) { return 'missing' }
    if (-not (Test-GuiNoReparse $Path)) { return 'reparse' }
    return ''
}
function Test-GuiOpenableFile([string]$Path,[string[]]$Ext) {
    if ([string]::IsNullOrEmpty($Path) -or $Path.StartsWith('\\') -or $Path -notmatch '^[A-Za-z]:\\' -or $Path -match '["\x00-\x1F]') { return $false }
    if ($Ext -notcontains ([IO.Path]::GetExtension($Path)).ToLowerInvariant()) { return $false }
    if (-not [IO.File]::Exists($Path)) { return $false }
    return (Test-GuiNoReparse $Path)
}
function Open-GuiFolder([string]$Path) {
    if ((Test-GuiResultFolder $Path) -ne '') { return $false }
    $psi=New-Object Diagnostics.ProcessStartInfo
    $psi.FileName=$Path.TrimEnd('\')+'\'; $psi.UseShellExecute=$true; $psi.Verb='open'
    try { $p=[Diagnostics.Process]::Start($psi); if ($null -ne $p) { $p.Dispose() }; return $true } catch { return $false }
}
function Open-GuiFileInFolder([string]$Path) {
    # Shows the file selected in Explorer (nothing is opened or run). Explorer from the Windows folder (GetFolderPath), local file only.
    if (-not (Test-GuiOpenableFile $Path @('.md','.txt'))) { return $false }
    $ex=[IO.Path]::Combine([Environment]::GetFolderPath('Windows'),'explorer.exe')
    $psi=New-Object Diagnostics.ProcessStartInfo
    $psi.FileName=$ex; $psi.Arguments=('/select,"'+$Path+'"'); $psi.UseShellExecute=$false
    try { $p=[Diagnostics.Process]::Start($psi); if ($null -ne $p) { $p.Dispose() }; return $true } catch { return $false }
}
function Get-GuiEnvironmentProblem {
    try {
        if (-not [Environment]::Is64BitProcess) { return 'not_x64' }
        if ($PSVersionTable.PSVersion.Major -ne 5) { return 'not_ps51' }
        if ([string]$ExecutionContext.SessionState.LanguageMode -cne 'FullLanguage') { return 'language_mode' }
        if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne [Threading.ApartmentState]::STA) { return 'not_sta' }
        $id=[Security.Principal.WindowsIdentity]::GetCurrent()
        $sid=[string]$id.User.Value
        if (@('S-1-5-18','S-1-5-19','S-1-5-20') -contains $sid) { return 'service_account' }
        foreach($g in $id.Groups) { if ([string]$g.Value -ceq 'S-1-5-6') { return 'service_account' } }
        if ((New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { return 'elevated' }
        return ''
    } catch { return 'unknown' }
}
function Get-GuiEnvironmentText([string]$Code) {
    switch ($Code) {
        'elevated'        { return '「管理者として実行」では使えません。ファイルをふつうにダブルクリックして、起動し直してください。' }
        'service_account' { return 'このアカウントでは使えません。ふだんお使いのアカウントで起動してください。' }
        'not_sta'         { return '「NIKKE_DFIR_GUIを起動.cmd」から起動してください。' }
        { @('not_x64','not_ps51','language_mode') -contains $_ } { return 'この PC では GUI を使えません。「NIKKE_DFIRを起動.cmd」から起動してください。' }
        default           { return '実行環境を確認できませんでした。「NIKKE_DFIRを起動.cmd」から起動してください。' }
    }
}
function Test-GuiCanStart { if ($null -eq $script:GuiRun) { return $true }; return ([bool]$script:GuiRun.finished -and [bool]$script:GuiRun.restartAllowed) }
function Test-GuiRunActive { return ($null -ne $script:GuiRun -and -not [bool]$script:GuiRun.finished) }
function New-GuiSingleInstance {
    $created=$false
    $m=New-Object Threading.Mutex($true,'Local\NIKKE_DFIR_GUI_PMI001',[ref]$created)
    if (-not $created) { $m.Dispose(); return $null }
    return $m
}
function Get-GuiBannerCheck([string]$Path) {
    # Path form, reparse chain, size, PNG signature, IHDR (1..4096, about 2:1) and pinned SHA-256 BEFORE decoding.
    $r=[ordered]@{ ok=$false; code=''; bytes=$null }
    if ((Test-GuiKitPathString $Path) -ne '') { $r.code='bad_path'; return [pscustomobject]$r }
    if (-not [IO.File]::Exists($Path)) { $r.code='missing'; return [pscustomobject]$r }
    if (-not (Test-GuiNoReparse $Path)) { $r.code='reparse'; return [pscustomobject]$r }
    try { $len=(New-Object IO.FileInfo $Path).Length } catch { $r.code='unreadable'; return [pscustomobject]$r }
    if ($len -le 33 -or $len -gt $script:GuiBannerMaxBytes) { $r.code='size'; return [pscustomobject]$r }
    try { $b=[IO.File]::ReadAllBytes($Path) } catch { $r.code='unreadable'; return [pscustomobject]$r }
    if ($b.Length -ne $len -or $b.Length -gt $script:GuiBannerMaxBytes) { $r.code='size'; return [pscustomobject]$r }
    $sig=[byte[]](0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A)
    for($i=0;$i -lt 8;$i++) { if ($b[$i] -ne $sig[$i]) { $r.code='not_png'; return [pscustomobject]$r } }
    if (-not ($b[12] -eq 0x49 -and $b[13] -eq 0x48 -and $b[14] -eq 0x44 -and $b[15] -eq 0x52)) { $r.code='not_png'; return [pscustomobject]$r }
    $w=([int]$b[16] -shl 24) -bor ([int]$b[17] -shl 16) -bor ([int]$b[18] -shl 8) -bor [int]$b[19]
    $h=([int]$b[20] -shl 24) -bor ([int]$b[21] -shl 16) -bor ([int]$b[22] -shl 8) -bor [int]$b[23]
    if ($w -lt 1 -or $h -lt 1 -or $w -gt 4096 -or $h -gt 4096 -or [Math]::Abs(($w/$h)-2.0) -gt 0.1) { $r.code='dimensions'; return [pscustomobject]$r }
    $hs=[Security.Cryptography.SHA256]::Create(); try { $sha=([BitConverter]::ToString($hs.ComputeHash($b))).Replace('-','').ToLowerInvariant() } finally { $hs.Dispose() }
    if ($sha -cne $script:GuiBannerSha) { $r.code='hash'; return [pscustomobject]$r }
    $r.ok=$true; $r.bytes=$b
    return [pscustomobject]$r
}
function Get-GuiBannerImage([string]$Path) {
    $chk=Get-GuiBannerCheck $Path
    if (-not $chk.ok) { return [pscustomobject]@{ ok=$false; code=$chk.code; image=$null } }
    $ms=$null; $img=$null
    try {
        $ms=New-Object IO.MemoryStream(,$chk.bytes)
        $img=[Drawing.Image]::FromStream($ms,$false,$true)
        $bmp=New-Object Drawing.Bitmap($img)
        return [pscustomobject]@{ ok=$true; code=''; image=$bmp }
    } catch { return [pscustomobject]@{ ok=$false; code='decode'; image=$null } }
    finally { if ($null -ne $img) { $img.Dispose() }; if ($null -ne $ms) { $ms.Dispose() } }
}
function Get-GuiGuideText {
    return (@(
        '■ 使い方'
        '・証拠保全 → 調査（おすすめ）：PC の記録を保存してから、その記録を調べてレポートを作ります。初めての方はこちらを選んでください。'
        '・証拠保全のみ：記録を保存するだけです。調査は、後から「調査のみ」で行えます。'
        '・調査のみ：前に保存した記録フォルダを調べて、レポートを作ります。'
        '・アプリの通信量の記録（SRUM）を調べる【任意】：Windows が自動で残している、アプリごとの通信量の記録を調べます。この PC や版によっては使えないことがあり、その場合は理由が表示されます。'
        '・選んだ後の確認・同意・フォルダの選択は、すべてこの画面で行います。'
        ''
        '■ SRUM（アプリの通信量の記録）とは'
        '・Windows が自動で残している記録です。どのアプリが、いつごろ、どのくらいの量の通信をしたかが、残っている範囲で分かります。'
        '・通信の相手（どこのサーバーか）や、送ったデータの中身は分かりません。'
        '・調べなくても、基本の調査（NIKKE の記録、Chrome、Windows の記録など）はそのまま行えます。'
        ''
        '■ 始める前に'
        '・被害の拡大を防ぐ対策（ネットワークの切断、別の端末からのパスワード変更など）を優先してください。'
        '・更新、削除、隔離、再インストールを行うと、記録が変わったり消えたりすることがあります。'
        '・NIKKE と Chrome を終了し、管理者として実行せずに起動してください。'
        ''
        '■ 別のウィンドウについて'
        '・証拠の収集中は、収集用の黒いウィンドウ（英語表示）が開きます。閉じないでください。'
        '・SRUM の取り込みでは、取り込み用のウィンドウが開きます（入力は不要です。確認はこの画面で行います）。'
        '・SRUM の新規取得を選んだ場合だけ、管理者の確認（UAC）が表示されます。応答は、取得の直前の画面に出る 4 つの条件を確かめてからにしてください。'
        ''
        '■ 結果について'
        '・調査の結果は、感染していないことや情報が持ち出されていないことを保証するものではありません。'
        '・保存や解析ができなかった記録は、問題がないことの根拠になりません。'
        '・処理の終了を確認できない場合は、保存先のフォルダやシャドウコピーを削除しないでください。'
        ''
        '■ 共有について'
        '・保存した記録とレポートには、パスワードやログイン情報が含まれる可能性があります。AI サービス、SNS、GitHub の Issue などにアップロードしたり、他人に渡したりしないでください（スクリーンショットも含みます）。'
        ''
        '■ このツールについて'
        '・非公式のツールです。ゲームの運営元とは関係ありません。'
        '・詳しい説明は、ツールのフォルダの docs\USER_GUIDE_JA.md にあります。'
        '・GUI を使わずに、NIKKE_DFIRを起動.cmd から起動することもできます。'
    ) -join "`r`n")
}

# ================================================================ UI helpers
function Get-GuiFontName {
    $have=@{}
    try { $fc=New-Object Drawing.Text.InstalledFontCollection; foreach($f in $fc.Families) { $have[$f.Name]=$true }; $fc.Dispose() } catch {}
    foreach($n in @('Yu Gothic UI','Meiryo UI','MS UI Gothic')) { if ($have.ContainsKey($n)) { return $n } }
    return [Drawing.SystemFonts]::MessageBoxFont.Name
}
function New-GuiLabel([string]$Text,[float]$Size=10,[bool]$Bold=$false,$Color=$null) {
    $l=New-Object Windows.Forms.Label
    $l.Text=$Text; $l.AutoSize=$true; $l.MaximumSize=New-Object Drawing.Size(($script:GuiUi.contentWidth),0)
    $style=if($Bold){[Drawing.FontStyle]::Bold}else{[Drawing.FontStyle]::Regular}
    $l.Font=New-Object Drawing.Font($script:GuiUi.fontName,$Size,$style)
    if ($null -ne $Color) { $l.ForeColor=$Color } else { $l.ForeColor=$script:GuiUi.text }
    $l.Margin=New-Object Windows.Forms.Padding(0,4,0,4)
    return $l
}
function New-GuiButton([string]$Text,[bool]$Primary=$false,[int]$Width=200) {
    $b=New-Object Windows.Forms.Button
    $b.Text=$Text; $b.Font=New-Object Drawing.Font($script:GuiUi.fontName,10.5,[Drawing.FontStyle]::Bold)
    $b.AutoSize=$true; $b.AutoSizeMode=[Windows.Forms.AutoSizeMode]::GrowOnly; $b.MinimumSize=New-Object Drawing.Size($Width,44)
    $b.FlatStyle=[Windows.Forms.FlatStyle]::Flat; $b.Padding=New-Object Windows.Forms.Padding(8,0,8,0)
    $b.Margin=New-Object Windows.Forms.Padding(0,8,12,8); $b.Cursor=[Windows.Forms.Cursors]::Hand; $b.TabStop=$true
    $b | Add-Member -NotePropertyName Tag2 -NotePropertyValue $Primary -Force
    Set-GuiButtonStyle $b $Primary
    $b.add_EnabledChanged({ param($sn,$e) try { Set-GuiButtonStyle $sn ([bool]$sn.Tag2) } catch {} })
    return $b
}
function Set-GuiButtonStyle($Button,[bool]$Primary) {
    if (-not $Button.Enabled) { $Button.BackColor=[Drawing.Color]::FromArgb(225,228,233); $Button.ForeColor=[Drawing.Color]::FromArgb(120,120,120); $Button.FlatAppearance.BorderColor=[Drawing.Color]::FromArgb(190,195,202); return }
    if ($Primary) { $Button.BackColor=$script:GuiUi.accent; $Button.ForeColor=[Drawing.Color]::White; $Button.FlatAppearance.BorderColor=$script:GuiUi.accent }
    else { $Button.BackColor=[Drawing.Color]::White; $Button.ForeColor=$script:GuiUi.accent; $Button.FlatAppearance.BorderColor=$script:GuiUi.accent }
}
function New-GuiRow([string]$Name) {
    $row=New-Object Windows.Forms.FlowLayoutPanel; $row.Name=$Name; $row.AutoSize=$true; $row.WrapContents=$true
    $row.MaximumSize=New-Object Drawing.Size($script:GuiUi.contentWidth,0); $row.Margin=New-Object Windows.Forms.Padding(0,8,0,0)
    return $row
}
function New-GuiLog([string]$Name,[int]$Height) {
    $t=New-Object Windows.Forms.RichTextBox
    $t.Name=$Name; $t.ReadOnly=$true; $t.BackColor=[Drawing.Color]::White; $t.BorderStyle=[Windows.Forms.BorderStyle]::FixedSingle
    $t.Size=New-Object Drawing.Size($script:GuiUi.contentWidth,$Height); $t.Font=New-Object Drawing.Font($script:GuiUi.fontName,9.5)
    $t.DetectUrls=$false; $t.ScrollBars=[Windows.Forms.RichTextBoxScrollBars]::Vertical; $t.Margin=New-Object Windows.Forms.Padding(0,4,0,4)
    return $t
}
function Add-GuiLogLine($Box,[string]$Level,[string]$Text) {
    $c=$script:GuiUi.text
    switch -CaseSensitive ($Level) { 'error' { $c=[Drawing.Color]::FromArgb(164,38,44) } 'warn' { $c=[Drawing.Color]::FromArgb(122,80,0) } 'head' { $c=$script:GuiUi.accent } 'ok' { $c=[Drawing.Color]::FromArgb(0,110,60) } 'detail' { $c=$script:GuiUi.muted } }
    $Box.SelectionStart=$Box.TextLength; $Box.SelectionLength=0; $Box.SelectionColor=$c
    $Box.AppendText($Text+"`r`n")
    $Box.SelectionColor=$script:GuiUi.text
}
function New-GuiScreen([string]$Name,[bool]$Footer=$false) {
    # Footer=$true: the content scrolls, the footer (check box, answers, result actions) is docked at the bottom and never scrolls away
    # (I design: fixed bottom actions; reachable at any DPI / window size).
    $outer=New-Object Windows.Forms.Panel
    $outer.Name=$Name; $outer.Dock=[Windows.Forms.DockStyle]::Fill; $outer.Visible=$false; $outer.BackColor=$script:GuiUi.back
    $scroll=$outer; $foot=$null
    if ($Footer) {
        $scroll=New-Object Windows.Forms.Panel; $scroll.Name=($Name+'_scroll'); $scroll.Dock=[Windows.Forms.DockStyle]::Fill; $scroll.AutoScroll=$true
        $scroll.Padding=New-Object Windows.Forms.Padding(28,16,20,8); $scroll.BackColor=$script:GuiUi.back
        $fp=New-Object Windows.Forms.Panel; $fp.Name=($Name+'_footer'); $fp.Dock=[Windows.Forms.DockStyle]::Bottom; $fp.AutoSize=$true; $fp.AutoSizeMode=[Windows.Forms.AutoSizeMode]::GrowAndShrink
        $fp.Padding=New-Object Windows.Forms.Padding(0,0,0,8); $fp.BackColor=[Drawing.Color]::White; $fp.BorderStyle=[Windows.Forms.BorderStyle]::FixedSingle
        $foot=New-Object Windows.Forms.FlowLayoutPanel; $foot.Name='row_footer'; $foot.FlowDirection=[Windows.Forms.FlowDirection]::TopDown; $foot.WrapContents=$false
        $foot.AutoSize=$true; $foot.AutoSizeMode=[Windows.Forms.AutoSizeMode]::GrowAndShrink; $foot.Location=New-Object Drawing.Point(28,4); $foot.MaximumSize=New-Object Drawing.Size($script:GuiUi.contentWidth,0)
        $fp.Controls.Add($foot)
        $outer.Controls.Add($scroll); $outer.Controls.Add($fp)   # Fill first, Bottom last (docked first)
    } else { $outer.AutoScroll=$true; $outer.Padding=New-Object Windows.Forms.Padding(28,16,20,20) }
    $flow=New-Object Windows.Forms.FlowLayoutPanel
    $flow.FlowDirection=[Windows.Forms.FlowDirection]::TopDown; $flow.WrapContents=$false; $flow.AutoSize=$true
    $flow.AutoSizeMode=[Windows.Forms.AutoSizeMode]::GrowAndShrink; $flow.Location=New-Object Drawing.Point(28,16)
    $scroll.Controls.Add($flow)
    return [pscustomobject]@{ panel=$outer; flow=$flow; scroll=$scroll; footer=$foot }
}
function Test-GuiStartable { return [bool]($null -ne $script:GuiUi.target -and $script:GuiUi.target.ok -and $null -ne $script:GuiUi.pair -and $script:GuiUi.pair.ok) }
function New-GuiBanner {
    $t=$script:GuiUi.target
    $text=''
    if (-not (Test-GuiStartable)) { $text=('【注意】調査を開始できません：'+(Get-GuiTargetCodeText)) }
    elseif ($t.isMock) { $text='【注意】試験用の模擬環境です。実際の調査は行われません。' }
    if (-not $text) { return $null }
    $l=New-GuiLabel $text 11 $true
    $l.Name='lbl_banner'; $l.BorderStyle=[Windows.Forms.BorderStyle]::FixedSingle
    $l.Padding=New-Object Windows.Forms.Padding(10,8,10,8); $l.Margin=New-Object Windows.Forms.Padding(0,0,0,8)
    Set-GuiBannerSize $l $script:GuiUi.contentWidth
    if (-not (Test-GuiStartable)) { $l.BackColor=[Drawing.Color]::FromArgb(253,231,233); $l.ForeColor=[Drawing.Color]::FromArgb(164,38,44) }
    else { $l.BackColor=[Drawing.Color]::FromArgb(255,244,206); $l.ForeColor=[Drawing.Color]::FromArgb(122,80,0) }
    return $l
}
function Set-GuiBannerSize($Label,[int]$Width) {
    $Label.AutoSize=$false; $Label.MaximumSize=New-Object Drawing.Size(0,0); $Label.MinimumSize=New-Object Drawing.Size(0,0)
    $inner=[Math]::Max(80,$Width-$Label.Padding.Horizontal-4)
    $flags=[Windows.Forms.TextFormatFlags]::WordBreak -bor [Windows.Forms.TextFormatFlags]::TextBoxControl
    $need=[Windows.Forms.TextRenderer]::MeasureText($Label.Text,$Label.Font,(New-Object Drawing.Size($inner,0)),$flags)
    $Label.Size=New-Object Drawing.Size($Width,($need.Height+$Label.Padding.Vertical+6))
}
function Get-GuiAvailableWidth {
    $f=$script:GuiUi.form; $p=$script:GuiUi.screens['main'].panel; $k=[double]$script:GuiUi.scale
    $w=$f.ClientSize.Width-$p.Padding.Left-$p.Padding.Right-[Windows.Forms.SystemInformation]::VerticalScrollBarWidth
    return [int][Math]::Max([int](300*$k),[Math]::Min([int]($script:GuiUi.contentWidth*$k),$w))
}
function Invoke-GuiLayoutSafe {
    if ($script:GuiUi.layoutOff) { return }
    try { Update-GuiContentWidth } catch { $script:GuiUi.layoutError=[string]$_.Exception.GetType().Name; $script:GuiUi.layoutOff=$true }
}
function Update-GuiContentWidth([bool]$Force=$false) {
    $f=$script:GuiUi.form
    if ($f.WindowState -eq [Windows.Forms.FormWindowState]::Minimized -or $f.ClientSize.Width -le 0) { return }
    $w=Get-GuiAvailableWidth
    if ($w -eq $script:GuiUi.currentWidth -and -not $Force) { return }
    $script:GuiUi.currentWidth=$w
    $walk={ param($ctl) foreach($c in $ctl.Controls) {
        if ($c.Name -ceq 'lbl_banner') { Set-GuiBannerSize $c $w }
        elseif ($c -is [Windows.Forms.Label] -and -not ($c -is [Windows.Forms.LinkLabel]) -and $c.MaximumSize.Width -gt 0) { $c.MaximumSize=New-Object Drawing.Size($w,0) }
        elseif ($c -is [Windows.Forms.CheckBox] -and $c.MaximumSize.Width -gt 0) { $c.MaximumSize=New-Object Drawing.Size($w,0) }
        elseif ($c -is [Windows.Forms.Button] -and $c.Name -like 'mode_*') { $c.Width=$w }
        elseif ($c -is [Windows.Forms.PictureBox] -or $c -is [Windows.Forms.ProgressBar] -or $c -is [Windows.Forms.RichTextBox] -or $c.Name -ceq 'pnl_accent') { $c.Width=$w }
        elseif ($c -is [Windows.Forms.FlowLayoutPanel] -and $c.Name -like 'row_*') { $c.MaximumSize=New-Object Drawing.Size($w,0) }
        elseif ($c -is [Windows.Forms.Button] -and $c.Name -like 'btn_ans_*' -and -not $c.AutoSize) { $c.Width=$w }
        elseif ($c -is [Windows.Forms.TextBox] -and $c.Name -ceq 'txt_path') { $c.Width=$w }   # QF3 R-f
        & $walk $c } }
    foreach($k in @($script:GuiUi.screens.Keys)) { & $walk $script:GuiUi.screens[$k].panel }
}
function Add-GuiBanner($Flow) { $b=New-GuiBanner; if ($null -ne $b) { $Flow.Controls.Add($b) } }
function Show-GuiScreen([string]$Name) {
    $script:GuiUi.screens[$Name].panel.Visible=$true
    foreach($k in @($script:GuiUi.screens.Keys)) { if ($k -cne $Name) { $script:GuiUi.screens[$k].panel.Visible=$false } }
    $script:GuiUi.current=$Name
    if ($null -ne $script:GuiUi.form) { if (-not $script:GuiUi.layoutOff) { try { Update-GuiContentWidth $true } catch { $script:GuiUi.layoutOff=$true } } }
    Reset-GuiScrollTop
}
function Reset-GuiScrollTop { try { $script:GuiUi.screens[$script:GuiUi.current].scroll.AutoScrollPosition=New-Object Drawing.Point(0,0) } catch {} }
function Get-GuiTargetCodeText {
    $t=$script:GuiUi.target; $c=if($null -eq $t){'unknown'}elseif(-not $t.ok){[string]$t.code}else{[string]$script:GuiUi.pair.code}
    switch ($c) {
        { @('cmd_missing','ps1_missing','kit_missing') -contains $_ } { return 'ツールのファイルが見つかりません。' }
        'reparse' { return 'OneDrive などの同期フォルダやリンク先では使用できません。' }
        'starter_not_allowed' { return 'GUI の起動用ファイルの置き場所が正しくありません。' }
        'bad_char' { return 'フォルダ名に使用できない記号（% " ^ !）が含まれています。' }
        'not_local' { return 'ネットワーク上のフォルダでは使用できません。' }
        'too_long' { return 'フォルダの場所が長すぎます。' }
        'drive_root' { return 'ドライブの直下では使用できません。フォルダを作り、その中に ZIP ファイルを展開し直してください。' }
        'pair_not_approved' { return 'ツールのファイルが配布時の組み合わせと一致しません（異なる版の混在を含みます）。ZIP ファイルを展開し直してください。' }
        { @('ps1_unreadable','cmd_unreadable') -contains $_ } { return 'ツールのファイルを読み取れません。' }
        default { return 'ツールを確認できません。' }
    }
}
function Find-GuiControl([string]$Screen,[string]$Name) {
    $c=$script:GuiUi.screens[$Screen].panel.Controls.Find($Name,$true)
    if ($c.Count -lt 1) { return $null }; return $c[0]
}
function Invoke-GuiSafe([scriptblock]$Body) {
    # Every UI event goes through here. An unexpected error never kills anything: an active run is put into the "connection lost"
    # state (the launcher's input is closed so it answers safely and ends by itself) and its end is still awaited.
    try { & $Body } catch {
        $script:GuiLastError=[string]$_.Exception.GetType().Name
        try { if (Test-GuiRunActive) { Set-GuiBroken 'gui_error' } } catch {}
        try { [void](& $script:GuiUi.hooks.Info 'エラーが発生しました。処理中の場合は、終了するまでこの画面を閉じずにお待ちください。') } catch {}
    }
}

# ================================================================ screens
function Build-GuiMainScreen {
    $s=New-GuiScreen 'main'; $f=$s.flow
    Add-GuiBanner $f
    $startable=Test-GuiStartable
    if ($null -ne $script:GuiUi.bannerImage -and $startable) {
        $pb=New-Object Windows.Forms.PictureBox
        $pb.Name='pic_banner'; $pb.Image=$script:GuiUi.bannerImage; $pb.SizeMode=[Windows.Forms.PictureBoxSizeMode]::Zoom
        $pb.Size=New-Object Drawing.Size($script:GuiUi.contentWidth,$script:GuiUi.bannerHeight); $pb.BackColor=$script:GuiUi.navy
        $pb.Margin=New-Object Windows.Forms.Padding(0,0,0,0); $pb.TabStop=$false; $pb.AccessibleName='NIKKE DFIR Toolkit v1.0 RC1'
        $f.Controls.Add($pb)
        $line=New-Object Windows.Forms.Panel; $line.Name='pnl_accent'; $line.Size=New-Object Drawing.Size($script:GuiUi.contentWidth,3); $line.BackColor=$script:GuiUi.cyan; $line.Margin=New-Object Windows.Forms.Padding(0,0,0,6)
        $f.Controls.Add($line)
    } else {
        $lt=New-GuiLabel 'NIKKE DFIR Toolkit v1.0 RC1' 20 $true $script:GuiUi.navy; $lt.Name='lbl_title'; $f.Controls.Add($lt)
    }
    $f.Controls.Add((New-GuiLabel 'PC 版 NIKKE の侵害の痕跡を調べるツール（非公式）' 10.5 $true $script:GuiUi.navy))
    if ($startable) { $f.Controls.Add((New-GuiLabel ('使い方を 1 つ選んでください。'+"`r`n"+'初めての方は、いちばん上の「証拠保全 → 調査」を選んでください。') 10.5)); $f.Controls.Add((New-GuiLabel ('選んだ後は、保存先の選択や同意の確認が、この画面に順に表示されます。'+"`r`n"+'記録の保存には数分から 30 分ほどかかります。途中で確認画面が表示されることがあります。') 10)) }
    else { $f.Controls.Add((New-GuiLabel 'ZIP ファイルを、OneDrive 以外の短い名前のフォルダ（例：C:\NIKKE_DFIR）にすべて展開し直してから起動してください。' 10 $false ([Drawing.Color]::FromArgb(164,38,44)))) }
    foreach($k in $script:GuiModeKeys) {
        $m=$script:GuiModes[$k]
        $b=New-Object Windows.Forms.Button
        $b.Name=('mode_'+$k); $b.Tag=[string]$k; $b.TabStop=$true
        $b.Text=($m.title+"`r`n"+($m.desc -join "`r`n"))
        $b.TextAlign=[Drawing.ContentAlignment]::MiddleLeft; $b.FlatStyle=[Windows.Forms.FlatStyle]::Flat
        $b.Padding=New-Object Windows.Forms.Padding(14,4,8,4); $b.Cursor=[Windows.Forms.Cursors]::Hand
        $b.Font=New-Object Drawing.Font($script:GuiUi.fontName,10)
        $b.Size=New-Object Drawing.Size($script:GuiUi.contentWidth,$(if($m.desc.Count -gt 1){90}else{56}))   # QF3: 3 lines for S
        $b.Margin=New-Object Windows.Forms.Padding(0,4,0,4)
        if (-not $startable) { $b.BackColor=[Drawing.Color]::FromArgb(230,232,236); $b.ForeColor=$script:GuiUi.muted; $b.FlatAppearance.BorderColor=$script:GuiUi.border }
        elseif ($m.recommended) { $b.BackColor=$script:GuiUi.accent; $b.ForeColor=[Drawing.Color]::White; $b.FlatAppearance.BorderColor=$script:GuiUi.navy; $b.FlatAppearance.BorderSize=2; $b.Font=New-Object Drawing.Font($script:GuiUi.fontName,10.5,[Drawing.FontStyle]::Bold) }
        else { $b.BackColor=[Drawing.Color]::White; $b.ForeColor=$script:GuiUi.text; $b.FlatAppearance.BorderColor=$script:GuiUi.border }
        $b.Enabled=$startable
        $b.add_Click({ param($s,$e) Invoke-GuiSafe { Invoke-GuiSelectMode ([string]$s.Tag) } })
        $f.Controls.Add($b)
    }
    $row=New-GuiRow 'row_main'
    $g=New-GuiButton '利用ガイド' $false 140; $g.Name='btn_guide'; $g.add_Click({ Invoke-GuiSafe { & $script:GuiUi.hooks.Guide (Get-GuiGuideText) } })
    $q=New-GuiButton '終了' $false 110; $q.Name='btn_quit'; $q.add_Click({ Invoke-GuiSafe { $script:GuiUi.form.Close() } })
    $row.Controls.Add($g); $row.Controls.Add($q); $f.Controls.Add($row)
    return $s
}
function Build-GuiRunningScreen {
    $s=New-GuiScreen 'running'; $f=$s.flow
    Add-GuiBanner $f
    $lt=New-GuiLabel '処理中です' 16 $true $script:GuiUi.navy; $lt.Name='lbl_runtitle'; $f.Controls.Add($lt)
    $lm=New-GuiLabel '' 10.5 $true; $lm.Name='lbl_runmode'; $f.Controls.Add($lm)
    $ls=New-GuiLabel '' 10.5; $ls.Name='lbl_step'; $f.Controls.Add($ls)
    $pb=New-Object Windows.Forms.ProgressBar; $pb.Name='progress'; $pb.Style=[Windows.Forms.ProgressBarStyle]::Marquee; $pb.MarqueeAnimationSpeed=30
    $pb.Size=New-Object Drawing.Size($script:GuiUi.contentWidth,18); $pb.Margin=New-Object Windows.Forms.Padding(0,8,0,8); $f.Controls.Add($pb)
    $lu=New-GuiLabel '' 11 $true ([Drawing.Color]::FromArgb(164,38,44)); $lu.Name='lbl_uac'; $lu.Visible=$false; $f.Controls.Add($lu)
    $lc=New-GuiLabel '' 10.5 $true ([Drawing.Color]::FromArgb(122,80,0)); $lc.Name='lbl_child'; $lc.Visible=$false; $f.Controls.Add($lc)
    $f.Controls.Add((New-GuiLabel ('終わるまで、この画面を閉じないでください。PC の電源も切らないでください。'+"`r`n"+'黒い画面や SRUM の画面が別に開いても、閉じずにお待ちください。') 10.5 $true ([Drawing.Color]::FromArgb(164,38,44))))
    $le=New-GuiLabel '' 9 $false $script:GuiUi.muted; $le.Name='lbl_elapsed'; $f.Controls.Add($le)
    $f.Controls.Add((New-GuiLabel '経過の詳細（保存先などが表示されます。相談するときも画面の画像は送らないでください）' 9.5 $true $script:GuiUi.muted))
    $f.Controls.Add((New-GuiLog 'txt_log' 220))
    return $s
}
function Build-GuiPromptScreen {
    # The question screen. Rebuilt for each question (Show-GuiPrompt): title, the launcher's texts since the last question (warnings
    # and consents are SHOWN here, not hidden), the input; the confirmation box and the answers in the fixed footer.
    return (New-GuiScreen 'prompt' $true)
}
function Build-GuiDoneScreen {
    $s=New-GuiScreen 'done' $true; $f=$s.flow
    Add-GuiBanner $f
    # reading order: conclusion -> state of the tool -> most important warnings -> what was / was not confirmed -> what to do next
    $lv=New-GuiLabel '' 13 $true; $lv.Name='lbl_verdict'; $lv.Visible=$false; $f.Controls.Add($lv)
    $lt=New-GuiLabel '' 15 $true; $lt.Name='lbl_result'; $f.Controls.Add($lt)
    $ld=New-GuiLabel '' 10.5; $ld.Name='lbl_detail'; $f.Controls.Add($ld)
    $lw=New-GuiLabel '' 11 $true ([Drawing.Color]::FromArgb(164,38,44)); $lw.Name='lbl_warn'; $lw.Visible=$false; $lw.BackColor=[Drawing.Color]::FromArgb(253,236,234); $lw.Padding=New-Object Windows.Forms.Padding(10,8,10,8); $f.Controls.Add($lw)
    $hc=New-GuiLabel '証拠保全の確認' 11 $true $script:GuiUi.accent; $hc.Name='lbl_colcheck_head'; $hc.Visible=$false; $f.Controls.Add($hc)   # QF3 UX-04 (display only)
    $lc=New-GuiLabel '' 10.5; $lc.Name='lbl_colcheck'; $lc.Visible=$false; $f.Controls.Add($lc)
    $h1=New-GuiLabel '分かったこと・分からなかったこと' 11 $true $script:GuiUi.accent; $h1.Name='lbl_items_head'; $h1.Visible=$false; $f.Controls.Add($h1)
    $li=New-GuiLabel '' 10.5; $li.Name='lbl_items'; $f.Controls.Add($li)
    $h2=New-GuiLabel '次にすること' 11 $true $script:GuiUi.accent; $h2.Name='lbl_next_head'; $h2.Visible=$false; $f.Controls.Add($h2)
    $ln=New-GuiLabel '' 10.5; $ln.Name='lbl_next'; $ln.Visible=$false; $f.Controls.Add($ln)
    $lb=New-GuiLabel '' 10.5 $true ([Drawing.Color]::FromArgb(122,80,0)); $lb.Name='lbl_block'; $lb.Visible=$false; $f.Controls.Add($lb)
    $ls=New-GuiLabel '保存した記録とレポートは、インターネット（AI サービス、SNS など）にアップロードしたり、人に渡したりしないでください。画面の画像も同じです。' 9.5 $false $script:GuiUi.muted; $ls.Name='lbl_share'; $f.Controls.Add($ls)
    $f.Controls.Add((New-GuiLabel '経過の詳細（保存先などが表示されます。相談するときも画面の画像は送らないでください）' 9.5 $true $script:GuiUi.muted))
    $f.Controls.Add((New-GuiLog 'txt_donelog' 160))
    $sp=New-Object Windows.Forms.LinkLabel; $sp.Name='lnk_support'; $sp.Text='サポート情報'; $sp.AutoSize=$true; $sp.TabStop=$true
    $sp.Font=New-Object Drawing.Font($script:GuiUi.fontName,9); $sp.Margin=New-Object Windows.Forms.Padding(0,4,0,0)
    $sp.add_LinkClicked({ Invoke-GuiSafe { [void](& $script:GuiUi.hooks.Info (Get-GuiSupportText $script:GuiRun)) } })
    $f.Controls.Add($sp)
    $row=New-GuiRow 'row_done'; $row.Margin=New-Object Windows.Forms.Padding(0,0,0,0)
    $rp=New-GuiButton 'レポートを開く' $true 150; $rp.Name='btn_report'; $rp.add_Click({ Invoke-GuiSafe { Invoke-GuiOpenReport } })
    $op=New-GuiButton '保存先を開く' $false 140; $op.Name='btn_open'; $op.add_Click({ Invoke-GuiSafe { Invoke-GuiOpenSaved } })
    $gd=New-GuiButton '利用ガイドを開く' $false 160; $gd.Name='btn_guide_done'; $gd.add_Click({ Invoke-GuiSafe { Invoke-GuiOpenUserGuide } })
    $hm=New-GuiButton '最初の画面へ' $false 140; $hm.Name='btn_home'; $hm.add_Click({ Invoke-GuiSafe { if ($script:GuiUi.current -ceq 'done' -and (Test-GuiCanStart)) { Show-GuiScreen 'main' } } })
    $cl=New-GuiButton '閉じる' $false 100; $cl.Name='btn_close'; $cl.add_Click({ Invoke-GuiSafe { $script:GuiUi.form.Close() } })
    foreach($b in @($rp,$op,$gd,$hm,$cl)) { $b.Margin=New-Object Windows.Forms.Padding(0,6,10,2); $row.Controls.Add($b) }
    $s.footer.Controls.Add($row)
    return $s
}
function Update-GuiViewWording($View,$Res) {
    # QF3 H R1 S19 (display only, after Get-GuiResultView): the category, restart rule, items and warnings are NOT changed.
    # - partial without an investigation (no analysis run, no SRUM analysis): the heading says it is a SAVE result, not an investigation;
    # - a SRUM analysis "partial" item: one fixed next step about the known display limit of srum_result_ja.txt;
    # - the evidence "partial" item: "could not confirm" when only the closing check / index is the reason; the NIKKE sentence only when a
    #   NIKKE record is missing.
    if ($null -eq $View -or $null -eq $Res) { return }
    $g={ param($o,$n,$d) if ($null -eq $o) { return $d }; $p=$o.PSObject.Properties[$n]; if ($null -eq $p -or $null -eq $p.Value) { return $d }; return $p.Value }
    if ([string]$View.category -ceq 'partial') {
        $as=[string](& $g (& $g $Res 'analysis' $null) 'state' 'not_run'); $sar=[bool](& $g (& $g $Res 'srum_a' $null) 'ran' $false)
        if (@('succeeded','failed','unknown') -cnotcontains $as -and -not $sar) { $View.title='確認できた範囲での保存の結果です'; $View.detail='保存・確認ができなかった記録があります。調査はまだ行っていません。下の一覧を見てください。' }
    }
    $pb=@(& $g (& $g $Res 'collection' $null) 'problems' @()); $pp='【一部だけ】証拠保全：保存の処理は最後まで終わりましたが、一部の記録を保存できませんでした'
    if (@(@($View.items) | Where-Object { ([string]$_).StartsWith($pp,[StringComparison]::Ordinal) }).Count -gt 0) {
        $other=@($pb | Where-Object { @('lost','close_unchecked','case_index') -cnotcontains [string]$_ }); $nk=(@($pb | Where-Object { @('debug_log','debug_some_roots','tinyget') -ccontains [string]$_ }).Count -gt 0)
        $nt=$(if($other.Count -eq 0){'【一部だけ】証拠保全：保存の処理は最後まで終わりましたが、保存した記録の確認を最後まで行えませんでした。'}elseif($nk){''}else{'【一部だけ】証拠保全：保存の処理は最後まで終わりましたが、一部の記録を保存できませんでした（部分取得）。保存できなかった記録は調べられません。'})
        if ($nt) { $View.items=@(@($View.items) | ForEach-Object { if (([string]$_).StartsWith($pp,[StringComparison]::Ordinal)) { $nt } else { $_ } }) }
    }
    if (@(@($View.items) | Where-Object { ([string]$_).StartsWith('【一部だけ】SRUM の解析',[StringComparison]::Ordinal) }).Count -gt 0) {
        $View.next=@(@($View.next)+@('詳しい結果（srum_result_ja.txt）に「一部の記録は読み取れていません」と表示されることがあります。記録は読めても、どのアプリやユーザーの通信か分からない場合にも、この表示が出ます。'))
    }
}
function Set-GuiCollectionCheck($Res) {
    # QF3: fills the "証拠保全の確認" section of the result screen. Display only; a problem here never changes the result or ends the run.
    try {
        $lines=@(Get-GuiCollectionCheck $Res); $lc=Find-GuiControl 'done' 'lbl_colcheck'; $hc=Find-GuiControl 'done' 'lbl_colcheck_head'
        if ($null -eq $lc -or $null -eq $hc) { return }
        $n=0; $lc.Text=((@($lines) | ForEach-Object { $n++; if ($n -le 4) { '・'+$_ } elseif ($n -eq 5) { "`r`n"+$_ } else { $_ } }) -join "`r`n"); $hc.Visible=($lines.Count -gt 0); $lc.Visible=($lines.Count -gt 0)
    } catch {}
}
function Get-GuiSupportText($Run) {
    # Technical values for support only (dialog on request). No paths, names or exception messages.
    $l=New-Object System.Collections.ArrayList
    [void]$l.Add('サポート情報（Ctrl+C でコピーできます）'); [void]$l.Add(('GUI：{0}（連携 gui-v1）' -f $script:GuiVersion))
    if ($null -ne $Run) {
        $st=$Run.proto
        [void]$l.Add(('選択：{0}　版：{1}{2}' -f $Run.mode,$st.build,$(if($Run.isMock){' / 模擬'}else{''})))
        [void]$l.Add(('終了コード：{0}' -f $(if($Run.exitCode -is [int]){[string]$Run.exitCode}else{'確認できません'})))
        if ($null -ne $st.result) { $g={ param($o,$n) $p=$o.PSObject.Properties[$n]; if ($null -eq $p) { return '' }; return [string]$p.Value }; $sb=$st.result.PSObject.Properties['srumb']
            [void]$l.Add(('基本の終了コード：{0}　SRUM 取得の状態：{1}　終了の記録：{2}' -f (& $g $st.result 'basic_exit'),$(if($null -ne $sb -and $null -ne $sb.Value){& $g $sb.Value 'state'}else{''}),(& $g $st.result 'final_record'))) }
        if ($null -ne $Run.view) { [void]$l.Add(('分類：{0}' -f $Run.view.category)) }
        if ($st.broken) { [void]$l.Add(('連携の停止：{0}' -f $st.why)) }
        if ([string]$st.resultCheck) { [void]$l.Add(('結果の通知の検査：{0}' -f $st.resultCheck)) }
        if ($st.noise -gt 0) { [void]$l.Add(('連携以外の出力：{0} 行（表示していません）' -f $st.noise)) }
    }
    if ($script:GuiLastError) { [void]$l.Add(('内部エラーの種類：{0}' -f $script:GuiLastError)) }
    try { if ($null -ne $script:GuiUi -and $script:GuiUi.layoutOff) { [void]$l.Add(('表示幅の調整：停止（{0}）' -f $script:GuiUi.layoutError)) } } catch {}
    return ($l -join "`r`n")
}

# ================================================================ run: start, protocol, questions, end
function New-GuiEngineStart($Target) {
    # cmd.exe of the system folder runs the fixed .cmd with the single fixed token; no window; the three standard streams are pipes.
    $psi=New-Object Diagnostics.ProcessStartInfo
    $psi.FileName=[IO.Path]::Combine([Environment]::SystemDirectory,'cmd.exe')
    $psi.Arguments=('/d /e:on /v:off /s /c ""'+$Target.cmdPath+'" '+$script:GuiProtocolToken+'"')
    $psi.WorkingDirectory=$Target.kitRoot
    $psi.UseShellExecute=$false; $psi.CreateNoWindow=$true
    $psi.RedirectStandardInput=$true; $psi.RedirectStandardOutput=$true; $psi.RedirectStandardError=$true
    $psi.StandardOutputEncoding=[Text.Encoding]::ASCII; $psi.StandardErrorEncoding=[Text.Encoding]::ASCII
    if ($psi.EnvironmentVariables.ContainsKey($script:GuiEnvName)) { $psi.EnvironmentVariables.Remove($script:GuiEnvName) }
    return $psi
}
function Set-GuiInputNoPreamble {
    # C1a-02: Process.Start gives the child's input a writer with the console INPUT encoding of THIS process and sends that encoding's
    # preamble at once. With code page 65001 that is a UTF-8 byte order mark in front of the first answer: a launcher whose own (new) console
    # has another code page then refuses 'hello_ack' and nothing can be started. Only when the code page already is 65001: the same code
    # page again, as an encoding object without a preamble (the console's code page itself does not change). The answers are ASCII JSON.
    try { $e=[Console]::InputEncoding; if ($e.CodePage -eq 65001 -and $e.GetPreamble().Length -gt 0) { [Console]::InputEncoding=New-Object Text.UTF8Encoding($false) } } catch {}
}
function Invoke-GuiSelectMode([string]$Key) {
    if ($script:GuiUi.current -cne 'main' -or -not (Test-GuiModeKey $Key)) { return }
    if (-not (Test-GuiStartable) -or -not (Test-GuiCanStart)) { return }
    # right before the start: target and pair again (any change -> nothing started)
    $t=Get-GuiLauncherTarget ([string]$script:GuiUi.target.kitRoot)
    $p=Get-GuiLauncherPair $t
    if (-not $t.ok -or -not $p.ok -or $p.launcherSha -cne $script:GuiUi.pair.launcherSha -or $p.cmdSha -cne $script:GuiUi.pair.cmdSha) { [void](& $script:GuiUi.hooks.Info 'ツールのファイルが起動時から変わっています。ZIP ファイルを展開し直してから、GUI を起動し直してください。'); return }
    $st=New-GuiProtoState; $st.expectBuild=$p.build; $st.mode=$Key
    $script:GuiStartCount++; $script:GuiLastError=''
    $script:GuiRun=[pscustomobject]@{ mode=$Key; isMock=[bool]$t.isMock; proto=$st; proc=$null; outTask=$null; errTask=$null; eof=$false; finished=$false; restartAllowed=$false; exitCode=$null; startedUtc=$null; view=$null; context=(New-Object System.Collections.ArrayList); periodStart=$null; periodEnd=$null; srumbIntent='no'; intentOpen=$false; held=$false }
    $proc=$null
    Set-GuiInputNoPreamble   # C1a-02
    try { $proc=& $script:GuiUi.hooks.StartEngine (New-GuiEngineStart $t) } catch { $proc=$null }
    if ($null -eq $proc) {
        $script:GuiRun.finished=$true; $script:GuiRun.restartAllowed=$true
        [void](& $script:GuiUi.hooks.Info 'ツールを起動できませんでした。ZIP ファイルをすべて展開した場所から、もう一度お試しください。'); return
    }
    $script:GuiRun.proc=$proc; $script:GuiRun.startedUtc=[DateTime]::UtcNow
    $script:GuiRun | Add-Member -NotePropertyName buf -NotePropertyValue (New-Object char[] 4096) -Force
    $script:GuiRun | Add-Member -NotePropertyName part -NotePropertyValue (New-Object Text.StringBuilder) -Force
    $script:GuiRun | Add-Member -NotePropertyName lines -NotePropertyValue (New-Object System.Collections.Queue) -Force
    try { $script:GuiRun.outTask=$proc.StandardOutput.ReadAsync($script:GuiRun.buf,0,4096); $script:GuiRun.errTask=$proc.StandardError.ReadToEndAsync() } catch { Set-GuiBroken 'read_start' }
    (Find-GuiControl 'running' 'lbl_runmode').Text=('選んだ内容：'+$script:GuiModes[$Key].short)
    (Find-GuiControl 'running' 'lbl_step').Text=('現在：'+$script:GuiStepText['startup'])
    (Find-GuiControl 'running' 'lbl_uac').Visible=$false; (Find-GuiControl 'running' 'lbl_child').Visible=$false
    (Find-GuiControl 'running' 'txt_log').Clear(); (Find-GuiControl 'running' 'lbl_elapsed').Text=''
    Show-GuiScreen 'running'
    $script:GuiUi.timer.Start()
}
function Send-GuiAnswer([string]$Type,$Fields) {
    $r=$script:GuiRun; if ($null -eq $r -or $r.proto.broken) { return $false }
    try { $line=New-GuiAnswerLine $r.proto $Type $Fields; $r.proc.StandardInput.WriteLine($line); $r.proc.StandardInput.Flush(); return $true }
    catch { Set-GuiBroken 'write_failed'; return $false }
}
function Set-GuiBroken([string]$Why) {
    # The connection is no longer trusted: close the launcher's input (it then answers every question safely; nothing new starts) and
    # wait for its end. Nothing is killed. The result will be "state not confirmed".
    $r=$script:GuiRun; if ($null -eq $r) { return }
    if (-not $r.proto.broken) { $r.proto.broken=$true; $r.proto.why=$Why }
    $r.proto.pending=$null
    try { $r.proc.StandardInput.Close() } catch {}
    if (-not $r.finished) {
        try { $lc=Find-GuiControl 'running' 'lbl_child'; $lc.Text='この画面とツールの間のやり取りが途切れました。新しい処理は始めずに、ツールが終わるのを待っています（強制終了はしません）。'; $lc.Visible=$true } catch {}
        $r.intentOpen=$false
        try { if ($script:GuiUi.current -ceq 'prompt') { Show-GuiScreen 'running' } } catch {}
    }
}
function Invoke-GuiTimerTick {
    $sw=[Diagnostics.Stopwatch]::StartNew()
    try { Invoke-GuiPump } finally { $ms=[int]$sw.ElapsedMilliseconds; $s=$script:GuiTickStats; $s.count++; $s.lastMs=$ms; if ($ms -gt $s.maxMs) { $s.maxMs=$ms } }
}
function Invoke-GuiPump {
    $r=$script:GuiRun
    if ($null -eq $r -or $r.finished) { $script:GuiUi.timer.Stop(); return }
    if ($null -ne $r.startedUtc) { $sec=[int]([DateTime]::UtcNow-$r.startedUtc).TotalSeconds; $le=Find-GuiControl 'running' 'lbl_elapsed'; if ($null -ne $le) { $le.Text=('経過時間 {0}:{1:00}' -f [int][Math]::Floor($sec/60),($sec%60)) } }
    # R-05: read in 4 KB chunks; complete lines go to a queue; an unfinished line longer than the limit is a protocol fault (bounded memory).
    $limit=$script:GuiLinePrefix.Length+$script:GuiMaxLine+2
    for($k=0; $k -lt 64; $k++) {
        if ($null -eq $r.outTask -or -not $r.outTask.IsCompleted) { break }
        $n=0; $okRead=$true
        try { $n=[int]$r.outTask.Result } catch { $okRead=$false }
        if (-not $okRead -or $n -le 0) { $r.outTask=$null; $r.eof=$true; if ($r.part.Length -gt 0) { $r.lines.Enqueue($r.part.ToString()); [void]$r.part.Clear() }; break }
        for($i=0; $i -lt $n; $i++) {
            $ch=$r.buf[$i]
            if ($ch -eq [char]10) { $ln=$r.part.ToString(); if ($ln.EndsWith([string][char]13)) { $ln=$ln.Substring(0,$ln.Length-1) }; $r.lines.Enqueue($ln); [void]$r.part.Clear() }
            elseif ($r.part.Length -lt $limit) { [void]$r.part.Append($ch) }
            else { if (-not $r.proto.broken) { Set-GuiBroken 'too_long' }; [void]$r.part.Clear() }
        }
        try { $r.outTask=$r.proc.StandardOutput.ReadAsync($r.buf,0,4096) } catch { $r.outTask=$null; $r.eof=$true }
    }
    while ($r.lines.Count -gt 0 -and $null -eq $r.proto.pending -and -not [bool]$r.intentOpen) {
        $line=[string]$r.lines.Dequeue()
        if (-not $r.proto.broken) { Invoke-GuiProtocolLine $line }
    }
    if ($r.proto.broken) { $r.lines.Clear() }
    if (-not $r.finished -and -not $r.proto.broken -and $null -ne $r.proto.bye -and $null -ne $r.proto.result -and @(13,31) -contains [int]$r.proto.bye.exit) { Complete-GuiRun $true; return }
    if ($r.eof -and $r.lines.Count -eq 0) {
        $ex=$false; try { $ex=[bool]$r.proc.HasExited } catch { $ex=$false }
        if ($ex) { Complete-GuiRun }
    }
}
function Invoke-GuiProtocolLine([string]$Line) {
    $r=$script:GuiRun; $st=$r.proto
    $p=Read-GuiProtocolLine $Line $st
    if ($p.kind -ceq 'noise') { $st.noise++; return }
    if ($p.kind -ceq 'error') { Set-GuiBroken $p.code; return }
    $o=$p.msg; $st.seqIn++
    switch -CaseSensitive ($p.type) {
        'hello' {
            $st.hello=$true; $st.run=[string]$o.run; $st.build=[string]$o.build
            if ($st.build -cne $st.expectBuild) { Set-GuiBroken 'build_mismatch'; return }
            [void](Send-GuiAnswer 'hello_ack' $null)
        }
        'ready' {
            $st.ready=$true; $st.modes=@($o.modes)
            $m=$st.mode; if ($st.modes -cnotcontains $m) { $st.modeUnavailable=$true; $m='Q' }
            $r.context.Clear()   # the start-up notices stay in the details log; the mode's first question shows its own texts
            if (@('1','2') -ccontains $m -and [bool]$o.srum_acquire) { Show-GuiSrumBIntent; return }   # the mode is sent after the answer
            $st.modeSent=$m
            [void](Send-GuiAnswer 'mode' ([ordered]@{ mode=$m }))
        }
        'msg' {
            $tx=ConvertTo-GuiSafeText ([string]$o.text)
            Add-GuiLogLine (Find-GuiControl 'running' 'txt_log') ([string]$o.level) $tx
            [void]$r.context.Add([pscustomobject]@{ level=[string]$o.level; text=$tx })
            if ($r.context.Count -gt 400) { $r.context.RemoveAt(0) }
            Add-GuiCollectionMark $r ([string]$o.level) $tx   # QF3-002 K-Q3-B01 / B02: display / answer gating only (never sent, never part of the result)
        }
        'step' {
            $id=[string]$o.id
            Set-GuiCollectPhase $r $id ([string]$o.state)   # QF3-002 K-Q3-B01: the collection window (display / answer gating only)
            (Find-GuiControl 'running' 'lbl_uac').Visible=$false
            if ([string]$o.state -ceq 'begin' -and $script:GuiStepText.ContainsKey($id)) { (Find-GuiControl 'running' 'lbl_step').Text=('現在：'+$script:GuiStepText[$id]) }
        }
        'child' { if ([string]$o.kind -cne 'srum_b' -or [string]$o.state -cne 'starting') { (Find-GuiControl 'running' 'lbl_uac').Visible=$false }; Set-GuiChildNotice ([string]$o.kind) ([string]$o.state) }
        'uac' {
            $lu=Find-GuiControl 'running' 'lbl_uac'
            $lu.Text=('管理者の確認（UAC）を表示します。取得の前の画面で説明したとおり、プログラム名が「Windows PowerShell」、確認済みの発行元が「{0}」であることを確かめてから答えてください。違う場合や、内容に不安がある場合は「いいえ」を選んでください。' -f (ConvertTo-GuiSafeText ([string]$o.publisher)))   # UAT-UX-004: the full explanation is on the srumb_acquire screen; the program field stays in the protocol (checked in Read-GuiProtocolLine)
            $lu.Visible=$true
            $st.lastReq=[int]$o.req
            [void](Send-GuiAnswer 'ack' ([ordered]@{ req=[int]$o.req }))   # GUI-R01: only after the notice is on the screen
        }
        'start' {
            $st.lastReq=[int]$o.req
            (Find-GuiControl 'running' 'lbl_uac').Visible=$false
            Set-GuiChildNotice ([string]$o.kind) 'starting'
            [void](Send-GuiAnswer 'ack' ([ordered]@{ req=[int]$o.req }))   # GUI-R01: the launcher starts nothing new without this acknowledgement
        }
        { @('ask','ask_path','ask_value') -ccontains $_ } {
            $st.lastReq=[int]$o.req; $st.pending=[pscustomobject]@{ type=$p.type; req=[int]$o.req; id=[string]$o.id; msg=$o }
            if ($p.type -ceq 'ask' -and [string]$o.id -ceq 'srumb_acquire' -and [string]$r.srumbIntent -cne 'yes' -and @('1','2') -ccontains [string]$st.modeSent) {
                # SRUM B not wanted (chosen before the start): the SAFE answer (no acquisition) is sent; nothing is shown as a question.
                Add-GuiLogLine (Find-GuiControl 'running' 'txt_log') 'info' '（最初に選んだとおり、SRUM の取得は行いません）'
                $r.context.Clear(); [void](Send-GuiAnswer 'answer' ([ordered]@{ req=[int]$o.req; choice=[string]@($o.choices)[0] })); $st.pending=$null; return
            }
            (Find-GuiControl 'running' 'lbl_uac').Visible=$false
            Show-GuiPrompt $st.pending
        }
        'result' { $st.result=$o }
        'bye' { $st.bye=$o }
    }
}
function Set-GuiChildNotice([string]$Kind,[string]$State) {
    $lc=Find-GuiControl 'running' 'lbl_child'
    if (@('ended','unknown') -ccontains $State) { $lc.Visible=$false; (Find-GuiControl 'running' 'lbl_uac').Visible=$false; return }
    switch -CaseSensitive ($Kind) {
        'collector' { $lc.Text='収集用の別のウィンドウ（黒い画面・英語表示）で処理が進んでいます。そのウィンドウは閉じないでください（× で閉じると記録が不完全になります）。' }
        'srum_a' { $lc.Text='SRUM の取り込みと解析を、別のウィンドウで行っています（そのウィンドウでの入力は不要です）。終わると自動で閉じます。途中で閉じないでください。' }
        'srum_b' { $lc.Text='SRUM の取得を、管理者のウィンドウで行っています。途中で閉じないでください。' }
        'core' { $lc.Text='調査（解析）を実行しています。しばらくお待ちください。' }
        default { $lc.Text='' }
    }
    $lc.Visible=($lc.Text -ne '')
}
function Clear-GuiPromptScreen {
    $s=$script:GuiUi.screens['prompt']
    foreach($c in @($s.flow.Controls)) { $s.flow.Controls.Remove($c); $c.Dispose() }
    foreach($c in @($s.footer.Controls)) { $s.footer.Controls.Remove($c); $c.Dispose() }
    return $s
}
function Get-GuiPromptContextParts([string]$Id='',[string]$Title='') {
    # E-R03: the launcher's texts for THIS question (warnings, consents, reasons) are shown on the question screen, in full, as labels.
    # QF3 (display only): blank lines become paragraph gaps; console rulers are left out; a heading that only repeats the screen title
    # ('■ ' + title) is left out; after a few KNOWN console-only sentences (exact text, GuiCtxNote) a GUI note is added below them.
    # QF3-002: split into cur (from the newest heading), old (before it: the launcher's messages since the last answer, NOT a repetition)
    # and top (S09 in use 1 / 2, K-Q3-B02: the collection result, from the last '結果：' line up to the next heading). Nothing is left out.
    $r=$script:GuiRun
    $ctx=@($r.context.ToArray()); $r.context.Clear()
    $rp=$null; if ($Id -and $script:GuiCtxNote.ContainsKey($Id)) { $rp=$script:GuiCtxNote[$Id] }
    $kept=New-Object System.Collections.ArrayList
    foreach($m in $ctx) {
        $tx=([string]$m.text).Trim()
        if ($tx -match '^=+$') { continue }   # layout lines of the console only
        if ($tx -eq '') { if ($kept.Count -gt 0 -and [string]$kept[$kept.Count-1].level -cne 'gap') { [void]$kept.Add([pscustomobject]@{ level='gap'; text='' }) }; continue }
        if ([string]$m.level -ceq 'head' -and $Title -and $tx -ceq ('■ '+$Title)) { continue }
        [void]$kept.Add($m)
        if ($null -ne $rp -and $rp.ContainsKey($tx)) { [void]$kept.Add([pscustomobject]@{ level='info'; text=[string]$rp[$tx] }) }   # GUI note after the kept line
    }
    while ($kept.Count -gt 0 -and [string]$kept[$kept.Count-1].level -ceq 'gap') { $kept.RemoveAt($kept.Count-1) }
    $ctx=@($kept.ToArray()); $top=@()
    if ($Id -ceq 'srumb_acquire' -and @('1','2') -ccontains [string]$r.mode) {
        $ri=-1; for($i=0; $i -lt $ctx.Count; $i++) { if ([string]$ctx[$i].level -cne 'gap' -and ([string]$ctx[$i].text).Trim().StartsWith('結果：')) { $ri=$i } }
        if ($ri -ge 0) {
            $re=$ctx.Count-1; for($i=$ri+1; $i -lt $ctx.Count; $i++) { if ([string]$ctx[$i].level -ceq 'head') { $re=$i-1; break } }
            $top=@($ctx[$ri..$re] | Where-Object { $true }); $rest=New-Object System.Collections.ArrayList
            for($i=0; $i -lt $ctx.Count; $i++) { if ($i -lt $ri -or $i -gt $re) { [void]$rest.Add($ctx[$i]) } }
            $ctx=@($rest.ToArray())
            while ($top.Count -gt 0 -and [string]$top[$top.Count-1].level -ceq 'gap') { $top=@($top[0..($top.Count-2)] | Where-Object { $true }) }
        }
    }
    $hi=-1; for($i=0; $i -lt $ctx.Count; $i++) { if ([string]$ctx[$i].level -ceq 'head') { $hi=$i } }
    $cur=$ctx; $old=@()
    if ($hi -gt 0) { $cur=@($ctx[$hi..($ctx.Count-1)]); $old=@($ctx[0..($hi-1)]) }   # display order only; nothing is left out
    $perr=(@('srum_period_start','srum_period_end') -ccontains $Id -and @($ctx | Where-Object { ([string]$_.text).Trim() -ceq $script:GuiPeriodErrText }).Count -gt 0)
    return [pscustomobject]@{ cur=@($cur); old=@($old); top=@($top); perr=$perr }
}
function Add-GuiCtxSection($Flow,[string]$Head,[string]$Name,$Lines,[string]$Note='') {
    $l0=New-GuiLabel $Head 10.5 $true $script:GuiUi.navy; $l0.Name=$Name; $l0.Margin=New-Object Windows.Forms.Padding(0,12,0,2); $Flow.Controls.Add($l0)
    if ($Note) { $n0=New-GuiLabel $Note 9.5 $false $script:GuiUi.muted; $n0.Name='lbl_ctx_note'; $Flow.Controls.Add($n0) }   # QF3-002-R2 F06
    Add-GuiContextLabels $Flow $Lines
}
function Add-GuiPromptContext($Flow,[string]$Id,[string]$Head,$Parts) {
    # QF3-002 K-Q3-F02 / F03 (U-02): the earlier part is "この画面より前の経過" (the QF2 / v5 heading that called it a repetition is not used).
    # With a warning or an error among it, it comes FIRST (a refused period: the launcher's own reason); otherwise after the newest part.
    $cur=@($Parts.cur); $old=@($Parts.old)
    $oldN=@($old | Where-Object { [string]$_.level -cne 'gap' }).Count
    $oldW=(@($old | Where-Object { @('warn','error') -ccontains [string]$_.level }).Count -gt 0)
    if ($oldN -gt 0 -and $oldW) { Add-GuiCtxSection $Flow $(if([bool]$Parts.perr){'■ 起動ツールからのお知らせ（前に選んだ期間についての内容です）'}else{'■ この画面より前の経過（ここまでに受け取った内容。注意を含みます）'}) 'lbl_ctx_old_head' $old }
    if ($Head -and @($cur | Where-Object { [string]$_.level -cne 'gap' }).Count -gt 0) { $hl=New-GuiLabel $Head 10.5 $true $script:GuiUi.navy; $hl.Name='lbl_ctx_head'; $hl.Margin=New-Object Windows.Forms.Padding(0,12,0,2); $Flow.Controls.Add($hl) }
    Add-GuiContextLabels $Flow $cur
    if ($oldN -gt 0 -and -not $oldW) { Add-GuiCtxSection $Flow '■ この画面より前の経過（ここまでに受け取った内容）' 'lbl_ctx_old_head' $old }
}
function Add-GuiContextLabels($Flow,$Lines) {
    foreach($m in @($Lines)) {
        if ([string]$m.level -ceq 'gap') { $Flow.Controls.Add((New-GuiGap 8)); continue }   # QF3: paragraph gap
        $col=$script:GuiUi.text; $bold=$false
        switch -CaseSensitive ([string]$m.level) { 'error' { $col=[Drawing.Color]::FromArgb(164,38,44); $bold=$true } 'warn' { $col=[Drawing.Color]::FromArgb(122,80,0); $bold=$true } 'head' { $col=$script:GuiUi.accent; $bold=$true } 'ok' { $col=[Drawing.Color]::FromArgb(0,110,60) } 'detail' { $col=$script:GuiUi.muted } }
        $tx=Format-GuiCtxText ([string]$m.level) ([string]$m.text).Trim()
        $lab=New-GuiLabel $tx 10 $bold $col; $lab.Name='lbl_ctx'; $lab.Tag=[string]$m.level
        $lab.Margin=$(if([string]$m.level -ceq 'head'){New-Object Windows.Forms.Padding(0,12,0,4)}elseif($tx.StartsWith('・')){New-Object Windows.Forms.Padding(0,3,0,3)}else{New-Object Windows.Forms.Padding(0,1,0,1)})
        $Flow.Controls.Add($lab)
    }
}
function Format-GuiCtxText([string]$Level,[string]$Text) {
    # QF3 (PURE, display only): the meaning is never given by colour alone. A warning / error line gets a word mark (the text is kept).
    $mk=$(if($Level -ceq 'warn'){'【注意】'}elseif($Level -ceq 'error'){'【問題】'}else{''})
    if (-not $mk -or $Text.StartsWith('【') -or $Text.StartsWith('・【')) { return $Text }
    if ($Text.StartsWith('・')) { return ('・'+$mk+$Text.Substring(1)) }
    return ($mk+$Text)
}
function New-GuiGap([int]$H) { $p=New-Object Windows.Forms.Panel; $p.Name='pnl_gap'; $p.Size=New-Object Drawing.Size(1,$H); $p.Margin=New-Object Windows.Forms.Padding(0,0,0,0); $p.TabStop=$false; return $p }
function Add-GuiBodyLines($Flow,$Lines) {
    # QF3: the GUI's own lead of a screen ('' = paragraph gap, '■ ' = heading, '!' = caution), shown above the launcher's texts (which
    # stay in full below).
    foreach($x in @($Lines)) {
        if ([string]$x -eq '') { $Flow.Controls.Add((New-GuiGap 6)); continue }
        if (([string]$x).StartsWith('■ ')) { $l=New-GuiLabel ([string]$x) 10.5 $true $script:GuiUi.accent; $l.Name='lbl_body_head'; $l.Margin=New-Object Windows.Forms.Padding(0,6,0,2); $Flow.Controls.Add($l); continue }
        if (([string]$x).StartsWith('!')) { $l=New-GuiLabel (([string]$x).Substring(1)) 10.5 $true ([Drawing.Color]::FromArgb(122,80,0)); $l.Name='lbl_body_warn'; $l.Margin=New-Object Windows.Forms.Padding(0,2,0,2); $Flow.Controls.Add($l); continue }   # the words themselves say it (not the colour alone)
        $l=New-GuiLabel ([string]$x) 10.5; $l.Name='lbl_body'; $l.Margin=New-Object Windows.Forms.Padding(0,2,0,2); $Flow.Controls.Add($l)
    }
}
function New-GuiFootButtons { $row=New-GuiRow 'row_footbtns'; $row.Margin=New-Object Windows.Forms.Padding(0,0,0,0); return $row }
function Show-GuiSrumBIntent {
    # I design D-04: the wish to acquire SRUM is asked BEFORE the start; the consent right before the acquisition (with the launcher's
    # warnings and the UAC notice) is still asked later. Default: no acquisition.
    $r=$script:GuiRun; $r.intentOpen=$true
    $s=Clear-GuiPromptScreen; $f=$s.flow; $f.SuspendLayout()
    Add-GuiBanner $f
    $f.Controls.Add((New-GuiLabel 'アプリの通信量の記録（SRUM）も取得しますか？' 15 $true $script:GuiUi.navy))
    Add-GuiBodyLines $f @('SRUM は、Windows がアプリごとに記録している通信量などの履歴です。','通信の相手や、送ったデータの中身は分かりません。',''
                          '新しく取得する場合は、管理者の確認（UAC）の後、このツールは Windows のシャドウコピーを一時的に作成し、そこから SRUM をコピーします。この操作で PC にデータが書き込まれます。','!既存のシャドウコピーや復元ポイントが消えることがあります。元には戻せません。',''
                          $(if([string]$r.mode -ceq '2'){'迷う場合は「取得しない」を選んでください。取得しなくても、ほかの記録の保存はそのまま行えます。保存した記録は、後から「調査のみ」で調べられます。'}else{'迷う場合は「取得しない」を選んでください。基本の調査は、そのまま行えます。'}),'「取得したい」を選んでも、取得の直前にもう一度確認します。')
    $f.ResumeLayout($true)
    $row=New-GuiFootButtons
    $no=New-GuiButton '取得しない' $false 140; $no.Name='btn_intent_no'; $no.add_Click({ Invoke-GuiSafe { Submit-GuiSrumBIntent 'no' } })
    $ye=New-GuiButton '取得したい（直前にもう一度確認します）' $false 220; $ye.Name='btn_intent_yes'; $ye.add_Click({ Invoke-GuiSafe { Submit-GuiSrumBIntent 'yes' } })
    $row.Controls.Add($no); $row.Controls.Add($ye); $s.footer.Controls.Add($row)
    Show-GuiScreen 'prompt'
    try { [void]$no.Focus() } catch {}
}
function Submit-GuiSrumBIntent([string]$Choice) {
    $r=$script:GuiRun; if ($null -eq $r -or -not [bool]$r.intentOpen -or $r.finished) { return }
    $r.intentOpen=$false; $r.srumbIntent=$(if($Choice -ceq 'yes'){'yes'}else{'no'})
    $r.proto.modeSent=$r.proto.mode
    [void](Send-GuiAnswer 'mode' ([ordered]@{ mode=$r.proto.mode }))
    if (-not $r.finished) { Show-GuiScreen 'running' }
}
function Show-GuiPrompt($Pending) {
    $r=$script:GuiRun; $o=$Pending.msg; $id=$Pending.id
    $s=Clear-GuiPromptScreen; $f=$s.flow; $ft=$s.footer
    $f.SuspendLayout()
    Add-GuiBanner $f
    $title=''; $hint=''
    switch -CaseSensitive ($Pending.type) { 'ask' { $title=[string]$script:GuiAsk[$id].title } 'ask_path' { $title=[string]$script:GuiPathAsk[$id].title; $hint=[string]$script:GuiPathAsk[$id].hint } 'ask_value' { $title=[string]$script:GuiValueAsk[$id].title; $hint=[string]$script:GuiValueAsk[$id].hint } }
    if ($id -ceq 'analysis_gate' -and @('1','2') -ccontains [string]$r.mode) { try { if (@(@(Get-GuiCollectionMarks $r) | Where-Object { [string]$_ -cne 'check_error' }).Count -gt 0) { $title='保存した記録について、確認が必要です。調査を続けますか？' } } catch {} }   # QF3-002-R2 H R3-G05
    $f.Controls.Add((New-GuiLabel $title 15 $true $script:GuiUi.navy))
    $def0=$null; switch -CaseSensitive ($Pending.type) { 'ask' { $def0=$script:GuiAsk[$id] } 'ask_path' { $def0=$script:GuiPathAsk[$id] } 'ask_value' { $def0=$script:GuiValueAsk[$id] } }
    $hasBody=($null -ne $def0 -and $def0.ContainsKey('body'))
    $cs='check_failed'; try { $cs=[string](Get-GuiCollectionState $r) } catch { $cs='check_failed' }   # QF3-002-R2 F02
    $mks=@(); try { $mks=@(Get-GuiCollectionMarks $r) } catch { $mks=@() }
    if ($cs -ceq 'check_failed' -and $mks -cnotcontains 'check_error') { $mks=@($mks)+@('check_error') }
    $mk0=@(); try { $mk0=@(Get-GuiMarkLines $id ([string]$r.mode) $mks) } catch { $mk0=@() }   # QF3-002 K-Q3-B01 / B02 / F01
    $block=($id -ceq 'srum_b0_declared' -and [string]$r.mode -ceq '1' -and $cs -cne 'clean')   # R2-F02: blocked unless THIS run's check is clean
    if ($block -and $mk0.Count -eq 0) { $mk0=@('今回の保存結果を確認できないため、「はい」は選べません。「いいえ」を選んでください。') }   # R1 review SF-1: fail closed
    foreach($x in $mk0) { $l=New-GuiLabel ([string]$x) 10.5 $true ([Drawing.Color]::FromArgb(164,38,44)); $l.Name='lbl_mark'; $l.Margin=New-Object Windows.Forms.Padding(0,2,0,2); $f.Controls.Add($l) }
    $cp=Get-GuiPromptContextParts $id $title   # the launcher's texts of this question (taken once; shown below in full)
    if (@($cp.top).Count -gt 0) { Add-GuiCtxSection $f '■ 今回の証拠保全の結果（SRUM を取得する前に確認してください）' 'lbl_ctx_top_head' $cp.top '保存先やユーザー名が表示されることがあります。この画面の画像を人に送ったり、インターネットに投稿したりしないでください。' }   # H R3-G07; R2-F06   # QF3-002 K-Q3-B02
    if ([bool]$cp.perr) { Add-GuiBodyLines $f @('!【やり直し】前に選んだ期間では、解析を始められませんでした（「はじめ」が「おわり」と同じか、それより後になっていた可能性があります）。もう一度、「はじめ」から選んでください。') }   # QF3-002 H R2-G12
    if ($hasBody) { try { Add-GuiBodyLines $f @(Get-GuiLeadLines $id ([string]$r.mode) ([string]$r.srumbIntent)) } catch { if ($hint) { $f.Controls.Add((New-GuiLabel $hint 10.5)) } } }   # QF3: always shown (also when the launcher sends warnings: both are shown); a display error falls back to the QF2 hint
    elseif ($hint -and @($cp.cur).Count+@($cp.old).Count -eq 0) { $f.Controls.Add((New-GuiLabel $hint 10.5)) }   # the launcher's own explanation, when there is one, is shown below instead
    if ($id -ceq 'srum_b0_declared' -and [string]$r.mode -ceq '1') { $rl=@(); try { $rl=@(Get-GuiCollectResultLines $r) } catch { $rl=@() }; if ($rl.Count -gt 0) { Add-GuiCtxSection $f '■ 今回の保存の結果（保存直後の表示をもう一度確認してください）' 'lbl_ctx_result_head' $rl '保存先やユーザー名が表示されることがあります。この画面の画像を人に送ったり、インターネットに投稿したりしないでください。' } }   # QF3-002 (H X-01)
    if ($Pending.type -ceq 'ask_path') {
        $tb=New-Object Windows.Forms.TextBox; $tb.Name='txt_path'; $tb.Width=$script:GuiUi.contentWidth; $tb.Font=New-Object Drawing.Font($script:GuiUi.fontName,10.5); $tb.Margin=New-Object Windows.Forms.Padding(0,6,0,2)
        if ($script:GuiPathAsk[$id].ContainsKey('pickOnly') -and [bool]$script:GuiPathAsk[$id].pickOnly) { $tb.ReadOnly=$true; $tb.BackColor=[Drawing.Color]::White }   # review P1-3: long paths from the picker only
        $f.Controls.Add($tb)
        $br=New-GuiButton '参照…（フォルダを選ぶ）' $false 200; $br.Name='btn_browse'; $br.Tag=[bool]$script:GuiPathAsk[$id].newFolder
        $br.add_Click({ param($sn,$e) Invoke-GuiSafe { $p=& $script:GuiUi.hooks.PickFolder ([string]$script:GuiPathAsk[$script:GuiRun.proto.pending.id].hint) ([bool]$sn.Tag); if ($p) { (Find-GuiControl 'prompt' 'txt_path').Text=[string]$p } } })
        $f.Controls.Add($br)
    }
    Add-GuiPromptContext $f $id $(if($null -ne $def0 -and $def0.ContainsKey('ctxHead')){[string]$def0.ctxHead}else{''}) $cp
    $row=New-GuiFootButtons
    if ($Pending.type -ceq 'ask') {
        $ch=@($o.choices); $lb=@($o.labels); $def=$script:GuiAsk[$id]; $chk=$null
        if ([string]$def.check) {
            $chk=New-Object Windows.Forms.CheckBox; $chk.Name='chk_confirm'; $chk.Text=[string]$def.check; $chk.AutoSize=$true
            $chk.MaximumSize=New-Object Drawing.Size($script:GuiUi.contentWidth,0); $chk.Font=New-Object Drawing.Font($script:GuiUi.fontName,10.5,[Drawing.FontStyle]::Bold); $chk.Margin=New-Object Windows.Forms.Padding(0,8,0,0)
            $ft.Controls.Add($chk)
            $ft.Controls.Add((New-GuiLabel $(if($block){'「はい」は選べません。画面上部の赤字で理由を確認してください。'}else{'チェックを入れると、右側のボタンを押せるようになります。'}) 9 $false $script:GuiUi.muted))   # QF3-002-R1: the blocked state is not told otherwise
        }
        $affirm=New-Object System.Collections.ArrayList
        $many=($ch.Count -gt 3)
        $order=@(0..($ch.Count-1)); if ($id -ceq 'dest_choice' -and $many) { $order=@(@(3..($ch.Count-1))+@(2,1,0)) }   # display order only: drives first, stop last
        foreach($i in $order) {
            $tok=[string]$ch[$i]
            $text=$(if($lb.Count -eq $ch.Count -and [string]$lb[$i]){ConvertTo-GuiSafeText ([string]$lb[$i])}elseif($def.labels.ContainsKey($tok)){[string]$def.labels[$tok]}else{$tok})
            $b=New-GuiButton $text ($i -gt 0 -and $ch.Count -eq 2 -and -not ($def.ContainsKey('equal') -and [bool]$def.equal)) 140; $b.Name=('btn_ans_'+$i); $b.Tag=$tok   # QF3 UX-11: equal weight where 'equal'
            $b.add_Click({ param($sn,$e) Invoke-GuiSafe { if (Test-GuiAnswerAllowed ([string]$sn.Tag)) { Submit-GuiChoice ([string]$sn.Tag) } } })   # QF3-002-R2 F01: independent check right before the answer (the answer call itself is unchanged)
            if ($i -gt 0 -and $null -ne $chk) { $b.Enabled=$false; [void]$affirm.Add($b) }
            if ($many -and $i -gt 0) {
                # many answers: the choices are listed in the content; the safe answer stays in the fixed footer
                $b.AutoSize=$false; $b.MinimumSize=New-Object Drawing.Size(0,0); $b.Size=New-Object Drawing.Size($script:GuiUi.contentWidth,42); $b.TextAlign=[Drawing.ContentAlignment]::MiddleLeft; $b.Margin=New-Object Windows.Forms.Padding(0,3,0,3)
                $f.Controls.Add($b)
            } else { $row.Controls.Add($b) }
        }
        if ($def.ContainsKey('equal') -and [bool]$def.equal) { try { $mw=0; foreach($x in @($row.Controls)) { $w=$x.GetPreferredSize([Drawing.Size]::Empty).Width; if ($w -gt $mw) { $mw=$w } }; foreach($x in @($row.Controls)) { $x.MinimumSize=New-Object Drawing.Size([Math]::Min($mw,$script:GuiUi.contentWidth),44) } } catch {} }   # QF3 UX-11: same width
        if ($null -ne $chk) { $chk.Tag=@($affirm.ToArray()); $chk.add_CheckedChanged({ param($sn,$e) foreach($x in @($sn.Tag)) { $x.Enabled=[bool]$sn.Checked } }) }
        if ($block -and $null -ne $chk) { $chk.Tag=@(); $chk.Checked=$false; $chk.Enabled=$false; foreach($x in @($affirm)) { $x.Enabled=$false } }   # QF3-002 K-Q3-B01: only the safe answer can be sent (the box no longer enables anything)
    } elseif ($Pending.type -ceq 'ask_path') {
        $cn=New-GuiButton $(if($script:GuiPathAsk[$id].ContainsKey('cancel')){[string]$script:GuiPathAsk[$id].cancel}else{'やめる'}) $false 110; $cn.Name='btn_path_cancel'; $cn.add_Click({ Invoke-GuiSafe { Submit-GuiCancel } })
        $ok=New-GuiButton 'このフォルダを使う' $true 180; $ok.Name='btn_path_ok'; $ok.add_Click({ Invoke-GuiSafe { Submit-GuiPath } })
        $row.Controls.Add($cn); $row.Controls.Add($ok)
    } else {
        # I design D-11: date from a calendar, time with up / down buttons (local time of this PC; the offset is added by the GUI).
        $now=[DateTime]::Now
        $v=$(if($id -ceq 'srum_period_start'){ if($null -ne $r.periodStart){$r.periodStart}else{$now.Date.AddDays(-7)} }else{ if($null -ne $r.periodEnd){$r.periodEnd}else{New-Object DateTime($now.Year,$now.Month,$now.Day,$now.Hour,$now.Minute,0)} })
        $pi0=$null; try { $pi0=Get-GuiPeriodInfo $v } catch { $pi0=$null }
        $f.Controls.Add((New-GuiLabel '日付（カレンダーから選べます）' 10 $true))
        $dd=New-Object Windows.Forms.DateTimePicker; $dd.Name='dtp_date'; $dd.Format=[Windows.Forms.DateTimePickerFormat]::Long; $dd.Font=New-Object Drawing.Font($script:GuiUi.fontName,11); $dd.Width=280; $dd.Value=$v.Date
        $f.Controls.Add($dd)
        $f.Controls.Add((New-GuiLabel $(if($null -ne $pi0 -and $pi0.isJapan){'時刻（日本時間。時・分を選んで、上下の矢印で変えられます）'}else{'時刻（この PC の時刻。時・分を選んで、上下の矢印で変えられます）'}) 10 $true))
        $dt=New-Object Windows.Forms.DateTimePicker; $dt.Name='dtp_time'; $dt.Format=[Windows.Forms.DateTimePickerFormat]::Custom; $dt.CustomFormat='HH:mm'; $dt.ShowUpDown=$true; $dt.Font=New-Object Drawing.Font($script:GuiUi.fontName,11); $dt.Width=120; $dt.Value=$v
        $f.Controls.Add($dt)
        # QF3 UX-01 / TZ-02: the offset shown is the one AT the chosen date and time (the same rule as the sent value), not the base offset.
        $sel=New-GuiLabel '' 10.5; $sel.Name='lbl_period_sel'; $f.Controls.Add($sel)
        $dw=New-GuiLabel '' 10.5 $true ([Drawing.Color]::FromArgb(164,38,44)); $dw.Name='lbl_period_dst'; $dw.Visible=$false; $f.Controls.Add($dw)
        if ($id -ceq 'srum_period_end') {
            $sm=New-GuiLabel '' 10.5 $true; $sm.Name='lbl_period_sum'; $f.Controls.Add($sm)
        }
        $dd.add_ValueChanged({ Update-GuiPeriodLabels }); $dt.add_ValueChanged({ Update-GuiPeriodLabels })
        $cn=New-GuiButton $(if($script:GuiValueAsk[$id].ContainsKey('cancel')){[string]$script:GuiValueAsk[$id].cancel}else{'やめる'}) $false 110; $cn.Name='btn_value_cancel'; $cn.add_Click({ Invoke-GuiSafe { Submit-GuiCancel } })
        $ok=New-GuiButton '決定' $true 120; $ok.Name='btn_value_ok'; $ok.add_Click({ Invoke-GuiSafe { Submit-GuiValue } })
        $row.Controls.Add($cn); $row.Controls.Add($ok)
    }
    $ft.Controls.Add($row)
    $ft.Controls.Add((New-GuiLabel '処理中は、この画面を閉じられません。' 9 $false $script:GuiUi.muted))
    $f.ResumeLayout($true)
    if ($Pending.type -ceq 'ask_value') { Update-GuiPeriodLabels }
    Show-GuiScreen 'prompt'
    try { $b0=Find-GuiControl 'prompt' 'btn_ans_0'; if ($null -ne $b0) { [void]$b0.Focus() } } catch {}
}
function Update-GuiPeriodLabels {
    # QF3: explanation of the chosen period only (display). The answer is still built by Submit-GuiValue / ConvertTo-GuiIsoLocal.
    # Never throws (a display problem must not end the connection).
    try {
        $r=$script:GuiRun; $dd=Find-GuiControl 'prompt' 'dtp_date'; $tt=Find-GuiControl 'prompt' 'dtp_time'; if ($null -eq $dd -or $null -eq $tt) { return }
        $a=[DateTime]$dd.Value; $b=[DateTime]$tt.Value; $d=New-Object DateTime($a.Year,$a.Month,$a.Day,$b.Hour,$b.Minute,0)
        $pi=Get-GuiPeriodInfo $d
        $zone=$(if($pi.isJapan){'日本時間'}else{'この PC の時刻、'+$pi.offset})
        $sel=Find-GuiControl 'prompt' 'lbl_period_sel'; if ($null -ne $sel) { $sel.Text=('選んだ日時：'+$pi.localText+'（'+$zone+'）') }
        $dw=Find-GuiControl 'prompt' 'lbl_period_dst'
        if ($null -ne $dw) {
            $dw.Text=$(if($pi.invalid){'【注意】この日時は、夏時間などの時刻の切り替えのため、この PC の時刻には存在しません。このまま決定すると「'+$pi.takenText+'」（UTC '+$pi.utcText+'）として扱われます。存在しない時間帯の外の日時を選び直してください。'}elseif($pi.ambiguous){'【注意】この日時は、夏時間などの時刻の切り替えのため、この PC の時刻では 2 回あります。このまま決定すると、時差が '+$pi.offset+' の方（UTC '+$pi.utcText+'）として扱われます。もう一方の時刻も含めたい場合は、期間を広げて選んでください。'}else{''})   # QF3-002-R1 D-05
            $dw.Visible=($dw.Text -ne '')
        }
        $sm=Find-GuiControl 'prompt' 'lbl_period_sum'
        if ($null -ne $sm -and $null -ne $r -and $null -ne $r.periodStart) {
            $ps=Get-GuiPeriodInfo ([DateTime]$r.periodStart)
            $sm.Text=('調べる期間：'+$ps.localText+' から '+$pi.localText+' の直前まで（'+$zone+'）')
            if ($ps.utc -ge $pi.utc) { $sm.Text+=("`r`n"+'【注意】「おわり」が「はじめ」と同じか、それより前になっています。「おわり」を選び直してください。'); $sm.ForeColor=[Drawing.Color]::FromArgb(164,38,44) } else { $sm.ForeColor=$script:GuiUi.text }
        }
        Invoke-GuiLayoutSafe
    } catch {}
}
function Complete-GuiAnswered {
    $r=$script:GuiRun; $r.proto.pending=$null
    if (-not $r.finished) { Show-GuiScreen 'running' }
}
function Submit-GuiChoice([string]$Token) {
    $r=$script:GuiRun; if ($null -eq $r -or $null -eq $r.proto.pending -or $r.proto.pending.type -cne 'ask') { return }
    $pd=$r.proto.pending
    if (@($pd.msg.choices) -cnotcontains $Token) { return }
    $def=$script:GuiAsk[$pd.id]
    if ([string]$def.check -and $Token -cne [string]@($pd.msg.choices)[0]) { $c=Find-GuiControl 'prompt' 'chk_confirm'; if ($null -eq $c -or -not $c.Checked) { return } }
    [void](Send-GuiAnswer 'answer' ([ordered]@{ req=$pd.req; choice=$Token }))
    Complete-GuiAnswered
}
function Submit-GuiPath {
    $r=$script:GuiRun; if ($null -eq $r -or $null -eq $r.proto.pending -or $r.proto.pending.type -cne 'ask_path') { return }
    $t=([string](Find-GuiControl 'prompt' 'txt_path').Text).Trim().Trim('"')
    if (-not (Test-GuiValueText $t)) { [void](& $script:GuiUi.hooks.Info 'フォルダを選ぶか、場所を入力してください。'); return }
    [void](Send-GuiAnswer 'answer' ([ordered]@{ req=$r.proto.pending.req; value=$t }))
    Complete-GuiAnswered
}
function Submit-GuiValue {
    $r=$script:GuiRun; if ($null -eq $r -or $null -eq $r.proto.pending -or $r.proto.pending.type -cne 'ask_value') { return }
    $dd=[DateTime](Find-GuiControl 'prompt' 'dtp_date').Value; $tt=[DateTime](Find-GuiControl 'prompt' 'dtp_time').Value
    $d=New-Object DateTime($dd.Year,$dd.Month,$dd.Day,$tt.Hour,$tt.Minute,0)
    if ($r.proto.pending.id -ceq 'srum_period_start') { $r.periodStart=$d } else { $r.periodEnd=$d }
    [void](Send-GuiAnswer 'answer' ([ordered]@{ req=$r.proto.pending.req; value=(ConvertTo-GuiIsoLocal $d) }))
    Complete-GuiAnswered
}
function Submit-GuiCancel {
    $r=$script:GuiRun; if ($null -eq $r -or $null -eq $r.proto.pending -or @('ask_path','ask_value') -cnotcontains $r.proto.pending.type) { return }
    [void](Send-GuiAnswer 'answer' ([ordered]@{ req=$r.proto.pending.req; choice='cancel' }))
    Complete-GuiAnswered
}
function Complete-GuiRun([bool]$Held=$false) {
    # Held: 13 / 31 - the launcher keeps its lock (a child may still run) until this GUI closes its side (Close-GuiHeldRun at window close).
    $r=$script:GuiRun; if ($null -eq $r -or $r.finished) { return }
    $r.intentOpen=$false
    $script:GuiUi.timer.Stop()
    $code=$null
    if ($Held) { $code=[int]$r.proto.bye.exit; $r.held=$true } else { try { $c=$r.proc.ExitCode; if ($c -is [int]) { $code=$c } } catch { $code=$null } }
    $r.exitCode=$code
    $st=$r.proto
    $st.resultCheck=$(if($null -eq $st.result){'missing'}else{Test-GuiResult $st.result})
    $validEnd=($st.resultCheck -ceq '' -and $null -ne $st.bye -and ($code -is [int]) -and ([int]$st.bye.exit -eq $code) -and ([int]$st.result.exit -eq $code))   # GUI-R02
    $view=$null
    try { $view=Get-GuiResultView $st.result ($st.broken -or ($st.hello -and -not $validEnd)) $code $st.hello $st.modeUnavailable ([string]$st.modeSent -ne '') ([string]$r.srumbIntent) }
    catch { $view=[pscustomobject]@{ category='unknown'; title='処理の状態を確認できません'; detail='保存先のフォルダやシャドウコピーは、削除しないでください。もう一度実行する前に、詳しい人や専門家に相談してください。'; items=@(); warnings=@(); next=@(); verdict=''; verdictLevel=''; restart=$false; report=$null; caseDir=$null; dest=$null } }
    try { Update-GuiViewWording $view $(if($validEnd -and -not $st.broken){$st.result}else{$null}) } catch {}   # QF3 H R1 S19: wording only
    $r.view=$view; $r.restartAllowed=[bool]$view.restart; $r.finished=$true
    if (-not $Held) { try { $r.proc.Dispose() } catch {} }
    $col=switch -CaseSensitive ($view.category) { 'ok' { $script:GuiUi.navy } 'not_started' { $script:GuiUi.navy } 'partial' { [Drawing.Color]::FromArgb(122,80,0) } 'not_evaluable' { [Drawing.Color]::FromArgb(122,80,0) } default { [Drawing.Color]::FromArgb(164,38,44) } }
    $lt=Find-GuiControl 'done' 'lbl_result'; $lt.Text=$view.title; $lt.ForeColor=$col
    (Find-GuiControl 'done' 'lbl_detail').Text=$view.detail
    Set-GuiCollectionCheck $(if($validEnd -and -not $st.broken){$st.result}else{$null})   # QF3 UX-04: display only
    (Find-GuiControl 'done' 'lbl_items').Text=((@($view.items) | ForEach-Object { if (([string]$_).StartsWith('　',[StringComparison]::Ordinal)) { '　　'+([string]$_).Trim() } else { '・'+$_ } }) -join "`r`n")
    (Find-GuiControl 'done' 'lbl_items_head').Visible=(@($view.items).Count -gt 0)
    $lv=Find-GuiControl 'done' 'lbl_verdict'; $lv.Text=[string]$view.verdict; $lv.Visible=([string]$view.verdict -ne '')
    $lv.ForeColor=switch -CaseSensitive ([string]$view.verdictLevel) { 'positive' { [Drawing.Color]::FromArgb(164,38,44) } 'suspicious' { [Drawing.Color]::FromArgb(164,38,44) } 'undetermined' { [Drawing.Color]::FromArgb(122,80,0) } default { $script:GuiUi.navy } }
    $lw=Find-GuiControl 'done' 'lbl_warn'; $lw.Text=((@($view.warnings) | ForEach-Object { '！ '+$_ }) -join "`r`n"); $lw.Visible=(@($view.warnings).Count -gt 0)
    $ni=0; $ln=Find-GuiControl 'done' 'lbl_next'; $ln.Text=((@($view.next) | ForEach-Object { $ni++; ('{0}. {1}' -f $ni,$_) }) -join "`r`n"); $hn=(@($view.next).Count -gt 0); $ln.Visible=$hn; (Find-GuiControl 'done' 'lbl_next_head').Visible=$hn   # not from $ln.Visible: it reads $false while the screen is hidden
    $lb=Find-GuiControl 'done' 'lbl_block'; $hm=Find-GuiControl 'done' 'btn_home'
    if ($r.restartAllowed) { $lb.Visible=$false; $hm.Visible=$true; $hm.Enabled=$true }
    else {
        $lb.Text='別の調査をするときは、この画面を閉じてから、このツールを起動し直してください。'; $lb.ForeColor=$script:GuiUi.text
        if ($view.category -ceq 'integrity') { $lb.Text='この画面を閉じる前に、上の警告を控えてください。記録は消さずに、詳しい人や専門家に相談してください。'; $lb.ForeColor=[Drawing.Color]::FromArgb(164,38,44) }
        if ($view.category -ceq 'failed') { $lb.Text='もう一度使う前に、保存先のフォルダは消さずに、詳しい人や専門家に相談してください。' }
        if (@('unknown','cleanup_unconfirmed') -ccontains $view.category) { $lb.Text='黒い画面や SRUM の画面など、別のウィンドウがすべて閉じたことを確かめてから、詳しい人や専門家に相談してください。'; $lb.ForeColor=[Drawing.Color]::FromArgb(122,80,0) }
        $lb.Visible=$true; $hm.Visible=$false; $hm.Enabled=$false }
    (Find-GuiControl 'done' 'lbl_share').Visible=($view.category -cne 'not_started')
    (Find-GuiControl 'done' 'btn_report').Visible=(Test-GuiOpenableFile ([string]$view.report) @('.md'))
    (Find-GuiControl 'done' 'btn_open').Visible=(((Test-GuiResultFolder ([string]$view.caseDir)) -eq '') -or ((Test-GuiResultFolder ([string]$view.dest)) -eq ''))
    $dl=Find-GuiControl 'done' 'txt_donelog'; $dl.Clear(); $dl.Rtf=(Find-GuiControl 'running' 'txt_log').Rtf; $dl.SelectionStart=$dl.TextLength; $dl.ScrollToCaret()
    Show-GuiScreen 'done'
}
function Invoke-GuiOpenReport { $v=$script:GuiRun.view; if ($null -ne $v -and -not (& $script:GuiUi.hooks.OpenFile ([string]$v.report))) { [void](& $script:GuiUi.hooks.Info 'レポートの場所を開けませんでした。') } }
function Invoke-GuiOpenSaved {
    $v=$script:GuiRun.view; if ($null -eq $v) { return }
    $p=[string]$v.caseDir; if ((Test-GuiResultFolder $p) -ne '') { $p=[string]$v.dest }
    if (-not (& $script:GuiUi.hooks.OpenFolder $p)) { [void](& $script:GuiUi.hooks.Info '保存先のフォルダを開けませんでした。エクスプローラーから直接開いてください。') }
}
function Invoke-GuiOpenUserGuide {
    $kit=[string]$script:GuiUi.target.kitRoot
    $p=[IO.Path]::Combine($kit,'docs','USER_GUIDE_JA.md')
    if (-not (& $script:GuiUi.hooks.OpenFile $p)) { & $script:GuiUi.hooks.Guide (Get-GuiGuideText) }
}
function Close-GuiHeldRun {
    # 13 / 31: closing this window closes the launcher's input; the launcher then releases its lock and ends by itself (nothing is killed).
    $r=$script:GuiRun
    if ($null -ne $r -and [bool]$r.held) { $r.held=$false; try { $r.proc.StandardInput.Close() } catch {}; try { $r.proc.Dispose() } catch {} }
}
function Invoke-GuiFormClosing($e) {
    # While a run is active a NORMAL close is refused. Shutdown / task manager / application exit are never blocked.
    if (-not (Test-GuiRunActive)) { Close-GuiHeldRun; return }
    if ($e.CloseReason -ne [Windows.Forms.CloseReason]::UserClosing) { return }
    $e.Cancel=$true
    try { [void](& $script:GuiUi.hooks.Info '処理中は閉じられません。処理が終了するまでお待ちください。') } catch {}
}
function Show-GuiGuideDialog([string]$Text) {
    $d=New-Object Windows.Forms.Form
    try {
        $d.Text='利用ガイド'; $d.StartPosition=[Windows.Forms.FormStartPosition]::CenterParent
        $d.AutoScaleDimensions=New-Object Drawing.SizeF(96,96); $d.AutoScaleMode=[Windows.Forms.AutoScaleMode]::Dpi
        $d.ClientSize=New-Object Drawing.Size(620,500); $d.MinimumSize=New-Object Drawing.Size(420,320); $d.ShowInTaskbar=$false; $d.MinimizeBox=$false
        $tb=New-Object Windows.Forms.TextBox; $tb.Multiline=$true; $tb.ReadOnly=$true; $tb.ScrollBars=[Windows.Forms.ScrollBars]::Vertical; $tb.WordWrap=$true
        $tb.Dock=[Windows.Forms.DockStyle]::Fill; $tb.Font=New-Object Drawing.Font($script:GuiUi.fontName,10); $tb.Text=$Text; $tb.BackColor=[Drawing.Color]::White
        $ok=New-Object Windows.Forms.Button; $ok.Text='閉じる'; $ok.Dock=[Windows.Forms.DockStyle]::Bottom; $ok.Height=40; $ok.DialogResult=[Windows.Forms.DialogResult]::OK
        $d.Controls.Add($tb); $d.Controls.Add($ok); $d.AcceptButton=$ok; $d.CancelButton=$ok
        $tb.SelectionStart=0; $tb.SelectionLength=0; $d.ActiveControl=$ok
        [void]$d.ShowDialog($script:GuiUi.form)
    } finally { $d.Dispose() }
}
function Set-GuiFormInWorkingArea {
    $f=$script:GuiUi.form; $wa=[Windows.Forms.Screen]::FromControl($f).WorkingArea
    $w=[Math]::Min($f.Width,$wa.Width); $h=[Math]::Min($f.Height,$wa.Height)
    $f.Size=New-Object Drawing.Size($w,$h)
    $f.Location=New-Object Drawing.Point(($wa.X+[int](($wa.Width-$w)/2)),($wa.Y+[int](($wa.Height-$h)/2)))
}
function New-GuiForm([string]$KitRoot,[hashtable]$Hooks=@{}) {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    foreach($k in @($Hooks.Keys)) { if ($k -ceq 'ApprovedPairs') { foreach($pk in @($Hooks[$k].Keys)) { $script:GuiApprovedLauncherSha[$pk]=$Hooks[$k][$pk] } } }   # tests only
    $target=Get-GuiLauncherTarget $KitRoot
    $pair=Get-GuiLauncherPair $target
    $h=@{
        Info={ param($Text) [void][Windows.Forms.MessageBox]::Show($script:GuiUi.form,$Text,'NIKKE DFIR Toolkit v1.0 RC1',[Windows.Forms.MessageBoxButtons]::OK,[Windows.Forms.MessageBoxIcon]::Information) }
        PickFolder={ param($Hint,$NewFolder) $d=New-Object Windows.Forms.FolderBrowserDialog; try { $d.Description=[string]$Hint; $d.ShowNewFolderButton=[bool]$NewFolder; if ($d.ShowDialog($script:GuiUi.form) -eq [Windows.Forms.DialogResult]::OK) { return $d.SelectedPath }; return $null } finally { $d.Dispose() } }
        OpenFolder={ param($Path) Open-GuiFolder $Path }
        OpenFile={ param($Path) Open-GuiFileInFolder $Path }
        Guide={ param($Text) Show-GuiGuideDialog $Text }
        StartEngine={ param($Psi) [Diagnostics.Process]::Start($Psi) }
        BannerPath=$null
        TimerMs=100
    }
    foreach($k in @($Hooks.Keys)) { if ($k -cne 'ApprovedPairs') { $h[$k]=$Hooks[$k] } }
    $bp=if($h.BannerPath){[string]$h.BannerPath}else{[IO.Path]::Combine([string]$script:GuiRoot,$script:GuiBannerRel)}
    $bi=$null; $bcode='disabled'
    if ($script:GuiBannerEnabled) { try { $br=Get-GuiBannerImage $bp; $bi=$br.image; $bcode=$br.code } catch { $bi=$null; $bcode='error' } }
    $script:GuiRun=$null
    $script:GuiUi=@{ fontName=(Get-GuiFontName); contentWidth=680; currentWidth=-1; scale=1.0; layoutOff=$false; layoutError=''; bannerHeight=210; target=$target; pair=$pair; hooks=$h; screens=[ordered]@{}; current=''
        bannerImage=$bi; bannerCode=$bcode
        accent=[Drawing.Color]::FromArgb(0,95,184); navy=[Drawing.Color]::FromArgb(7,22,36); cyan=[Drawing.Color]::FromArgb(0,200,239)
        text=[Drawing.Color]::FromArgb(32,32,32); muted=[Drawing.Color]::FromArgb(96,96,96); border=[Drawing.Color]::FromArgb(160,182,210); back=[Drawing.Color]::FromArgb(248,250,253) }
    $form=New-Object Windows.Forms.Form
    $script:GuiUi.form=$form
    $form.Text='NIKKE DFIR Toolkit v1.0 RC1（非公式）'+$(if($target.ok -and $target.isMock){'（模擬・試験用）'}else{''})
    $form.SuspendLayout()
    $form.AutoScaleDimensions=New-Object Drawing.SizeF(96,96)
    $form.AutoScaleMode=[Windows.Forms.AutoScaleMode]::Dpi
    $form.ClientSize=New-Object Drawing.Size(760,720); $form.MinimumSize=New-Object Drawing.Size(560,420)
    $form.StartPosition=[Windows.Forms.FormStartPosition]::CenterScreen; $form.BackColor=$script:GuiUi.back; $form.KeyPreview=$false
    $form.Font=New-Object Drawing.Font($script:GuiUi.fontName,10)
    foreach($b in @((Build-GuiMainScreen),(Build-GuiRunningScreen),(Build-GuiPromptScreen),(Build-GuiDoneScreen))) { $script:GuiUi.screens[$b.panel.Name]=$b; $form.Controls.Add($b.panel) }
    $form.ResumeLayout($true)
    try { $script:GuiUi.scale=[double]$form.CurrentAutoScaleDimensions.Width/96.0; if ($script:GuiUi.scale -le 0) { $script:GuiUi.scale=1.0 } } catch { $script:GuiUi.scale=1.0 }
    $tm=New-Object Windows.Forms.Timer; $tm.Interval=[int]$h.TimerMs; $tm.add_Tick({ Invoke-GuiSafe { Invoke-GuiTimerTick } }); $script:GuiUi.timer=$tm
    $form.add_FormClosing({ param($s,$e) Invoke-GuiSafe { Invoke-GuiFormClosing $e } })
    $form.add_Load({ Invoke-GuiSafe { Set-GuiFormInWorkingArea }; Invoke-GuiLayoutSafe })
    $form.add_Resize({ Invoke-GuiLayoutSafe })
    $form.add_Shown({ Reset-GuiScrollTop })
    $form.Tag=@{ image=$bi; timer=$tm }
    $form.add_FormClosed({ param($s,$e) try { $s.Tag.timer.Stop(); $s.Tag.timer.Dispose() } catch {}; try { foreach($p in $s.Controls.Find('pic_banner',$true)) { $p.Image=$null }; if ($null -ne $s.Tag.image) { $s.Tag.image.Dispose() } } catch {} })
    Show-GuiScreen 'main'
    return $form
}

# ================================================================ entry
function Invoke-GuiMain {
    Initialize-GuiState
    [Environment]::SetEnvironmentVariable($script:GuiEnvName,$null,'Process')
    $env=Get-GuiEnvironmentProblem
    if ($env -ceq 'language_mode') { return 14 }
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [Windows.Forms.Application]::EnableVisualStyles()
    if ($env) { [void][Windows.Forms.MessageBox]::Show((Get-GuiEnvironmentText $env),'NIKKE DFIR Toolkit v1.0 RC1',[Windows.Forms.MessageBoxButtons]::OK,[Windows.Forms.MessageBoxIcon]::Stop); return 12 }
    $mutex=New-GuiSingleInstance
    if ($null -eq $mutex) { [void][Windows.Forms.MessageBox]::Show('GUI はすでに起動しています。','NIKKE DFIR Toolkit v1.0 RC1',[Windows.Forms.MessageBoxButtons]::OK,[Windows.Forms.MessageBoxIcon]::Information); return 0 }
    try {
        $kit=[IO.Path]::GetDirectoryName($PSScriptRoot.TrimEnd('\'))
        $form=New-GuiForm $kit
        [Windows.Forms.Application]::Run($form)
        return 0
    } finally { try { $mutex.ReleaseMutex() } catch {}; $mutex.Dispose() }
}

if ($MyInvocation.InvocationName -ne '.') {
    $rc=13
    try { $rc=Invoke-GuiMain }
    catch { $rc=13; try { [void][Windows.Forms.MessageBox]::Show('エラーが発生しました。処理中だった場合は、保存先のフォルダを削除せずに確認してください。NIKKE_DFIRを起動.cmd から起動することもできます。','NIKKE DFIR Toolkit v1.0 RC1'); $rc=12 } catch {} }
    exit $rc
}
