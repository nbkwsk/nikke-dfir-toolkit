#Requires -Version 5.1
# NIKKE-SrumResultText.ps1 -- G7-2 (T3): Japanese SRUM result text for the L4 starter. PURE FUNCTIONS ONLY.
#
# STATUS: development version, NOT for general distribution (ledger rows 43 / 55). Loaded by srum/Start-NikkeSrumImport.ps1 from pinned bytes (function
# definitions only); the top level below stops if this file is ever run as a script.
# Contract: docs/reviews/SRUM_B4_Contract_Draft_v0.1.md sec. 9 (r4 / r4.1 / r4.2).
#
# Input: one facts object built by L4 from fixed codes, enumerated values, booleans and counts only (never a path, user
# name, SID, AppId or byte count). Output: the text of srum_result_ja.txt (private analysis folder only).
# Rules: the Import (preserving side's own report) and the Parser (independent check) are shown separately; the
# case link is always "self-reported"; anomaly stays undeterminable until U-5; no negative claim beyond the evidence
# ("通信がなかった", "異常なし", "感染なし" and similar are never produced; Test-SrrNoNegativeClaim checks it).

Set-StrictMode -Version 2.0
throw 'NIKKE-SrumResultText: library only (pure functions; no entry point). Nothing was done.'

function Get-SrrProp($Object, [string]$Name) {
    # Value of a property, or $null when the object or the property is missing (StrictMode safe).
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

function Get-SrrImportStatusText([string]$Status) {
    switch -CaseSensitive ($Status) {
        'completed' { return '取り込み完了（保全側の判定は complete。保全側の自己申告であり、独立した確認ではありません）' }
        'completed_incomplete' { return '取り込みは終わりましたが、保全セットは完全ではありません（保全側の自己申告）' }
        'failed_output_left' { return '取り込みは途中で失敗しました。<ケース>_srum に不完全なファイルが残っている可能性があります' }
        'refused' { return '取り込みは拒否されたか、書き込む前に失敗しました（<ケース>_srum は作られていません）' }
        'result_untrusted' { return '取り込みの結果を信頼できません（成功とは扱いません）' }
        'output_state_unknown' { return '取り込みは失敗し、<ケース>_srum の有無も確認できませんでした' }
        'child_state_unknown' { return '取り込みの結果を確認できませんでした（成功とは扱いません）' }
        'not_started' { return '取り込みは始めていません' }
        default { return '取り込みの状態は不明です' }
    }
}

function Get-SrrRecordText([string]$Record) {
    switch -CaseSensitive ($Record) {
        'CREATED' { return '作成しました（署名ではなく、改ざんがないことは保証しません）' }
        'NOT_CREATED' { return '作成できませんでした' }
        'PARTIAL_LEFT' { return '確定できませんでした（作りかけのファイルが残っている可能性があります。削除しないでください）' }
        'UNVERIFIED' { return '作成しましたが、読み直しで確認できませんでした（削除しないでください）' }
        'NOT_ATTEMPTED' { return '作成していません（保全セットが complete ではないため）' }
        'INDEX_HASH_MISMATCH' { return '作成していません（ハッシュ一覧が返された値と一致しないため）' }
        default { return '状態は不明です' }
    }
}

function Get-SrrParserStatusText([string]$Status) {
    switch -CaseSensitive ($Status) {
        'parser_completed' { return '解析は最後まで実行されました' }
        'parser_completed_work_area_left' { return '解析は最後まで実行されましたが、一時作業領域を片付けられませんでした（一時フォルダに残っている可能性があります）' }
        'parser_failed' { return '解析は失敗しました（解析結果のフォルダは作られていません）' }
        'parser_failed_output_left' { return '解析は失敗しました（解析結果のフォルダに不完全なファイルが残っている可能性があります）' }
        'parser_output_state_unknown' { return '解析は失敗し、解析結果のフォルダの有無も確認できませんでした' }
        'parser_refused' { return '解析を始める前に停止しました' }
        'parser_result_untrusted' { return '解析の結果を信頼できません（成功とは扱いません）' }
        'parser_state_unknown' { return '解析の結果を確認できませんでした（成功とは扱いません）' }
        'parser_not_run' { return '解析は実行していません' }
        default { return '解析の状態は不明です' }
    }
}

function Get-SrrParseStatusText([string]$ParseStatus) {
    switch -CaseSensitive ($ParseStatus) {
        'parsed' { return 'parsed（通信量の表を読めました）' }
        'partially_parsed' { return 'partially_parsed（一部の行や ID を読めない・解決できないため、結果は不完全です）' }
        'unsupported_format' { return 'unsupported_format（この形式は解析できません）' }
        'unsupported_environment' { return 'unsupported_environment（この環境では解析できません）' }
        'parse_failed' { return 'parse_failed（解析できませんでした）' }
        default { return '不明' }
    }
}

function Get-SrrReasonText([string]$Reason) {
    # Japanese for the Parser's existing incompleteness reasons (B4 contract sec. 9.3); unknown strings are not echoed.
    switch -CaseSensitive ($Reason) {
        '.partial-* file present' { return '作りかけのファイル（.partial-*）が残っています' }
        'hash list missing' { return 'ハッシュ一覧がありません' }
        'hash list malformed' { return 'ハッシュ一覧の形式が正しくありません' }
        'hash mismatch or file missing' { return 'ハッシュが一致しないか、ファイルがありません' }
        'file not in hash list' { return 'ハッシュ一覧に載っていないファイルがあります' }
        'hash list lists itself' { return 'ハッシュ一覧が自分自身を含んでいます' }
        'unexpected item present' { return '想定しないファイルがあります' }
        'manifest copy_status is not complete' { return '保全側の記録（manifest）が complete ではありません' }
        'external record does not match the hash list' { return '検証記録がハッシュ一覧と一致しません' }
        default { return 'その他の理由（一覧にない理由）' }
    }
}

function Get-SrrCountLine([string]$Label, $Counts, [string[]]$Keys) {
    # One line of "value=count" for an enumerated set; only allowed keys with integer counts are shown.
    $parts = New-Object 'System.Collections.Generic.List[string]'
    # U1R1-R05: direct access (no function return, which would unroll a one-element array); only [int] 0 or more is shown.
    foreach ($k in $Keys) {
        $v = $null
        if ($Counts -is [System.Collections.IDictionary]) { if ($Counts.Contains($k)) { $v = $Counts[$k] } }
        elseif ($null -ne $Counts) { $q = $Counts.PSObject.Properties[$k]; if ($null -ne $q) { $v = $q.Value } }
        if (($v -is [int]) -and ($v -ge 0)) { $parts.Add($k + '=' + [string]$v) }
    }
    if ($parts.Count -eq 0) { return ($Label + '：不明') }
    return ($Label + '：' + ($parts -join '、'))
}

function Get-SrrSourceRecheck($Recovery) {
    # PURE (RECOVERY-002-R1, A002-R03): the recorded re-check of the preserved originals AFTER the soft recovery, as one of
    # the closed values 'match' / 'mismatch' / 'not_performed', or $null (no record facts, another type, a one-element
    # array, any other text). The value is read directly (a function return would unroll a one-element array).
    if ($null -eq $Recovery) { return $null }
    $rc = $null
    if ($Recovery -is [System.Collections.IDictionary]) { if ($Recovery.Contains('SourceRecheck')) { $rc = $Recovery['SourceRecheck'] } }
    else { $q = $Recovery.PSObject.Properties['SourceRecheck']; if ($null -ne $q) { $rc = $q.Value } }
    if (($rc -is [string]) -and (@('match', 'mismatch', 'not_performed') -ccontains $rc)) { return $rc }
    return $null
}

function Get-SrrRecoveryLines($EseState, $RecoveryStatus, [string]$ParseStatus, $Recovery) {
    # PURE (RECOVERY-002): the lines that say what was done with a database that was NOT closed normally (dirty), from fixed
    # values only: summary ese_state / recovery_status, the Parser's parse_status, and (when L4 could read it) the analysis
    # record's recovery status + preserved_source_recheck. Recovery success and analysis success are shown separately.
    # Only [string] values of the closed sets are used; anything else (missing, another type, a one-element array) is "不明".
    # About the preserved originals: "一致" is stated ONLY from a recorded 'match' whose record status equals the summary's;
    # a recorded 'mismatch' is ALWAYS shown as an integrity warning (whatever the statuses say); without a usable record value
    # nothing is claimed. Nothing here means "no traffic" or "nothing wrong". Other states of the database: no line.
    $out = New-Object 'System.Collections.Generic.List[string]'
    if (-not (($EseState -is [string]) -and ($EseState -ceq 'dirty'))) { return @() }
    $st = ''; if (($RecoveryStatus -is [string]) -and (@('recovered', 'failed', 'not_attempted') -ccontains $RecoveryStatus)) { $st = $RecoveryStatus }
    $rck = $null; $recSame = $false
    if ($null -ne $Recovery) {
        # values are read directly (a function return would unroll a one-element array into its element: U1R1-R05)
        $rs = $null; $rc = $null
        if ($Recovery -is [System.Collections.IDictionary]) { if ($Recovery.Contains('Status')) { $rs = $Recovery['Status'] }; if ($Recovery.Contains('SourceRecheck')) { $rc = $Recovery['SourceRecheck'] } }
        else { $q = $Recovery.PSObject.Properties['Status']; if ($null -ne $q) { $rs = $q.Value }; $q = $Recovery.PSObject.Properties['SourceRecheck']; if ($null -ne $q) { $rc = $q.Value } }
        if (($rc -is [string]) -and (@('match', 'mismatch', 'not_performed') -ccontains $rc)) { $rck = $rc }
        $recSame = (($rs -is [string]) -and ($st.Length -gt 0) -and ($rs -ceq $st))
    }
    if ($rck -ceq 'mismatch') {
        $out.Add('・警告（完全性の不一致）：ログの適用の後に保全した原本を読み直したところ、ハッシュ一覧と一致しないものがありました。この SRUM の保全セットの完全性を確認できません。以下の内容は信頼できる結果として扱わないでください')
    }
    if ($st -ceq 'recovered') {
        $out.Add('・ログの適用（ソフトリカバリ）：成立しました。保全した原本には適用していません。解析用の一時的な作業コピーにだけ、保全したトランザクションログを適用しています（作業コピーへの書き込みを伴います）')
        if ($rck -ceq 'mismatch') { }
        elseif (($rck -ceq 'match') -and $recSame) { $out.Add('・保全した原本の再確認：ログの適用の後に読み直し、ハッシュ一覧と一致することを確認しました') }
        else { $out.Add('・保全した原本の再確認：結果を読み取れませんでした（不明）') }
        if ($ParseStatus -ceq 'parsed') { $out.Add('・ログを適用した作業コピーの読み取り：できました') }
        elseif ($ParseStatus -ceq 'partially_parsed') { $out.Add('・ログを適用した作業コピーの読み取り：一部の記録は読み取れていません（解析の状態は partially_parsed です）') }
        elseif (@('parse_failed', 'unsupported_format', 'unsupported_environment') -ccontains $ParseStatus) { $out.Add('・ログを適用した作業コピーの読み取り：できませんでした（ログの適用は成立しましたが、記録を解析できていません）') }
        else { $out.Add('・ログを適用した作業コピーの読み取り：状況を読み取れませんでした（不明）') }
    } elseif ($st -ceq 'not_attempted') {
        $out.Add('・ログの適用（ソフトリカバリ）：行っていません。必要な条件（保全セットの完全性、必要なログがそろっていること、作業場所の安全性など）を確認できなかったためです。このデータベースは解析していません')
    } elseif ($st -ceq 'failed') {
        $out.Add('・ログの適用（ソフトリカバリ）：成立しませんでした。解析用の作業コピーへの適用を 1 回だけ試み、成功を確認できなかったため、このデータベースは解析していません（やり直しや修復は行っていません）')
        if ($rck -ceq 'mismatch') { }
        elseif (($rck -ceq 'match') -and $recSame) { $out.Add('・保全した原本の再確認：読み直し、ハッシュ一覧と一致することを確認しました') }
        else { $out.Add('・保全した原本の再確認：確認できませんでした（不明）') }
    } else {
        $out.Add('・ログの適用（ソフトリカバリ）：状況を読み取れませんでした（不明）')
    }
    $out.Add('・注意：ログの適用ができたこと、または解析できなかったことは、通信がなかったことや感染していないことを意味しません')
    return @($out.ToArray())
}

function New-SrumResultTextJa($Facts) {
    # PURE: the whole Japanese result text (lines joined with CRLF). Never echoes a free-form input value.
    $L = New-Object 'System.Collections.Generic.List[string]'
    $L.Add('NIKKE SRUM 取り込み・解析の結果（private：共有しないでください）')
    # RECOVERY-002-R1 (A002-R03): a recorded 'mismatch' is announced before everything else (details in the analysis section)
    if ((Get-SrrSourceRecheck (Get-SrrProp $Facts 'Recovery')) -ceq 'mismatch') {
        $L.Add('【最優先の警告】保全した原本に完全性の不一致があります。この SRUM の調査結果は、信頼できるものとして扱わないでください（詳しくは「■ 解析」の節）')
    }
    $L.Add('')
    $L.Add('■ 取り込み（保全側の自己申告）')
    $L.Add('・状態：' + (Get-SrrImportStatusText ([string](Get-SrrProp $Facts 'ImportStatus'))))
    $cs = Get-SrrProp $Facts 'CopyStatusSelfReported'
    if (@('complete', 'partial', 'failed', 'interrupted') -ccontains $cs) { $L.Add('・保全側の copy_status：' + $cs + '（自己申告）') } else { $L.Add('・保全側の copy_status：不明') }
    $clm = Get-SrrProp $Facts 'CaseLinkMismatchSelfReported'
    if ($clm -eq $true) { $L.Add('・注意：ケースとの関連付けが一致しないと保全側が報告しています（自己申告。独立した確認はしていません）') }
    elseif ($clm -eq $false) { $L.Add('・ケースとの関連付け：保全側は一致と報告しています（自己申告。独立した確認はしていません）') }
    else { $L.Add('・ケースとの関連付け：不明（独立した確認はしていません）') }
    $L.Add('・検証記録（<ケース>_srum_verification.txt）：' + (Get-SrrRecordText ([string](Get-SrrProp $Facts 'RecordResult'))))
    $L.Add('')
    $L.Add('■ 解析（Parser による独立した確認と解析）')
    $pst = [string](Get-SrrProp $Facts 'ParserStatus')
    $L.Add('・状態：' + (Get-SrrParserStatusText $pst))
    $sum = Get-SrrProp $Facts 'Summary'
    $done = (@('parser_completed', 'parser_completed_work_area_left') -ccontains $pst)
    if ($done) {
        $psv = Get-SrrProp $Facts 'ParseStatus'
        $L.Add('・解析の状態：' + (Get-SrrParseStatusText ([string]$psv)))
        # RECOVERY-002-R1 (A002-R03): a recorded 'mismatch' of the preserved originals AFTER the soft recovery is the first
        # thing the reader must see. "The Parser finished" is not "the result is valid": the result is not to be relied on.
        $srcMismatch = ((Get-SrrSourceRecheck (Get-SrrProp $Facts 'Recovery')) -ceq 'mismatch')
        if ($srcMismatch) {
            $L.Add('・【最優先の警告】ログの適用の後に保全した原本を読み直したところ、ハッシュ一覧と一致しないファイルがありました（完全性の不一致）。Parser の処理は最後まで終わっていますが、それは調査結果が有効であることを意味しません。この SRUM の調査結果は、信頼できるものとして扱わないでください')
        }
        # U1 (SRUM-DISP-01): six separate viewpoints; one incomplete viewpoint does not cancel the others. Only [int] counts
        # (0 or more) and fixed enumerations are shown; anything else is "不明" (never 0).
        $cnt = { param($v) if (($v -is [int]) -and ($v -ge 0)) { return [string]$v }; return '不明' }
        # U1R1-R05: values for the viewpoints are taken directly (", value"): a function return would unroll a one-element
        # array ([1] -> 1); an array then fails every type check and is shown as "不明".
        $val = { param($o, $n) if ($null -eq $o) { return $null }; if ($o -is [System.Collections.IDictionary]) { if ($o.Contains($n)) { return , $o[$n] }; return $null }; $q = $o.PSObject.Properties[$n]; if ($null -eq $q) { return $null }; return , $q.Value }
        if ($srcMismatch) { $L.Add('・評価の観点（次の 1〜6 は別々の観点です。ただし、完全性の不一致があるため、以下のどの観点の値も信頼できるものとして扱わないでください）') }
        else { $L.Add('・評価の観点（次の 1〜6 は別々の観点です。どれかが不完全でも、ほかの観点の結果まで失敗したという意味ではありません）') }
        $L.Add('【1】保全セットの完全性')
        $psc = & $val $Facts 'PreservedSetComplete'
        if (($psc -is [bool]) -and $psc -and $srcMismatch) {
            # the value in the outputs (preserved_set_complete = true) is the check at the START of the run and is not changed;
            # the LATEST check (after the soft recovery) found a difference, so the set is not shown as complete now.
            $L.Add('・保全セットの独立した確認（解析の開始時点）：complete（ハッシュ一覧と各ファイルが一致）でした')
            $L.Add('・保全セットの最新の確認（ログの適用の後）：一致しないファイルがありました。現在の保全セットは complete として扱えません')
        }
        elseif (($psc -is [bool]) -and $psc) {
            $rst = & $val $sum 'recovery_status'
            $rchk = Get-SrrSourceRecheck (Get-SrrProp $Facts 'Recovery')
            $recSt = & $val (Get-SrrProp $Facts 'Recovery') 'Status'
            if (($rst -is [string]) -and (@('not_required', 'not_attempted', 'not_applicable') -ccontains $rst) -and (-not (($recSt -is [string]) -and (@('recovered', 'failed') -ccontains $recSt)))) {
                # no soft recovery was called: the check at the start of the run is the only check there is
                $L.Add('・保全セットの独立した確認：complete（ハッシュ一覧と各ファイルが一致）')
            }
            elseif (($rst -is [string]) -and (@('recovered', 'failed') -ccontains $rst) -and ($rchk -ceq 'match') -and ((& $val (Get-SrrProp $Facts 'Recovery') 'Status') -is [string]) -and ((& $val (Get-SrrProp $Facts 'Recovery') 'Status') -ceq $rst)) { $L.Add('・保全セットの独立した確認：complete（ハッシュ一覧と各ファイルが一致）') }
            elseif (($rst -is [string]) -and (@('recovered', 'failed') -ccontains $rst)) {
                $L.Add('・保全セットの独立した確認（解析の開始時点）：complete（ハッシュ一覧と各ファイルが一致）でした')
                $L.Add('・保全セットの最新の確認（ログの適用の後）：確認できませんでした（不明）。現在の保全セットが complete のままかどうかは確認できていません')
            }
            else {
                $L.Add('・保全セットの独立した確認（解析の開始時点）：complete（ハッシュ一覧と各ファイルが一致）でした')
                $L.Add('・保全セットの最新の確認：解析の記録を読み取れなかったため、ログの適用の有無と、その後の確認の結果は不明です。現在の保全セットが complete のままかどうかは確認できていません')
            }
        }
        elseif ($psc -is [bool]) {
            $L.Add('・保全セットの独立した確認：complete ではありません。以下は「不完全な保全からの解析」です。結果は参考にとどめてください')
            $rs = @(Get-SrrProp $Facts 'Reasons' | Where-Object { $_ -is [string] } | Select-Object -Unique)
            foreach ($r in $rs) { $L.Add('  - ' + (Get-SrrReasonText $r)) }
            if ($rs.Count -eq 0) { $L.Add('  - 理由を読み取れませんでした') }
        } else { $L.Add('・保全セットの独立した確認：不明') }
        $iam = & $val $sum 'index_anchor_missing'
        if (($iam -is [bool]) -and $iam) { $L.Add('・警告：検証記録がないか、読めない・形式が違うため、ハッシュ一覧を外部の値で裏付けられませんでした（index_anchor_missing）') }
        elseif (-not ($iam -is [bool])) { $L.Add('・検証記録との照合：不明') }
        $sp = & $val $sum 'srudb_present'
        if (($sp -is [bool]) -and (-not $sp)) { $L.Add('・SRUDB.dat：保全セットにありません（保全セットの完全性と、データベースの有無と、解析の状態は別々に示しています）') }
        elseif (-not ($sp -is [bool])) { $L.Add('・SRUDB.dat：不明') }
        $L.Add('【2】データベース（ESE）と通信の記録の読み取り')
        $es = & $val $sum 'ese_state'
        $esText = '不明'
        if (-not ($es -is [string])) { $es = '' }
        switch -CaseSensitive ($es) {
            'clean' { $esText = '正常に閉じられた状態（クリーンシャットダウン）' }
            'dirty' { $esText = '正常に閉じられていない状態（ダーティ）' }
            'unreadable_header' { $esText = 'ヘッダーを読めませんでした' }
        }
        # RECOVERY-002: this line is always the state of the PRESERVED database (before any recovery); a recovered
        # database is still shown as dirty here, and what was done with it is shown on the following lines.
        $L.Add('・保全したデータベースの状態：' + $esText)
        foreach ($rl in @(Get-SrrRecoveryLines $es (& $val $sum 'recovery_status') ([string]$psv) (Get-SrrProp $Facts 'Recovery'))) { $L.Add($rl) }
        $L.Add('・通信量の表から読み取った記録：' + (& $cnt (& $val $sum 'rows_read')) + ' 行（読めなかった行：' + (& $cnt (& $val $sum 'rows_unreadable')) + ' 行、データベースの走査で読み飛ばした行：' + (& $cnt (& $val $sum 'ese_rows_unreadable')) + ' 行）')
        $L.Add('【3】アプリ・ユーザーへの ID の帰属')
        $ua = & $val $sum 'unresolved_app_ids'; $uu = & $val $sum 'unresolved_user_ids'; $ui = & $val $sum 'unresolved_idmap_rows'
        $L.Add('・アプリを特定できなかった ID：' + (& $cnt $ua) + ' 種類、ユーザーを特定できなかった ID：' + (& $cnt $uu) + ' 種類、使えない対応表（IdMap）の行：' + (& $cnt $ui) + ' 行')
        $L.Add('・特定できなかった ID を含む通信の記録：' + (& $cnt (& $val $sum 'usage_rows_with_unresolved_id')) + ' 行（ID の種類の数と、それを含む記録の行の数は、別の数です）')
        $ru = & $val $sum 'rows_unreadable'; $re = & $val $sum 'ese_rows_unreadable'
        if (([string]$psv -ceq 'partially_parsed') -and ($ru -is [int]) -and ($ru -eq 0) -and ($re -is [int]) -and ($re -eq 0) -and ((($ua -is [int]) -and ($ua -gt 0)) -or (($uu -is [int]) -and ($uu -gt 0)) -or (($ui -is [int]) -and ($ui -gt 0)))) {
            $L.Add('・記録は読み取れましたが、一部のアプリやユーザーを特定できませんでした。そのため解析の状態は partially_parsed です（解析全体が失敗したという意味ではありません）')
        }
        # G8-S1: unattributed traffic in the focus window (count only). Only an [int] 0 or a positive [int] is shown as a
        # value; -1, a missing / null value or any other type is "cannot be evaluated" and never read as 0. The value is
        # taken by assignment, not through Get-SrrProp: a function return would unroll a one-element array ([1] -> 1).
        $ur = $null
        if ($sum -is [System.Collections.IDictionary]) { if ($sum.Contains('unattributed_rows_in_focus')) { $ur = $sum['unattributed_rows_in_focus'] } }
        elseif ($null -ne $sum) { $urp = $sum.PSObject.Properties['unattributed_rows_in_focus']; if ($null -ne $urp) { $ur = $urp.Value } }
        if (($ur -is [int]) -and ($ur -gt 0)) { $L.Add('・帰属できない通信：重点期間に、アプリに帰属できない通信の記録が ' + [string]$ur + ' 行あります。対象のアプリの通信がそこに含まれている可能性を否定できません') }
        elseif (($ur -is [int]) -and ($ur -eq 0)) { $L.Add('・帰属できない通信：評価できた記録の範囲では、重点期間に帰属できない通信の記録は観測されませんでした（通信全体の帰属が完全であることの証明ではありません）') }
        else { $L.Add('・帰属できない通信：評価できません（すべての記録を読めなかった、または値がないため）。陰性の根拠にはしません') }
        $L.Add('【4】重点期間の記録の状況')
        $cov = & $val $Facts 'Coverage'
        $mins = { param($v) if (($v -is [double]) -and ($v -ge 0) -and ($v -le 52560000)) { return ([Math]::Round($v, 1)).ToString([Globalization.CultureInfo]::InvariantCulture) + ' 分' }; return '不明' }
        $gs = & $val $cov 'InternalStretches'; $gm = & $val $cov 'InternalMinutes'
        if (($gs -is [int]) -and ($gs -ge 0) -and ($gm -is [double]) -and ($gm -ge 0) -and ($gm -le 52560000)) { $L.Add('・記録と記録の間の空白（重点期間の中）：' + [string]$gs + ' か所、合計 ' + (& $mins $gm)) }
        else { $L.Add('・記録と記録の間の空白（重点期間の中）：不明') }
        $L.Add('・最新の記録より後の、記録のない時間（重点期間の中）：' + (& $mins (& $val $cov 'MinutesAfterNewestRecord')) + '（このデータベースには記録がない時間です。理由は判定していません）')
        $L.Add('・最古の記録の推定の開始より前の、記録のない時間（重点期間の中）：' + (& $mins (& $val $cov 'MinutesBeforeOldestRecord')) + '（最古の記録の開始時刻は推定です）')
        $nr = & $val $cov 'NewestRecordEndUtc'
        # U1R1-R05: the text form AND a real calendar time (a valid-looking but non-existent date such as 2026-02-30 is "不明").
        $nrOk = $false; $nrDt = [DateTime]::MinValue
        if (($nr -is [string]) -and ($nr -cmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?Z\z')) { $nrOk = [DateTime]::TryParseExact($nr, [string[]]@("yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'"), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$nrDt) }
        if ($nrOk) { $L.Add('・最新の記録の終わりの時刻：' + $nr + '（UTC として読んだ値で、UTC としての解釈は未確定です。データを取得した時刻ではありません）') }
        else { $L.Add('・最新の記録の終わりの時刻：不明') }
        $L.Add('  ※ 上の 3 つの時間は別々のもので、足し合わせません。不明な値を 0 分とは扱いません')
        $L.Add('・時刻：TimeStamp は UTC として読んでいますが、その正確性は未確認です（SOI-05）。T の overlaps は時刻が重なる可能性を示すだけで、攻撃との確定的な一致ではありません')
        $L.Add('【5】アプリごとの判定の完全性')
        $tc = & $val $sum 'targets_complete'; $tt0 = & $val $sum 'targets_total'
        $L.Add('・判定が完全な対象（アプリ）：' + (& $cnt $tc) + ' / ' + (& $cnt $tt0) + '（完全でない対象も、解析に失敗したという意味ではありません。解析の状態が parsed でない場合や、重点期間の記録に欠けがある場合は、対象ごとの判定を完全とは扱いません）')
        $tt = & $val $sum 'targets_total'
        # U1R2-R04: only an [int] 0 means "no target"; a negative / other type / missing value is "不明" (never "no target").
        if (($tt -is [int]) -and ($tt -gt 0)) {
            $L.Add('・対象（アプリ）の数：' + [string]$tt + '（アプリ名・パス・通信量の値は、この文書には書きません）')
            $L.Add('  ' + (Get-SrrCountLine 'V 送受信量' (& $val $sum 'v_counts') @('observed_nonzero', 'observed_zero', 'no_target_record', 'outside_retention', 'gap_in_records', 'not_acquired', 'parse_failed', 'insufficient_evidence')))
            $L.Add('  ' + (Get-SrrCountLine 'T 時間帯' (& $val $sum 't_counts') @('overlaps', 'no_overlap', 'undeterminable')))
            $L.Add('  ' + (Get-SrrCountLine 'R ランチャーとの関係' (& $val $sum 'r_counts') @('launcher_path_match', 'name_only_match', 'unverified_candidate', 'none')))
            $L.Add('  ※ name_only_match は名前だけの一致で、パスは確認していません。unverified_candidate は重点期間に初めて現れた未確認の候補です')
            $L.Add('  ※ observed_zero は「この記録の範囲で送受信量が 0」という意味で、通信が起きなかったことの証明ではありません')
            $L.Add('  ※ no_target_record は「重点期間に、この対象の記録がない」という意味で、通信が起きなかったことの証明ではありません')
        } elseif (($tt -is [int]) -and ($tt -eq 0)) { $L.Add('・対象（アプリ）：記録の中に対象がありませんでした（この記録の範囲の話で、通信が起きなかったことの証明ではありません）') }
        else { $L.Add('・対象（アプリ）：不明') }
        $L.Add('【6】異常の判定の実装状況')
        $L.Add('・異常の判定：undeterminable（判定の基準は実際の形式での検証 U-5 の後に決めます。現時点では異常かどうかを判定しません）')
    } else {
        $pc = Get-SrrProp $Facts 'ParserCode'
        if (($pc -is [string]) -and ($pc -cmatch '^[A-Z][A-Z0-9_]{1,63}\z')) { $L.Add('・コード：' + $pc) }
        $L.Add('・解析の結果はありません。解析できなかったことは、通信がなかったことや感染していないことを意味しません')
    }
    $L.Add('')
    $L.Add('■ 注意')
    $L.Add('・検出されないことは、感染していないことを意味しません。SRUM がない・読めないことも、陰性の根拠にはなりません')
    $L.Add('・SRUM だけでは、通信の相手や情報の持ち出しは確定できません')
    $L.Add('・この版では、B0 ケース・取り込み結果・解析結果のフォルダは固定ディスクまたはリムーバブルディスクの NTFS（仮想ドライブ〔SUBST〕を除く）に対応し、解析の一時作業だけは固定ディスク（NTFS）で行います')
    $L.Add('・この文書には、パス・ユーザー名・SID・通信量の値を書いていません。共有用の要約（srum_summary_shared.json）とは別のものです')
    return ($L -join "`r`n") + "`r`n"
}

function Test-SrrNoNegativeClaim([string]$Text) {
    # PURE: $true when the text holds none of the forbidden negative claims (AT-SR07). Only fixed safe phrasings that
    # deny such a meaning ("…を意味しません", "…の証明ではありません") are allowed around these words.
    if ([string]::IsNullOrEmpty($Text)) { return $false }   # a [string] parameter turns $null into ''
    $t = $Text
    foreach ($ok in @('通信がなかったことや感染していないことを意味しません', '感染していないことを意味しません', '通信が起きなかったことの証明ではありません')) { $t = $t.Replace($ok, '') }
    foreach ($bad in @('通信がなかった', '通信は無かった', '通信なし', '異常なし', '異常はありません', '異常は見つかりません', '感染なし', '感染していない', '感染はありません', '安全です', '問題ありません', '情報流出はありません', '流出なし', 'not infected', 'no anomaly', 'no communication', 'clean')) {
        if ($t.IndexOf($bad, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $false }
    }
    return $true
}
