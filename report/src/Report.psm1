#Requires -Version 5.1
<#
  NIKKE DFIR Report (RPT-01): turns an Assess output 0.2 (and, optionally, a B0 parser report 0.1) into a
  Japanese Markdown report for general Windows users.

  Pure module: objects in, string out. No file, registry, network, process, clock or environment access
  (enforced by the static test RPT-P01). The CLI (report/Invoke-Report.ps1) reads the files, loads the
  Assess catalog / enums and the IOC ledger, and passes them here as arguments.

  Contract
    Invoke-NikkeReportBuild -AssessResult <obj> -AssessCatalog <obj> -AssessEnum <obj> -Ledger <obj> [-ParserReport <obj>]
      -> result object { ok, error_code, error_ja, markdown }. On failure ok=$false and markdown=$null, so a fixed
         error code can never be taken for a report. Never throws (an unexpected failure is REPORT_INTERNAL_ERROR).
    ConvertTo-NikkeReportMarkdown (same parameters)
      -> [string] Markdown (LF line endings), or throws ONE fixed code from Get-NikkeReportErrorCatalog.
    A successful Markdown always starts with the fixed title line and ends with the fixed completion marker
    (Get-NikkeReportInfo: markdown_title / markdown_end_marker); a truncated file therefore lacks the marker.
    Exception text, input strings and paths are never propagated.

  Rules
    - The Assess decision is displayed, never recomputed. Only schema / type / enum / fixed-text checks
      and consistency checks BETWEEN existing decision fields are made (RPT-G0 Q4).
    - Allowlist by construction: every dynamic value written to the Markdown is a closed enum value, a
      ledger code / check ID, an anonymous alias, a validated UTC time, a version string matching a
      fixed pattern, a count, or a fixed text (Assess catalog or this module's display labels).
      message_ja / text_ja from the input are compared with the catalog and never written.
    - Assess output: unknown properties are rejected (REPORT_FIELD_UNKNOWN), not ignored.
    - Parser report 0.1 (RPT-R01): properties the Report does not use are ignored - never read, never traversed,
      never written. The fields it uses are strictly validated; a missing one or an invalid value is refused.
    - X3 is rejected (REPORT_X3_NOT_SUPPORTED): the current Assess never returns it.
    - A parser report cannot be bound to the same case; it is shown as supplementary information only
      and never changes the decision or the recommendations.
    - R1: the optional parser report sections k2f_residual / chromium_analysis / transport_security_analysis /
      variant_observation are shown (3.4, 5.1) as facts / evidence-based inference / not determinable, between the
      fixed supplement markers. Absent sections keep the previous output; a present section is strictly validated.
      R1-R03 (owner-approved): a section that fails its own validation or its own row limit is dropped and replaced by a
      fixed failure text ("not determinable", never "not detected"); the other sections and the Assess part are kept.
      Required parser fields, Assess fields, schemas, internal errors and the final safety check still refuse the report.
      E3 / E4, e3_enabled, an evaluated DLL load or current state make a section invalid (not approved). Input group ids
      are never written (display-side numbering only). K2F facts are built from detected findings only (R1-R05).
#>
Set-StrictMode -Version 2.0

$script:ReportVersion = '0.1.3-ux2'
$script:AssessOutputSchema = 'nikke-dfir-assess-output/0.2'
# D-G4-ENG: engine versions the Report can display. The Assess result and the Assess catalog must carry the SAME one.
$script:SupportedEngineVersions = @('0.2.0-input02', '0.2.1-p2b')
$script:SupportedLedgerVersions = @('0.1.0-sprintA')
$script:SupportedInputSchemas = @('nikke-dfir-assess-input/0.1', 'nikke-dfir-assess-input/0.2')
$script:ParserReportSchema = 'nikke-dfir-b0-parser-report/0.1'

$script:MaxFindings = 5000
$script:MaxGaps = 2000
$script:MaxEngineNotes = 20000
$script:MaxRejections = 20000
$script:MaxSmallList = 64
$script:MaxIdList = 1000
$script:MaxParserSources = 2000
$script:MaxParserChecks = 500

$script:RxCheckId = '^P[1-5]-[0-9]{2}\z'
$script:RxCode = '^[A-Z0-9_]{3,64}\z'
$script:RxAlias = '^(SID_ALIAS|SRC)_[0-9]{2,3}\z'
$script:RxUtc = '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,7})?Z\z'
$script:RxVersion = '^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9]+)?\z'
$script:RxParserVersion = '^0\.1\.[0-9]+(-[A-Za-z0-9]+)?\z'
$script:MarkdownTitle = '# NIKKE PCランチャー侵害 調査レポート'
$script:MarkdownEndMarker = '<!-- nikke-dfir-report: end of report -->'

# ---------------------------------------------------------------- fixed error codes
$script:ErrorCatalog = [ordered]@{
    REPORT_INPUT_NOT_OBJECT          = 'Assessの結果がJSONオブジェクトではありません。'
    REPORT_SCHEMA_UNSUPPORTED        = '対応していないAssess出力スキーマです（対応：nikke-dfir-assess-output/0.2）。'
    REPORT_ENGINE_UNSUPPORTED        = '対応していないAssessエンジンのバージョンです。'
    REPORT_LEDGER_UNSUPPORTED        = '対応していない、またはAssessの結果と一致しないIOC台帳のバージョンです。'
    REPORT_FIELD_MISSING             = 'Assessの結果に必須の項目がありません。'
    REPORT_FIELD_UNKNOWN             = 'Assessの結果に未知の項目が含まれています。'
    REPORT_FIELD_INVALID             = 'Assessの結果に型または値が不正な項目があります。'
    REPORT_TEXT_MISMATCH             = 'Assessの結果の表示文が、固定の文と一致しません。'
    REPORT_DECISION_INCONSISTENT     = 'Assessの結果の判定項目どうしが矛盾しています。'
    REPORT_X3_NOT_SUPPORTED          = '現行のAssessはX3を出力しないため、X3を含む結果は扱えません。'
    REPORT_INPUT_TOO_LARGE           = '入力が大きすぎます。'
    REPORT_CATALOG_INVALID           = 'Assessの固定文一覧または列挙値が、このレポートの対応範囲と一致しません。'
    REPORT_LEDGER_INVALID            = 'IOC台帳の形式が不正です。'
    REPORT_PARSER_REPORT_UNSUPPORTED = '対応していないParserレポートのスキーマです（対応：nikke-dfir-b0-parser-report/0.1）。'
    REPORT_PARSER_REPORT_INVALID     = 'Parserレポートの形式が不正です。'
    REPORT_INTERNAL_ERROR            = 'レポートの生成中に内部エラーが発生しました。'
}

# ---------------------------------------------------------------- display labels (display only, no decision)
# E-RC1 P-4 / H P1-02 (X-1): overall-judgement label of XU by the official assessment_reason (display only; the enum tables below
# and their run-time completeness check are unchanged). Distinct from the per-finding status '判定不能' by the '総合判定' heading.
# PM-UX-TEXT-001-R1 (display only): the unnumbered "結果のまとめ" block after the title. Every line is a fixed text chosen
# from existing Assess output values (level, reason, message code, propositions, coverage, recommendations); nothing is
# recomputed and no recommendation is added, removed or reordered. Assess notes are not repeated here (chapter 1 keeps them).
$script:SummaryMeaning = [ordered]@{
    'X4|evidence_present'          = '信頼できる記録によって、情報流出が確認されました。確認できた範囲は「3.2 所見の一覧」にある該当の所見です。'
    'X2|evidence_present'          = 'この端末の中で情報が収集された有力な痕跡があります。外部への送信と情報流出は、別に評価しています。'
    'X1|evidence_present'          = '攻撃が進行した、または不正な永続化が設置された有力な痕跡があります。情報の収集・外部送信・情報流出は、別に評価しています。'
    'XU|suspicious_unresolved'     = '攻撃に関係する疑わしい痕跡がありますが、感染を確定するには至っていません。感染していないという意味でもありません。追加の確認が必要です。'
    'XU|coverage_insufficient'     = '判定に必要な調査対象を確認できなかったため、感染しているかどうかを判定できませんでした。感染していないという意味ではありません。'
    'X0|MSG_X0_PHASE1_CONTACT'     = '配信元への接触（第1段階）の痕跡はありますが、それより先に進んだと判断できる根拠は、調べた範囲では見つかりませんでした。'
    'X0|MSG_X0_LOW_SPECIFICITY'    = '攻撃に固有とは言えない弱い痕跡だけが記録されています。第2段階以降に固有の痕跡は、調べた範囲では見つかりませんでした。'
    'X0|not_detected_within_scope' = 'あらかじめ決めた範囲を調べた結果、既知の攻撃の痕跡は見つかりませんでした。'
}
# PM-UX-TEXT-001-R2 (R-UX-03 / R-UX-05, display only): result label of the summary block only, keyed by level | message code,
# level | reason or level (the first key that exists). Every allowed DecisionRows row has a label (missing = REPORT_INTERNAL_ERROR).
# X0 is never labelled as "not infected" / "safe"; chapter 1 keeps the enum label table and XuOverallLabel unchanged.
$script:SummaryLevelLabel = [ordered]@{
    'X4'                         = '信頼できる記録で確認された範囲での情報流出'
    'X2'                         = 'ローカルでの情報収集の有力な痕跡'
    'X1'                         = '攻撃の進行または不正な永続化の有力な痕跡'
    'XU|suspicious_unresolved'   = '判定不能（疑わしい痕跡あり）'
    'XU|coverage_insufficient'   = '判定不能（調査不足）'
    'X0|MSG_X0_NO_KNOWN_IOC'     = '調べた範囲では、既知の攻撃の痕跡は見つからず'
    'X0|MSG_X0_PHASE1_CONTACT'   = '配信元への接触の痕跡あり（第2段階以降に固有の痕跡は、調べた範囲では見つからず）'
    'X0|MSG_X0_LOW_SPECIFICITY'  = '調べた範囲では、攻撃に固有とは言えない弱い痕跡のみ'
}
$script:SummaryText = [ordered]@{
    heading         = '## 結果のまとめ'
    result          = '**調査結果（{0}）：{1}**'
    findings        = '**主な調査所見**'
    basis           = '- {0}：{1}'
    no_basis        = '- 判定の根拠になった痕跡はありません。'
    no_basis_det    = '- 判定の根拠として採用された痕跡はありません（判定に使われない所見は記録されています）。'
    no_basis_contact = '- 第2段階以降（ペイロードの取得、感染エージェント、永続化、情報収集など）に固有の痕跡は、調べた範囲では見つかりませんでした。'
    no_basis_low    = '- 判定に使えない弱い痕跡だけが記録されています。第2段階以降に固有の痕跡は、調べた範囲では見つかりませんでした。'
    no_basis_uninterp = '- 調査データを解釈できなかったため、痕跡があるかどうかを評価していません。'
    meaning_uninterp = '調査データを解釈できなかったため、感染しているかどうかを判定できませんでした。'
    no_basis_xu     = '- 判定の根拠になった痕跡は見つかっていません。ただし、調査不足のため、痕跡がないとは判断できません。'
    no_basis_xu_det = '- 判定の根拠として採用された痕跡はありません（判定に使われない所見は記録されています）。調査不足のため、第2段階以降に進んだかどうかは判定できていません。'
    no_basis_xu_contact = '- 第2段階以降（ペイロードの取得、感染エージェント、永続化、情報収集など）に進んだかどうかは、調査不足のため判定できていません。'
    suspicious      = '- {0}：疑わしい痕跡あり'
    contact_yes     = '- 配信元への接触（第1段階）：痕跡あり（{0}）'
    contact_no      = '- 配信元への接触（第1段階）：判定に使える痕跡は記録されていません。接触がなかったという意味ではありません。'
    contact_uninterp = '- 配信元への接触（第1段階）：調査データを解釈できなかったため、評価していません。'
    finding_count   = '- 検出された所見：{0} 件（所見の一覧の全 {1} 件のうち。詳しくは「3.2 所見の一覧」）'
    up_observed     = '- 外部への送信：送信の痕跡が観測されています。何が送信されたかは、これだけでは分かりません。'
    up_probable     = '- 外部への送信：送信の有力な痕跡があります。確定はしていません。'
    up_suspected    = '- 外部への送信：送信の疑いがあります。確定はしていません。'
    up_none_observed = '- 外部への送信：送信を示す記録は、調べた範囲では観測されていません。送信がなかったことの証明ではありません。'
    up_unknown      = '- 外部への送信：送信を示す記録があるかどうかは、この調査では確認できていません。'
    ex_observed     = '- 情報流出：信頼できる記録で確認されています。'
    ex_probable     = '- 情報流出：流出の有力な痕跡があります。確定はしていません。'
    ex_suspected    = '- 情報流出：流出の疑いがあります。確定はしていません。'
    ex_none_observed = '- 情報流出：調べた範囲では、流出した内容は観測されていません。流出がなかったことの証明ではありません。'
    ex_unknown      = '- 情報流出：情報が流出したかどうかは、この調査では確認できていません。'
    flow_upload_not_exfil = '- 外部への送信の痕跡や送信量だけでは、情報流出とは判断しません。'
    actions         = '**今後の対応**'
    actions_none    = '推奨対応の指定はありません。'
    actions_ref     = '各項目の詳しい説明は「7. 推奨対応」にあります。'
    scope           = '**調査範囲に関する重要な注意**'
    scope_warn      = '- 一部の調査対象を確認できていません。この結果は、確認できた範囲だけのものです（「6. 調査範囲・不足・不明点」）。'
    scope_ok        = '- あらかじめ決めた範囲を調べた結果です。範囲外や未知の手口は調べていません。'
    scope_fatal_pos = '- 判定は変わりませんが、確認できなかった範囲に、さらに痕跡がある可能性があります。'
    scope_fatal_neg = '- 判定に影響する重大な調査不足があります。'
    scope_not_proof = '- 痕跡が見つからないことは、感染していないことや情報が流出していないことの証明ではありません。'
    scope_uninterp  = '- 調査データを解釈できなかったため、所見を評価していません。'
    scope_private   = '- このレポートと調査記録は外部に共有せず、AIサービスなどにもアップロードしないでください（「8. 技術情報とレポートの制約」）。'
    warnings        = '**重要な警告**'
    warn_lost       = '- 保全したファイルのうち {0} 個が、保全の後に消えたか、内容が変わっています（読み取れないものを含みます）。これらの内容は調査に使っていません。調査記録は削除せず、セキュリティソフトの履歴を確認し、詳しい人や専門家に相談してください。'
    warn_presence   = '- 攻撃に関係する名前のファイルが見つかりましたが、内容を確認できませんでした（{0}：{1} 件）。感染の確定ではありません。一方で、「見つからなかった」とも「問題ない」とも言えません。'
    warn_av         = '- セキュリティソフトが読み取りを止めたファイルが {0} 個あります。セキュリティソフトの検出の履歴を確認してください（隔離されたファイルを元に戻したり、設定を変えたりしないでください）。'
    warn_path       = '- 保存先のフォルダの場所（パス）が長すぎて、保存できなかったファイルが {0} 個あります。短い場所（例：C:\NIKKE_IR）を保存先に選び、もう一度、証拠保全を行うと、保存できることがあります。'
    warn_space      = '- 空き容量または収集の上限のために、保存しなかったファイルが {0} 個あります。空きの多い保存先で、もう一度、証拠保全を行うと保存できることがあります。'
    warn_other      = '- 読み取りや保存に失敗したファイルが {0} 個あります。これらの内容は確認できていません。'
    warn_temp       = '- 一時フォルダ（Temp）のうち、調べられなかった場所があります。一時フォルダについての結果は、調べられた場所だけのものです。'
    warn_state      = '- 保全したファイルの状態についての補足情報を確認できませんでした。保全が完全だったとは言えません。'
    checked         = '**確認できたこと・できなかったこと**'
    checked_full    = '- 確認できた対象：{0}'
    checked_part    = '- 一部だけ確認できた対象：{0}'
    checked_missing = '- この PC で見つからなかった対象（もともと無いのか、消えたのかは分かりません）：{0}'
    checked_none    = '- 確認できていない対象（保存できなかった、または、このツールでは中身を解析していないもの）：{0}'
    intro           = '> このレポートは、NIKKE PCランチャー侵害の調査結果です。最初の「結果のまとめ」に、結果と今後の対応をまとめています。根拠と詳しい情報は「1.」以降にあります。'
}
# D-03 (PM-UX-TEXT-001-R1): K2F residue = traces left in the preserved records at collection time; never the current state.
$script:K2FNotProvided = [ordered]@{
    ch5  = '- K2Fの残存（保全した記録に残るCOM登録・DLLの痕跡）の専用調査：結果が提供されていないため、未評価です。残存がないという意味ではありません。現在も動作しているかどうかは、この調査では評価しません。'
    ch63 = '- K2Fの残存：専用調査の結果が提供されていないため、未評価です（残存がないという意味ではありません）。'
}
$script:XuOverallLabel = [ordered]@{
    coverage_insufficient = 'XU：判定不能（調査不足）'
    suspicious_unresolved = 'XU：判定不能（疑わしい痕跡あり）'
}
# Each table must cover exactly the Assess enum of the same name (checked at run time: REPORT_CATALOG_INVALID).
$script:Label = @{
    exfiltration_level   = [ordered]@{
        XU = 'XU（判定保留）'
        X0 = 'X0（規定の調査範囲内で既知の痕跡なし）'
        X1 = 'X1（攻撃の進行または不正な永続化の有力な痕跡）'
        X2 = 'X2（ローカルでの情報収集の有力な痕跡）'
        X3 = 'X3（このレポートでは扱いません）'
        X4 = 'X4（Assessが立証した範囲での情報流出）'
    }
    assessment_reason    = [ordered]@{
        evidence_present          = '証拠あり'
        suspicious_unresolved     = '疑わしい痕跡が未解決'
        coverage_insufficient     = '調査範囲が不足'
        not_detected_within_scope = '規定の調査範囲内で未検出'
    }
    proposition          = [ordered]@{
        exposure             = '改ざんされた配信元への接触'
        payload_download     = 'ペイロードのダウンロード'
        agent_stage_reached  = '攻撃第2段階への到達（状態の保存）'
        agent_execution      = '感染エージェントの初期化・実行'
        persistence_install  = '不正な永続化の設置'
        persistence_load     = '永続化DLLの読み込み'
        collection           = 'ローカルでの情報収集'
        c2_contact           = '攻撃者サーバーへの接続'
        upload_observed      = '外部への送信'
        exfiltration_content = '流出した内容の特定（情報流出）'
        cleanup              = '痕跡の消去・駆除'
    }
    proposition_status   = [ordered]@{
        unknown       = '不明（評価を確定できず）'
        none_observed = '調査した範囲では観測されず'
        suspected     = '疑い'
        probable      = '有力'
        observed      = '観測'
    }
    finding_status       = [ordered]@{
        detected      = '検出'
        not_detected  = '未検出（検索した範囲）'
        indeterminate = '判定不能'
    }
    coverage_status      = [ordered]@{
        complete          = '完了'
        partial           = '一部のみ'
        not_collected     = '未収集'
        permission_denied = '権限不足で読めず'
        missing           = '存在しない・欠落'
        expired           = '保存期間切れ'
        unsupported       = '未対応（解析が未実装など）'
        not_enabled       = '記録機能が無効'
        not_applicable    = '対象外（生成され得ないことを確認済み）'
        error             = 'エラー'
    }
    coverage_reason      = [ordered]@{
        none                       = 'なし'
        compressed_unparsed        = '圧縮データが未解析'
        format_unparsed            = '形式が未解析'
        limit_reached              = '上限に到達'
        source_missing             = '調査対象が存在しない'
        period_not_covered         = '対象期間を含まない'
        account_not_accessible     = 'アカウントにアクセスできない'
        not_implemented            = '未実装'
        session_boundary_uncertain = 'セッションの境界が不確か'
        unsupported_version        = '未対応のバージョン'
        source_changed_during_scan = '調査中に対象が変化した'
        origin_unverified          = '由来が未検証'
        sid_unresolved             = 'アカウントを特定できない'
        sensor_inactive            = 'センサーが無効'
        parser_error               = '解析エラー'
        collection_unavailable     = '収集結果を利用できない'
    }
    coverage_window      = [ordered]@{
        covered           = '対象期間を確認済み'
        partially_covered = '対象期間の一部のみ確認'
        unknown           = '対象期間の確認状況は不明'
        not_applicable    = '期間の概念なし'
    }
    evidence_grade       = [ordered]@{ E1 = 'E1'; E2 = 'E2'; E3 = 'E3'; E4 = 'E4' }
    execution_detail     = [ordered]@{
        unknown                 = '詳細不明'
        initialization_observed = '初期化を観測'
        started_failed_reported = '起動失敗の記録'
        agent_started_observed  = '起動を観測'
    }
    persistence_detail   = [ordered]@{
        unknown          = '詳細不明'
        registered       = '登録あり'
        dll_present      = 'DLLあり'
        load_observed    = '読み込みを観測'
        cleanup_possible = '消去された可能性'
    }
    deletion_attribution = [ordered]@{
        unknown                   = '不明'
        official_cleanup_possible = '公式の駆除処理による可能性'
        antivirus_possible        = 'セキュリティソフトによる削除の可能性'
        user_action_possible      = '利用者の操作による可能性'
        malicious_possible        = '攻撃者による消去の可能性'
    }
    time_basis           = [ordered]@{
        event_utc            = 'イベント記録の時刻'
        file_metadata_utc    = 'ファイル情報の時刻'
        record_local_assumed = '記録の現地時刻（推定）'
        inferred_year_local  = '年を推定した現地時刻'
        unavailable          = '時刻なし'
    }
    source_kind          = [ordered]@{
        launcher_log = 'ランチャーのログ'
        code_cache   = 'Code Cache'
        http_cache   = 'HTTPキャッシュ'
        leveldb      = 'LevelDB'
        hsts         = 'HSTSの記録'
        registry     = 'レジストリ'
        filesystem   = 'ファイル'
        eventlog     = 'イベントログ'
        dns          = 'DNS'
        usn          = 'USNジャーナル'
        external     = '外部の記録'
    }
    target_scope_status  = [ordered]@{
        resolved           = '特定済み'
        partially_resolved = '一部のみ特定'
        unresolved         = '未特定'
    }
    period_start_basis   = [ordered]@{
        verified_first_launch = '端末上で確認した初回起動'
        verified_install      = '端末上で確認したインストール'
        user_reported         = '利用者の申告のみ'
        unknown               = '不明'
    }
}

# names of the four checks that can rest on recorded presence only (parser report preservation_state)
$script:PresenceLabel = [ordered]@{
    PEH_64HEX_DLL_PRESENT = 'Chrome を悪用する永続化で使われる場所と名前の DLL'; CODE_CACHE_KNOWN_NAME = '改ざんされた配信元に関係するキャッシュ'
    K2F_BCREDS_NAME_IN_TARGET_TEMP = '認証情報の収集に関係する一時ファイル'; K2F_SCREEN_OR_KEYSCAN_NAME_IN_TARGET_TEMP = '画面や入力の収集に関係する一時ファイル'
}
$script:EvidenceIntegrityLabel = [ordered]@{ verified = '検証済み'; case_only = 'ケース内でのみ整合'; unverified = '未検証' }

$script:GapLabel = [ordered]@{
    INPUT_REJECTED                     = '入力の一部が受理されなかった'
    TARGET_SCOPE_NOT_RESOLVED          = '調査対象のアカウント・インストール先を特定できていない'
    PERIOD_START_UNKNOWN               = '調査期間の開始時点が不明'
    PERIOD_START_TIME_UNVERIFIED       = '調査期間の開始時刻が未検証'
    PRIMARY_RECORD_NOT_COVERING_PERIOD = '主記録（debug.log）で対象期間を確認できていない'
    CORE_SOURCE_NOT_EVALUATED          = '主要な調査対象を評価できていない'
    CORE_SOURCE_PARTIAL_NONFATAL       = '主要な調査対象の一部が未解析（致命的ではない）'
    FINDING_SEARCH_NOT_EVALUATED       = '痕跡の検索を評価できていない'
    FINDING_SEARCH_PARTIAL_NONFATAL    = '痕跡の検索が一部のみ（致命的ではない）'
    FINDING_SEARCH_PARTIAL_FATAL       = '痕跡の検索が一部のみ（致命的）'
    EXTERNAL_HASH_NOT_VERIFIED         = 'ケースの外に記録したハッシュ値と照合できていない'
    CASE_INTEGRITY_UNVERIFIED          = '保全データの完全性を検証できていない'
    COLLECTION_INTERRUPTED             = '保全（収集）が中断した、または完了していない'
    CASE_INTEGRITY_NOT_PROVIDED        = '保全データの完全性の情報がない（旧形式の入力）'
}
$script:GapSourceLabel = [ordered]@{
    target_scope       = '調査対象の特定'
    period_start       = '調査期間の開始点'
    primary_log        = '主記録（debug.log）'
    finding_search     = '痕跡の検索'
    input              = '入力'
    case_integrity     = '保全データの完全性'
    collection         = '収集の工程'
    code_cache         = 'Code Cache'
    local_storage      = 'Local Storage'
    transport_security = 'TransportSecurity（HSTS）'
    temp               = 'Tempフォルダー'
    hkcu_com           = 'HKCUのCOM登録'
    known_dll_path     = '既知のDLLの場所'
}
$script:EngineNoteLabel = [ordered]@{
    GRADE_CAPPED                        = '証拠等級をIOC台帳の上限に合わせて引き下げて評価'
    STATUS_CAPPED                       = '命題の状態を証拠等級の上限に合わせて引き下げて評価'
    ORIGIN_UNVERIFIED_CAP               = '由来が未検証のため、証拠等級をE2までとして評価'
    TIME_NOT_ASSERTED                   = '時刻は断定していない'
    TIME_DISCARDED_INVALID              = '不正な時刻を破棄'
    BASELINE_NON_IOC_IGNORED            = '通常の環境にも存在する項目のため、判定から除外'
    AGENT_EXECUTION_INFERRED_SUSPECTED  = '他の痕跡から、エージェントの実行を「疑い」として推論'
    X3_CORRELATION_NOT_SUPPORTED        = '収集と送信の相関（X3）は、現行版では評価しない'
    PERIOD_START_CLAMPED_TO_TAMPER_TIME = '調査期間の開始点を、既知の改ざん時点に合わせた'
    PERIOD_START_TIME_MISSING           = '調査期間の開始時刻がない'
    INTEGRITY_UNVERIFIED_CAP            = '証拠の完全性が未検証のため、E3/E4をE2として評価'
}

$script:LevelExplanation = @{
    'XU|suspicious_unresolved'    = '攻撃に固有の疑わしい痕跡がありますが、確定には至っていません。「疑わしい痕跡あり・追加の検証が必要」という意味であり、感染の確定でも、感染していないことの確認でもありません。'
    'XU|coverage_insufficient'    = '有効な所見はありませんが、調査できた範囲が不足しているため判定できません。「調査不足」という意味であり、感染していない、または情報が流出していないという意味ではありません。'
    'X0|not_detected_within_scope' = '規定の調査範囲では、既知の攻撃の痕跡は見つかりませんでした。調査範囲の外や未知の手口は確認していないため、安全の証明ではありません。'
    'X1|evidence_present'         = '攻撃第2段階への到達、感染エージェントの初期化・実行、または不正な永続化のいずれかについて、有力な痕跡があります。根拠は下の「X1の根拠」のとおりです。Luaペイロードの完全な実行や、情報の収集・外部送信・流出は、この判定からは推定できません。'
    'X2|evidence_present'         = 'ローカルでの情報収集処理を示す有力な痕跡があります。外部送信は別に評価しており、この判定だけでは外部送信も情報流出も確認されていません。'
    'X4|evidence_present'         = 'Assessが信頼できる記録によって立証した範囲で、情報流出が確認されています。立証の範囲は、下の所見一覧にある該当の所見に限られます。'
}

# Allowed (level, reason, decision_rule) rows of design 4.3b and the message codes Assess emits for each.
$script:DecisionRows = @{
    'X4|evidence_present|1'           = @('MSG_X4')
    'X2|evidence_present|3'           = @('MSG_X2')
    'X1|evidence_present|4'           = @('MSG_X1_AGENT_STARTED', 'MSG_X1_AGENT_INITIALIZATION', 'MSG_X1_STAGE2', 'MSG_X1_PERSISTENCE_LOAD', 'MSG_X1_PERSISTENCE')
    'XU|suspicious_unresolved|5'      = @('MSG_XU_SUSPICIOUS')
    'XU|coverage_insufficient|6'      = @('MSG_XU_COVERAGE')
    'X0|not_detected_within_scope|7'  = @('MSG_X0_PHASE1_CONTACT', 'MSG_X0_LOW_SPECIFICITY', 'MSG_X0_NO_KNOWN_IOC')
}

$script:PhaseMap = [ordered]@{
    phase1       = @('第1段階：改ざんされた配信元への接触', @('exposure'))
    phase2       = @('第2段階：ペイロードの取得・エージェントの起動', @('payload_download', 'agent_stage_reached', 'agent_execution'))
    phase3       = @('第3段階：永続化', @('persistence_install', 'persistence_load'))
    phase4       = @('第4段階：情報収集・通信・送信', @('collection', 'c2_contact', 'upload_observed', 'exfiltration_content'))
    post_cleanup = @('事後処理：痕跡の消去・駆除', @('cleanup'))
}

$script:FlowStatusText = @{
    unknown       = '評価を確定できません。一部の調査結果が得られていても、未評価または不完全な範囲が残る場合があります。'
    none_observed = '調査した範囲では観測されませんでした。なかったことの証明ではありません。'
    suspected     = '疑いがあります。確定はしていません。'
    probable      = '有力な痕跡があります。'
    observed      = '信頼できる記録で観測されています。'
}

# R03 (HSTS display contract): fixed display texts only. Conditions use existing Assess output fields
# (findings[].source_kind / finding_status / coverage_status / finding_code, message_code, assessment_reason);
# they never change or recompute the decision. HSTS absence / noncanonical_only are not distinguished (not in
# the Assess output).
$script:HstsAnalyticsCode = 'HSTS_ANALYTICS_INSIGHTJS_COM'
$script:HstsText = [ordered]@{
    heading                = 'HSTSの記録についての注意：'
    weak                   = '- HSTSの記録は弱い痕跡です。既知の関連ドメインと一致する記録があっても評価は「疑い」（E2）にとどまり、それだけでは接触した時期、通信の成功、攻撃者サーバーとの通信（C2）の成立、感染エージェントの実行、情報流出は確定できません。'
    absence                = '- HSTSの記録は期限切れや削除で消えることがあります。一致する記録がないことは、過去に接触しなかったことの証明ではありません。'
    indeterminate_complete = '- 「判定不能」で調査の状態が「完了」のHSTS所見があります。解析は完了しましたが、判定に使える一致としては扱われていません。既知の痕跡が「未検出」と確定したという意味ではありません。'
    incomplete             = '- 調査の状態が「完了」ではないHSTS所見があります（未収集・欠落・未対応の形式・解析エラーなど）。HSTSの記録の有無を確認できていない、または一部しか解析できていないことを示し、痕跡がないことや安全を意味しません。調査不足として扱います。'
    partially_complete     = '- HSTS所見の一部は調査の状態が「完了」ですが、ほかは完了していません。一部が完了していても、HSTSの記録全体を調査済みという意味ではありません。'
    not_applicable         = '- 調査の状態が「対象外」のHSTS所見があります。これは解析が完了したことではなく、その所見が調査の対象外と記録されたことを示します。痕跡がないことの証明ではありません。'
    analytics              = '- HSTSの記録に既知の関連ドメインと一致する痕跡があり、C2への接触を疑う根拠の一つとして評価されています。ただし、この記録だけではC2通信の成立、感染エージェントの動作、情報の送信を確認できません。'
}
# R03 A3: replaces the level explanation for one (level | message_code) only; every other case keeps LevelExplanation.
$script:LevelExplanationByMessage = [ordered]@{
    'X0|MSG_X0_LOW_SPECIFICITY' = '規定の調査範囲では、第2段階以降に到達したと判断できる攻撃に固有の痕跡は見つかりませんでした。ただし、攻撃に固有とは言えない弱い痕跡が記録されています（「3.2 所見の一覧」）。このX0は、痕跡がまったくなかったという意味ではなく、安全の証明でもありません。'
    'X0|MSG_X0_PHASE1_CONTACT' = '規定の調査範囲では、第2段階以降（ペイロードの取得、感染エージェント、永続化、情報収集など）に到達したと判断できる十分な根拠は確認されませんでした。ただし、第1段階（配信元への接触）の痕跡は記録されています。その証拠の強さは、下の『命題の状態』を参照してください。このX0は『接触がなかった』という意味ではなく、第1段階の痕跡だけで感染や侵害を確定できるわけでもありません。安全の証明ではありません。'
}
# R03 A4: XU / coverage_insufficient with at least one detected finding.
$script:LevelSupplement = [ordered]@{
    xu_coverage_with_detected = '補足：Assessの結論にある「有効な所見」は、X1以上や「疑わしい痕跡」の判定根拠になる所見を指します。第1段階（接触）の疑いなど、単独では判定を上げない痕跡が記録されている場合があります（「3.2 所見の一覧」を参照）。'
}

# B0 parser report 0.1 (supplementary display only).
# Fields the Report uses. Other fields of the parser report are ignored (never read / written).
$script:ParserTopRequired = @('schema_version', 'collector_version_status', 'target_scope_status', 'integrity', 'sources', 'checks')
$script:ParserIntegrityRequired = @('root_hash_status', 'external_index_comparison', 'external_summary_comparison', 'index_syntax', 'index_content', 'negative_evidence_allowed')
$script:ParserSourceKeys = @('source', 'source_id', 'variant', 'collection_status', 'collection_reason', 'analysis', 'coverage_status', 'coverage_reason')
$script:ParserSourceLabel = [ordered]@{
    code_cache = 'Code Cache'; temp = 'Tempフォルダー'; leveldb = 'LevelDB'; hsts = 'HSTSの記録'; http_cache = 'HTTPキャッシュ'
    launcher_debug = 'ランチャーのdebug.log'; launcher_tinyget = 'ランチャーのtinyget記録'; hkcu_com = 'HKCUのCOM登録'
    chrome_artifacts = 'Chrome関連ファイル'; chrome_remnants = 'Chromeの残存物'; dns_cache = 'DNSキャッシュ'
}
$script:ParserVariants = @('nikke_launcher', 'nikke_launcher_google', 'nikke_launcher_hmt')
$script:ParserAnalysisLabel = [ordered]@{ implemented = '実装済み'; partial = '一部のみ実装'; not_implemented = '未実装' }
$script:ParserCheckStateLabel = [ordered]@{
    implemented = '実装済み'; awaiting_real_data = '未実装（実データでの確認待ち）'; design_decision = '未実装（設計判断待ち）'; not_implemented = '未実装'
}
$script:ParserCollectorVersionLabel = [ordered]@{ known = '既知のバージョン'; unsupported_version = '未対応のバージョン'; missing = '記録なし' }
$script:ParserRootHashLabel = [ordered]@{
    verified_external = 'ケースの外の記録と一致'; consistent_internal_only = 'ケース内でのみ整合（外部記録との照合なし）'; unavailable = '確認できない'; mismatch = '不一致'
}
$script:ParserExternalHashLabel = [ordered]@{
    match = '一致'; mismatch = '不一致'; not_provided = '外部の記録が提供されていない'; invalid = '外部の記録の形式が不正'; not_verifiable = '照合できない'
}
$script:ParserIndexSyntaxLabel = [ordered]@{ valid = '正常'; invalid = '不正'; absent = 'なし'; not_checked = '未確認' }
$script:ParserIndexContentLabel = [ordered]@{ verified = '検証済み'; partial = '一部のみ検証'; mismatch = '不一致'; not_checked = '未確認' }

# R1 (report-evidence-integration): optional supplementary sections of the parser report 0.1 - k2f_residual,
# chromium_analysis, transport_security_analysis, variant_observation. Display only: they never change the decision,
# the recommendations or any Assess-based line. A section that is absent keeps the previous output unchanged; a present
# section is strictly validated (used fields only); an invalid one is dropped with a fixed failure text (R1-R03).
# E3 is not approved: an E3 / E4 grade, e3_enabled = true or an evaluated DLL load / current state is refused.
# Only fixed labels, counts, closed enum values shown as labels, SID_ALIAS_nn and display-side numbering are written.
# the two blocks of the summary that come from the parser report (state of the saved records); apart from the R1 sections, which keep their own markers
$script:RecBegin = '<!-- nikke-dfir-report: record status begin -->'
$script:RecEnd = '<!-- nikke-dfir-report: record status end -->'
$script:R1Begin = '<!-- nikke-dfir-report: parser supplement begin -->'
$script:R1End = '<!-- nikke-dfir-report: parser supplement end -->'
$script:MaxR1Rows = 2000
$script:MaxR1Count = 100000000
$script:RxR1Sid = '^SID_ALIAS_[0-9]{2,4}\z'
$script:RxR1Group = '^GRP_[0-9]{2,7}\z'
$script:RxR1K2FError = '^K2F_[A-Z0-9_]{1,40}\z'
$script:K2FCodeLabel = [ordered]@{
    HKCU_COM_POINTS_TO_SUSPICIOUS_DLL = '不審なDLLを指すCOM登録'
    PEH_64HEX_DLL_PRESENT             = '攻撃で使われる配置のDLL'
    COM_CLSID_DEFAULT_EMPTY           = '既定値が空のCOM登録（駆除の跡の可能性）'
    DLL_OLD_REMNANT                   = 'DLLの残存物（.dll.old・old-clsid.txtなど）'
    COM_REMNANTS_CORRELATED           = '空のCOM登録と残存物の組み合わせ'
    PEH_64HEX_DLL_KNOWN_HASH          = '既知の攻撃サンプルとのハッシュ照合（未実装）'
    DLL_LOAD_EVENT_RELIABLE           = 'DLLの読み込みの記録（未実装）'
}
$script:K2FBlockerLabel = [ordered]@{
    machine_scope               = 'PC全体の登録で、特定のアカウントに結び付かない'
    not_peh_hex_pattern         = '登録先が攻撃で使われる配置の形と完全には一致しない'
    registry32_only             = '32ビット側の登録のみ'
    path_not_absolute           = '登録先が絶対パスではない'
    com_rows_conflict           = '登録の記録どうしが矛盾している'
    profile_mismatch            = '登録先が別のアカウントのフォルダーを指している'
    profile_unknown             = '登録先とアカウントのフォルダーの対応を確認できない'
    sid_attribution_unresolved  = '登録がどのアカウントのものか特定できない'
    referenced_file_not_in_case = '登録先のDLLが保全データに含まれていない'
    ambiguous_copy              = '登録先のDLLのコピーを一つに特定できない'
    sid_attribution_conflict    = 'DLLのコピーが別のアカウントに属している'
    copy_not_verified           = 'DLLのコピーの検証が完了していない'
    source_unstable             = '保全中にDLLが変化した可能性がある'
    copy_integrity_unverified   = 'DLLのコピーの完全性を個別に検証できていない'
    file_attribution_unverified = 'DLLの保全元の場所を検証できていない'
    case_integrity_not_ok       = '保全データ全体の完全性を検証できていない'
}
$script:K2FMembers = @('com_registration', 'com_default_empty', 'peh_dll', 'dll_old', 'old_clsid_txt', 'legacy_dll')
$script:K2FScopeLabel = [ordered]@{ user = 'アカウント単位'; machine = 'PC全体'; mixed = '複数の範囲' }
$script:K2FE3Label = [ordered]@{ not_applicable = '－'; candidate = '強い証拠（E3）の候補。未承認のため採用せず'; blocked = '強い証拠の条件を満たさない' }
# correlation token -> fact (what the preserved case shows) / inference (what it may mean)
$script:K2FCorrelationFact = [ordered]@{
    com_dll_same_path_verified = '不審なCOM登録（ChromeのCOMハイジャックに使われる登録）があり、その登録先と同じ場所のDLLの保全コピーが確認されました。'
    com_dll_same_path_blocked  = '不審なCOM登録があり、その登録先と同じ場所のDLLの保全コピーも確認されましたが、対応関係を強い証拠とするための条件の一部が満たされていません。'
    com_only                   = '不審なCOM登録が確認されました。登録先のDLLの保全コピーとの対応は確認できていません。'
    dll_without_com_link       = '攻撃で使われる配置と同じ形のDLLの保全コピーが確認されました。このDLLを指すCOM登録は確認されていません。'
    empty_com_with_remnants    = '既定値が空になったCOM登録と、同じアカウントのDLLの残存物が確認されました。'
    empty_com_only             = '既定値が空になったCOM登録が確認されました。'
    remnants_only              = 'DLLの残存物（.dll.old・old-clsid.txtなど）が確認されました。'
}
$script:K2FCorrelationInference = [ordered]@{
    com_dll_same_path_verified = '攻撃による永続化（Chromeの起動時に不正なDLLを読み込ませる仕組み）が設置された疑いがあります。登録とDLLの対応関係はそろっていますが、評価は「疑い」にとどめています。DLLが実際に読み込まれたことは確認されていません。'
    com_dll_same_path_blocked  = '攻撃による永続化が設置された疑いがあります。ただし、DLLが実際に読み込まれたことは確認されていません。'
    com_only                   = '攻撃による永続化が設置された疑いがあります。登録先のDLLを確認できていないため、永続化が機能する状態だったかは判断できません。'
    dll_without_com_link       = '攻撃によってDLLが配置された疑いがあります。COM登録との対応がないため、永続化が有効だったかは判断できません。'
    empty_com_with_remnants    = '過去に永続化が設置され、その後に駆除・削除された可能性があります。削除したのが公式の駆除処理・セキュリティソフト・利用者・攻撃者のいずれかは判断できません。'
    empty_com_only             = '過去の永続化が駆除・削除された跡の可能性があります。削除の主体と時期は判断できません。'
    remnants_only              = '過去にDLLが配置され、その後に置き換え・削除された可能性があります。削除の主体と時期は判断できません。'
}
$script:TsEvidenceLabel = [ordered]@{
    analysed_complete = '解析完了'; analysed_partial = '一部のみ解析'; analysis_unavailable = '解析できず'; not_collected = '未収集'
    source_missing_at_collection = '保全時にファイルなし'; integrity_insufficient = '保全コピーの完全性が不十分'; ambiguous_multiple_copies = '複数のコピーがあり特定できず'
}
$script:TsIocLabel = [ordered]@{
    match_candidate = '既知の関連ドメインと一致する記録の候補あり'; noncanonical_match_only = '標準と異なる形式でのみ一致（判定には使わない）'
    not_detected_in_copy = 'この保全コピーでは一致なし（過去に接触がなかった証明ではない）'; undetermined = '判断できない'; not_analysed = '解析していない'
}
$script:VariantStateLabel = [ordered]@{
    presence_observed = 'この種類のデータを保全済み'; not_observed_in_collected_scope = '保全した範囲にこの種類のデータなし'
    collection_incomplete = '保全が不完全'; collected_unusable = '保全したが利用できない'; undetermined = '判断できない'
}
$script:VariantQualityLabel = [ordered]@{ complete = '問題の記録なし'; incomplete = '不完全'; unknown = '不明' }
$script:CcReadKeys = @('analysed', 'not_target_name', 'limit_file', 'limit_total', 'read_error', 'hash_changed', 'parser_error', 'expected_keys_invalid')
$script:CcFileKeys = @('analysed', 'not_entry_file', 'truncated', 'format_invalid', 'unsupported_version', 'limit')
$script:LdbFileKeys = @('analysed', 'raw_only', 'limit')
$script:R1Text = [ordered]@{
    banner              = '> この補足情報は、上の判定と同じケースのものか照合できません。判定（Xレベル）と推奨対応には影響しません。判定に使われていない解析結果を、「確認された事実」「証拠に基づく推察」「確認できないこと」に分けて示します。'
    strength            = '推察の強さ（疑い・有力など）は、被害の大きさとは別のものです。証拠が弱いことは、被害が小さいことを意味しません。'
    facts               = '**確認された事実**'
    inference           = '**証拠に基づく推察**'
    unknown             = '**確認できないこと**'
    none                = '- なし'
    no_double_count     = '- この補足情報は判定に使われていません。上の所見一覧と同じ証拠を指す場合があり、独立した別の根拠として数えません。'
    k2f_heading         = '### 5.1 K2F残存調査の結果（Parserの補足情報）'
    k2f_line_provided   = '- K2Fの残存（保全した時点のCOM登録・DLLの状態）の専用調査：「5.1 K2F残存調査の結果」を参照してください。現在も動作しているかどうかは評価していません。'
    k2f_63_provided     = '- K2Fの残存：Parserの補足情報として「5.1 K2F残存調査の結果」に表示しています（判定には未使用）。'
    k2f_line_failed     = '- K2Fの残存の専用調査：補足情報の検証に失敗したため表示できません（「5.1」を参照）。未検出という意味ではなく、この項目は判断できません。'
    k2f_63_failed       = '- K2Fの残存：Parserの補足情報の検証に失敗したため表示できません（未検出という意味ではありません）。'
    fail_k2f            = 'K2F残存調査の補足情報は検証に失敗したため表示できません。この項目は未検出という意味ではなく、判断できません。'
    fail_chromium       = 'Code Cache・LevelDBの補足情報は検証に失敗したため表示できません。この項目は未検出という意味ではなく、判断できません。'
    fail_ts             = 'HSTSの詳細解析の補足情報は検証に失敗したため表示できません。この項目は未検出という意味ではなく、判断できません（正式なHSTS所見は「3.2 所見の一覧」のとおりです）。'
    fail_variant        = 'ランチャーの種類ごとの保全状況の補足情報は検証に失敗したため表示できません。この項目は未検出という意味ではなく、判断できません。'
    cc_ldb_heading      = '#### Code Cache・LevelDB'
    k2f_ok              = '- 調査の状態：解析結果あり（利用可能）'
    k2f_ok_gaps         = '- 調査の状態：解析結果あり（一部に調査不足あり。下の表の「調査の状態」を参照）'
    k2f_failed          = '- 調査の状態：解析に失敗しました（結果を作成できませんでした）'
    k2f_obs_failed      = '- 調査の状態：解析に失敗しました（観測データを作成できませんでした）'
    k2f_not_run         = '- 調査の状態：解析は実行されていません（観測データがありません）'
    k2f_unavailable     = '- 不審なCOM登録・DLLの有無は、この補足情報からは判断できません。「未検出」ではありません。'
    k2f_time            = '- 確認した時点：保全した時点のファイルとレジストリの状態です（時刻はこの補足情報に含まれていません）。'
    k2f_out_of_scope    = '- 調査対象外：DLLの読み込み、現在の動作状態、既知の攻撃サンプルとのハッシュ照合、感染エージェントの実行、情報の収集・外部送信・情報流出。'
    k2f_nothing         = '- 保全した範囲では、不審なCOM登録・DLL・残存物は見つかりませんでした。'
    k2f_nothing_gaps    = '- 不審なCOM登録・DLL・残存物は確認されていませんが、調査できなかった範囲があるため「未検出」とは言えません。'
    k2f_presence_only   = '- 攻撃で使われる場所と名前のDLLがあったことは、収集の記録に残っています（{0} 件。内容は確認できていません）。この節の「判定不能」や「確認できていません」は、ファイルがなかったという意味ではありません。総合の判定では「検出（未検証）」として扱っています。「結果のまとめ」の「重要な警告」を確認してください。'
    k2f_fact_com_dll_unverified = '不審なCOM登録が確認されました。登録先に対応するDLLの記録はありますが、その保全コピーは検証できていません。'
    k2f_unverified_dll  = '対応するDLLの記録はありますが、保全コピーを検証できていないため、DLLが保全した時点で存在したかどうかは確認できていません。'
    k2f_unverified_remnant = '残存物（.dll.old・old-clsid.txtなど）の記録はありますが、保全コピーを検証できていないため、存在は確認できていません。'
    k2f_detected_ungrouped ='検出されました。ただし対応関係の候補に属していないため、COM登録・DLL・残存物どうしの対応関係は判断できません。'
    k2f_group_unverified ='関連するファイルの記録はありますが、保全コピーを検証できていないため、存在を確認できていません。'
    k2f_e3_note         ='- 強い証拠（E3）の候補となる条件を満たすものがありますが、実データでの検証と承認が済んでいないため、E3としては扱っていません（証拠等級はE2・疑いのまま）。'
    k2f_overlap         = '- 攻撃で使われる配置のDLL（P3-02）は、上の所見一覧の `PEH_64HEX_DLL_PRESENT` と同じ証拠です。判定ではAssessの所見として一度だけ扱われ、ここで重ねて数えません。'
    k2f_no_load         = '- DLLが実際に読み込まれた（ロードされた）かどうかは確認していません。'
    k2f_no_current      = '- 現在もマルウェアが動作しているかどうかは確認していません。この結果は保全した時点のファイルと登録の状態です。'
    k2f_no_hash         = '- DLLが既知の攻撃サンプルと同一かどうか（ハッシュ照合）は確認していません。'
    k2f_no_flow         = '- 感染エージェントの実行、情報の収集・外部送信・情報流出は、この調査では評価していません。'
    k2f_no_proof        = '- 不審なCOM登録・DLLが見つからないことは、過去に永続化がなかったこと、または現在感染していないことの証明ではありません。'
    s34_heading         = '### 3.4 補足解析の結果（Parserの補足情報）'
    cc_heading          = '#### Code Cache（ランチャー内のJavaScriptキャッシュ）'
    cc_known            = '- 既知の不正なキャッシュと同じファイル名のファイルが {0} 件ありました。'
    cc_key              = '- そのうち {0} 件は、ファイル内部のキーもファイル名と整合しました（強い証拠の候補）。'
    cc_inconsistent     = '- {0} 件は、内部のキーが既知のものと一致しましたが、ファイル名とは整合しませんでした。'
    cc_inconsistent_unk = '- ファイル名と内部のキーが整合しないファイルについては、どの配信内容に由来するかを判断できません。'
    cc_nothing          = '- 解析できたファイルでは、既知の名前のファイルは見つかりませんでした。'
    cc_no_files         = '- 解析できたファイルはありません。'
    cc_inf_key          = '- 改ざんされたJavaScriptがランチャー内で読み込まれ、キャッシュされた（第1段階：改ざんされた配信元への接触）疑いがあります。名前と内部キーの整合は強い証拠（E3）の候補ですが、実データでの形式の検証と承認が済んでいないため、判定には使っていません。'
    cc_inf_name         = '- ファイル名の一致から、改ざんされた配信元に接触した疑いがあります。名前の一致だけでは確定できません。'
    cc_no_exec          = '- キャッシュがあることは、不正なコードが実行されたこと・感染したことの証明ではありません。'
    cc_overlap          = '- 既知の名前の一致は、上の所見一覧の `CODE_CACHE_KNOWN_NAME`（P1-02）と同じ証拠です。ここで重ねて数えません。'
    ldb_heading         = '#### LevelDB（ランチャーのLocal Storage）'
    ldb_raw             = '- 攻撃エージェントの状態保存に使われるキー名と同じ文字列を含むファイルが {0} 件ありました（文字列の検出のみ）。'
    ldb_origin          = '- {0} 件では、そのキー名がLocal Storageの有効なキーとして記録されていました。どのサイト（オリジン）の記録かは検証できていません。'
    ldb_e3              = '- {0} 件では、有効なキーとしてランチャーのオリジンに記録されていました（強い証拠の候補）。'
    ldb_nothing         = '- 解析できたファイルでは、該当する文字列・キーは見つかりませんでした。'
    ldb_no_files        = '- 解析できたファイルはありません。'
    ldb_inf_e3          = '- 攻撃エージェントが第2段階の状態を保存した（攻撃第2段階に到達した）疑いがあります。ランチャーのオリジンでの有効なキーは強い証拠（E3）の候補ですが、実データでの形式の検証と承認が済んでいないため、判定には使っていません。第2段階が実行されたとは確定できません。'
    ldb_inf_weak        = '- 攻撃第2段階に到達した疑いがあります。ただし、文字列やキーの記録だけでは、第2段階が実行されたとは確定できません。'
    ldb_no_action       = '- LevelDBの記録だけでは、感染エージェントが実際にどの処理を実行したか、情報を収集・送信したかは分かりません。'
    ldb_no_fragment     = '- キー名の一部だけが一致する断片的な文字列の検出数は、この補足情報には含まれていません。'
    store_incomplete    = '- 解析できなかったファイル、または一部しか解析できなかったファイルがあります。該当する記録がないとは言えません。'
    store_total_limit   = '- 解析の総量の上限に達したため、解析していないファイルがあります。'
    store_no_rows       = '- 解析の対象となるファイルはありませんでした（保全されていない、または該当するファイルがない）。痕跡がないことの証明ではありません。'
    store_unverified    = '- 実データでの形式の検証が済んでいないため、この解析結果は判定に使っていません。'
    ts_heading          = '#### HSTSの詳細解析'
    ts_match            = '- {0} 件の記録で、既知の関連ドメインと一致する記録の候補が見つかりました。'
    ts_nonc             = '- {0} 件の記録で、標準と異なる形式でのみ一致がありました（判定には使いません）。'
    ts_nothing          = '- 解析したすべての記録で、既知の関連ドメインと一致する記録の候補はありませんでした。'
    ts_nothing_partial  = '- 解析できた範囲（{0} 件の記録）では、既知の関連ドメインと一致する記録の候補は確認されていません。'
    ts_none_conclusive  = '- 一致の有無を判断できた記録はありません。'
    ts_open             = '- 解析できなかった、一部しか解析できなかった、または保全されていない記録が {0} 件あります。それらの記録に一致する記録があるかどうかは判断できません。'
    ts_inf_match        = '- 関連ドメインに過去に接触した疑いを示す手掛かりです。正式な評価は「3.2 所見の一覧」のHSTS所見のとおりで、この表で重ねて数えません。'
    ts_limits           = '- HSTSの記録だけでは、攻撃者サーバーとの通信の成立、感染エージェントの実行、情報流出は確定できません。一致がないことは、過去に接触しなかったことの証明ではありません。'
    ts_incomplete       = '- 解析できなかった、または保全されていない記録があります。その記録については何も判断できません。'
    ts_error            = '- HSTSの詳細解析の結果を作成できませんでした。HSTSの記録の有無はこの補足情報からは判断できません。'
    var_heading         = '#### ランチャーの種類ごとの保全状況'
    var_note            = '- ある種類のデータがないことは、その種類を過去に使っていないこと・痕跡がないことの証明ではありません。'
    var_scope           = '- ある種類で痕跡が見つからなくても、他の種類やアカウントを十分に調査できていなければ、PC全体で痕跡がないとは言えません。'
    account_unknown     = 'アカウント不明'
    no_hint             = 'なし（解析を試みたファイルなし）'
}

# ---------------------------------------------------------------- generic accessors (case-sensitive keys)
function Test-RObj { param($O) return (($O -is [System.Management.Automation.PSCustomObject]) -or ($O -is [System.Collections.IDictionary])) }

function Get-RKeys {
    param($O)
    $l = New-Object 'System.Collections.Generic.List[object]'
    if ($O -is [System.Collections.IDictionary]) { foreach ($k in $O.Keys) { $l.Add($k) } }
    else { foreach ($p in $O.PSObject.Properties) { $l.Add($p.Name) } }
    return , $l.ToArray()
}

function Get-RField {
    param($O, [string]$Name)
    if ($O -is [System.Collections.IDictionary]) {
        foreach ($k in $O.Keys) { if (($k -is [string]) -and ($k -ceq $Name)) { return , $O[$k] } }
        return $null
    }
    foreach ($p in $O.PSObject.Properties) { if ($p.Name -ceq $Name) { return , $p.Value } }
    return $null
}

function Assert-RKeys {
    param($O, [string[]]$Required, [string[]]$Allowed, [string]$Invalid = 'REPORT_FIELD_INVALID', [string]$Unknown = 'REPORT_FIELD_UNKNOWN', [string]$Missing = 'REPORT_FIELD_MISSING', [switch]$IgnoreUnknown)
    if (-not (Test-RObj $O)) { throw $Invalid }
    $keys = Get-RKeys $O
    if (-not $IgnoreUnknown) {
        foreach ($k in $keys) {
            if (-not ($k -is [string])) { throw $Unknown }
            if (-not ($Allowed -ccontains $k)) { throw $Unknown }
        }
    }
    foreach ($r in $Required) { if (-not ($keys -ccontains $r)) { throw $Missing } }
}

function Assert-REnum {
    param($V, [string[]]$Set, [switch]$AllowNull, [string]$Err = 'REPORT_FIELD_INVALID')
    if ($null -eq $V) { if ($AllowNull) { return } else { throw $Err } }
    if (-not ($V -is [string])) { throw $Err }
    if (-not ($Set -ccontains $V)) { throw $Err }
}

function Assert-RMatch {
    param($V, [string]$Rx, [switch]$AllowNull, [string]$Err = 'REPORT_FIELD_INVALID')
    if ($null -eq $V) { if ($AllowNull) { return } else { throw $Err } }
    if (-not ($V -is [string])) { throw $Err }
    if (-not ($V -cmatch $Rx)) { throw $Err }
}

function Assert-RUtc {
    param($V, [switch]$AllowNull, [string]$Err = 'REPORT_FIELD_INVALID')
    Assert-RMatch $V $script:RxUtc -AllowNull:$AllowNull -Err $Err
    if ($null -eq $V) { return }
    $formats = @("yyyy-MM-dd'T'HH:mm:ss'Z'")
    for ($n = 1; $n -le 7; $n++) { $formats += ("yyyy-MM-dd'T'HH:mm:ss." + ('f' * $n) + "'Z'") }
    $dt = [DateTime]::MinValue
    $ok = [DateTime]::TryParseExact($V, [string[]]$formats, [System.Globalization.CultureInfo]::InvariantCulture,
        ([System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal), [ref]$dt)
    if (-not $ok) { throw $Err }
}

function Assert-RBool { param($V, [string]$Err = 'REPORT_FIELD_INVALID') if (-not ($V -is [bool])) { throw $Err } }

function Assert-RCount {
    param($V, [int]$Min = 0, [int]$Max = [int]::MaxValue, [string]$Err = 'REPORT_FIELD_INVALID')
    if (-not (($V -is [int]) -or ($V -is [long]))) { throw $Err }
    if (($V -lt $Min) -or ($V -gt $Max)) { throw $Err }
}

function Get-RArray {
    param($V, [int]$Max, [string]$Err = 'REPORT_FIELD_INVALID')
    if (($null -eq $V) -or -not ($V -is [System.Array])) { throw $Err }
    if ($V.Count -gt $Max) { throw 'REPORT_INPUT_TOO_LARGE' }
    return , $V
}

function Get-RKeyList {
    # Keys of a catalog dictionary / object as a string array (fail closed on non-string keys).
    param($O, [string]$Err = 'REPORT_CATALOG_INVALID')
    if (-not (Test-RObj $O)) { throw $Err }
    $l = New-Object 'System.Collections.Generic.List[string]'
    foreach ($k in (Get-RKeys $O)) { if (-not ($k -is [string])) { throw $Err }; $l.Add($k) }
    return , $l.ToArray()
}

function Test-RSameSet {
    param([string[]]$A, [string[]]$B)
    if (@($A).Count -ne @($B).Count) { return $false }
    foreach ($x in $A) { if (-not ($B -ccontains $x)) { return $false } }
    foreach ($x in $B) { if (-not ($A -ccontains $x)) { return $false } }
    return $true
}

# ---------------------------------------------------------------- context: catalog, enums, ledger
function New-RContext {
    param($Catalog, $Enum, $Ledger)
    $err = 'REPORT_CATALOG_INVALID'
    if (-not (Test-RObj $Catalog) -or -not (Test-RObj $Enum)) { throw $err }

    $catEngine = Get-RField $Catalog 'engine_version'
    $catSchema = Get-RField $Catalog 'output_schema_version'
    if (-not (($catEngine -is [string]) -and ($script:SupportedEngineVersions -ccontains $catEngine))) { throw $err }
    if (-not (($catSchema -is [string]) -and ($catSchema -ceq $script:AssessOutputSchema))) { throw $err }

    $texts = @{}
    foreach ($name in @('messages', 'notes', 'recommendations')) {
        $d = Get-RField $Catalog $name
        $keys = Get-RKeyList $d
        if ($keys.Count -eq 0) { throw $err }
        $t = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::Ordinal)
        foreach ($k in $keys) {
            if (-not ($k -cmatch $script:RxCode)) { throw $err }
            $v = Get-RField $d $k
            if (-not ($v -is [string]) -or [string]::IsNullOrWhiteSpace($v)) { throw $err }
            $t[$k] = $v
        }
        $texts[$name] = $t
    }
    foreach ($row in $script:DecisionRows.Values) { foreach ($m in $row) { if (-not $texts['messages'].ContainsKey($m)) { throw $err } } }

    $codeLists = @{}
    foreach ($name in @('gap_codes', 'engine_note_codes', 'rejection_codes', 'gap_sources')) {
        $v = Get-RField $Catalog $name
        if (($null -eq $v) -or -not ($v -is [System.Array])) { throw $err }
        $l = New-Object 'System.Collections.Generic.List[string]'
        foreach ($x in $v) { if (-not ($x -is [string])) { throw $err }; $l.Add($x) }
        $codeLists[$name] = $l.ToArray()
    }
    foreach ($x in $codeLists['rejection_codes']) { if (-not ($x -cmatch $script:RxCode)) { throw $err } }
    if (-not (Test-RSameSet $codeLists['gap_codes'] @($script:GapLabel.Keys))) { throw $err }
    if (-not (Test-RSameSet $codeLists['engine_note_codes'] @($script:EngineNoteLabel.Keys))) { throw $err }
    if (-not (Test-RSameSet $codeLists['gap_sources'] @($script:GapSourceLabel.Keys))) { throw $err }

    $enums = @{}
    foreach ($name in $script:Label.Keys) {
        $v = Get-RField $Enum $name
        if (($null -eq $v) -or -not ($v -is [System.Array])) { throw $err }
        $l = New-Object 'System.Collections.Generic.List[string]'
        foreach ($x in $v) { if (-not ($x -is [string])) { throw $err }; $l.Add($x) }
        if (-not (Test-RSameSet $l.ToArray() @($script:Label[$name].Keys))) { throw $err }
        $enums[$name] = $l.ToArray()
    }
    # The ordered proposition list fixes the order of the output 'propositions' array.
    $enums['proposition_order'] = $enums['proposition']

    $integ = Get-RField $Catalog 'integrity_enums'
    if (-not (Test-RObj $integ)) { throw $err }
    $ei = Get-RField $integ 'evidence_integrity'
    if (($null -eq $ei) -or -not ($ei -is [System.Array]) -or -not (Test-RSameSet @($ei | ForEach-Object { [string]$_ }) @($script:EvidenceIntegrityLabel.Keys))) { throw $err }
    foreach ($pair in @(@('external_hash', $script:ParserExternalHashLabel), @('root_hash_status', $script:ParserRootHashLabel), @('index_syntax', $script:ParserIndexSyntaxLabel), @('index_content', $script:ParserIndexContentLabel), @('collector_version_status', $script:ParserCollectorVersionLabel))) {
        $v = Get-RField $integ $pair[0]
        if (($null -eq $v) -or -not ($v -is [System.Array]) -or -not (Test-RSameSet @($v | ForEach-Object { [string]$_ }) @($pair[1].Keys))) { throw $err }
    }

    # IOC ledger: finding_code -> check_id / proposition.
    $lerr = 'REPORT_LEDGER_INVALID'
    if (-not (Test-RObj $Ledger)) { throw $lerr }
    $lver = Get-RField $Ledger 'ledger_version'
    if (-not (($lver -is [string]) -and ($lver -cmatch $script:RxVersion))) { throw $lerr }
    $entries = Get-RField $Ledger 'entries'
    if (($null -eq $entries) -or -not ($entries -is [System.Array]) -or ($entries.Count -eq 0)) { throw $lerr }
    $codes = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::Ordinal)
    $checks = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    foreach ($e in $entries) {
        if (-not (Test-RObj $e)) { throw $lerr }
        $fc = Get-RField $e 'finding_code'; $ci = Get-RField $e 'check_id'; $pr = Get-RField $e 'proposition'
        if (-not (($fc -is [string]) -and ($fc -cmatch $script:RxCode))) { throw $lerr }
        if (-not (($ci -is [string]) -and ($ci -cmatch $script:RxCheckId))) { throw $lerr }
        if (-not (($pr -is [string]) -and ($enums['proposition'] -ccontains $pr))) { throw $lerr }
        if ($codes.ContainsKey($fc)) { throw $lerr }
        $codes[$fc] = @($ci, $pr)
        [void]$checks.Add($ci)
    }

    return @{ Texts = $texts; Codes = $codeLists; Enums = $enums; EngineVersion = $catEngine; LedgerVersion = $lver; LedgerCodes = $codes; LedgerChecks = $checks }
}

# ---------------------------------------------------------------- Assess output 0.2 validation
$script:AssessTopKeys = @('schema_version', 'engine_version', 'input_schema_version', 'ioc_ledger_version', 'exfiltration_level', 'assessment_reason',
    'decision_rule', 'coverage_warning', 'target_scope_status', 'period_start_basis', 'evaluation_start_utc', 'deletion_attribution',
    'phase1_contact_observed', 'x1_basis', 'suspicious_basis', 'message_code', 'message_ja', 'display_notes', 'recommendations', 'propositions',
    'phase_flags', 'coverage_gaps', 'engine_notes', 'findings', 'findings_accepted_count', 'baseline_ignored_count', 'input_interpretable',
    'input_rejected_count', 'input_rejection_codes', 'input_rejections')
$script:PropositionKeys = @('proposition', 'proposition_status', 'direct_status', 'inferred', 'max_evidence_grade', 'supporting_check_ids', 'implied_by', 'execution_details', 'persistence_details')
$script:FindingKeys = @('check_id', 'proposition', 'finding_status', 'coverage_status', 'coverage_reason', 'coverage_window', 'evidence_grade', 'proposition_status',
    'input_evidence_grade', 'input_proposition_status', 'evidence_integrity', 'execution_detail', 'persistence_detail', 'implied_by', 'source_kind', 'source_id',
    'finding_code', 'observed_time_utc', 'time_basis')
$script:GapKeys = @('gap_code', 'source', 'coverage_status', 'coverage_reason', 'coverage_window', 'fatal')

function Get-RStringList {
    # Array of strings, each validated by -Set or -Rx; returns a string[] (input order).
    param($V, [int]$Max, [string[]]$Set, [string]$Rx, [switch]$Unique)
    $a = Get-RArray $V $Max
    $l = New-Object 'System.Collections.Generic.List[string]'
    foreach ($x in $a) {
        if ($null -ne $Set) { Assert-REnum $x $Set } else { Assert-RMatch $x $Rx }
        if ($Unique -and $l.Contains($x)) { throw 'REPORT_FIELD_INVALID' }
        $l.Add($x)
    }
    return , $l.ToArray()
}

function Assert-RLedgerCheckId {
    param($Ctx, $V, [switch]$AllowNull)
    Assert-RMatch $V $script:RxCheckId -AllowNull:$AllowNull
    if (($null -ne $V) -and -not $Ctx.LedgerChecks.Contains($V)) { throw 'REPORT_FIELD_INVALID' }
}

function Read-RAssess {
    <# Validates the Assess output and returns a normalised hashtable (only validated values). #>
    param($A, $Ctx)
    if (-not (Test-RObj $A)) { throw 'REPORT_INPUT_NOT_OBJECT' }
    $E = $Ctx.Enums
    $sv = Get-RField $A 'schema_version'
    if (-not (($sv -is [string]) -and ($sv -ceq $script:AssessOutputSchema))) { throw 'REPORT_SCHEMA_UNSUPPORTED' }
    $ev = Get-RField $A 'engine_version'
    if (-not (($ev -is [string]) -and ($script:SupportedEngineVersions -ccontains $ev))) { throw 'REPORT_ENGINE_UNSUPPORTED' }
    # D-G4-ENG: the result must come from the same engine version as the catalog (exact, case-sensitive).
    if (-not ($ev -ceq $Ctx.EngineVersion)) { throw 'REPORT_ENGINE_UNSUPPORTED' }
    Assert-RKeys $A $script:AssessTopKeys $script:AssessTopKeys
    $lv = Get-RField $A 'ioc_ledger_version'
    if (-not (($lv -is [string]) -and ($script:SupportedLedgerVersions -ccontains $lv) -and ($lv -ceq $Ctx.LedgerVersion))) { throw 'REPORT_LEDGER_UNSUPPORTED' }

    $r = @{ EngineVersion = $ev; LedgerVersion = $lv }
    $r.InputSchema = Get-RField $A 'input_schema_version'; Assert-REnum $r.InputSchema $script:SupportedInputSchemas -AllowNull
    $r.Level = Get-RField $A 'exfiltration_level'; Assert-REnum $r.Level $E['exfiltration_level']
    $r.Reason = Get-RField $A 'assessment_reason'; Assert-REnum $r.Reason $E['assessment_reason']
    $r.Rule = Get-RField $A 'decision_rule'; Assert-RCount $r.Rule 1 7
    $r.CoverageWarning = Get-RField $A 'coverage_warning'; Assert-RBool $r.CoverageWarning
    $r.TargetScope = Get-RField $A 'target_scope_status'; Assert-REnum $r.TargetScope $E['target_scope_status']
    $r.PeriodBasis = Get-RField $A 'period_start_basis'; Assert-REnum $r.PeriodBasis $E['period_start_basis']
    $r.EvalStart = Get-RField $A 'evaluation_start_utc'; Assert-RUtc $r.EvalStart -AllowNull
    $r.Deletion = Get-RStringList (Get-RField $A 'deletion_attribution') $script:MaxSmallList -Set $E['deletion_attribution'] -Unique
    $r.Phase1Contact = Get-RField $A 'phase1_contact_observed'; Assert-RBool $r.Phase1Contact
    $r.X1Basis = Get-RStringList (Get-RField $A 'x1_basis') $script:MaxSmallList -Set @('agent_execution', 'agent_stage_reached', 'persistence_install', 'persistence_load') -Unique
    $r.SuspBasis = Get-RStringList (Get-RField $A 'suspicious_basis') $script:MaxSmallList -Set $E['proposition'] -Unique

    # message: code from the catalog, input text must equal the catalog text (never written).
    $r.Message = Get-RField $A 'message_code'
    Assert-RMatch $r.Message $script:RxCode
    if (-not $Ctx.Texts['messages'].ContainsKey($r.Message)) { throw 'REPORT_FIELD_INVALID' }
    $mj = Get-RField $A 'message_ja'
    if (-not ($mj -is [string])) { throw 'REPORT_FIELD_INVALID' }
    if ($mj -cne $Ctx.Texts['messages'][$r.Message]) { throw 'REPORT_TEXT_MISMATCH' }

    foreach ($pair in @(@('display_notes', 'notes', 'Notes'), @('recommendations', 'recommendations', 'Recs'))) {
        $arr = Get-RArray (Get-RField $A $pair[0]) $script:MaxSmallList
        $l = New-Object 'System.Collections.Generic.List[string]'
        foreach ($o in $arr) {
            Assert-RKeys $o @('code', 'text_ja') @('code', 'text_ja')
            $c = Get-RField $o 'code'; Assert-RMatch $c $script:RxCode
            if (-not $Ctx.Texts[$pair[1]].ContainsKey($c)) { throw 'REPORT_FIELD_INVALID' }
            if ($l.Contains($c)) { throw 'REPORT_FIELD_INVALID' }
            $t = Get-RField $o 'text_ja'
            if (-not ($t -is [string])) { throw 'REPORT_FIELD_INVALID' }
            if ($t -cne $Ctx.Texts[$pair[1]][$c]) { throw 'REPORT_TEXT_MISMATCH' }
            $l.Add($c)
        }
        $r[$pair[2]] = $l.ToArray()
    }

    # propositions: exactly one entry per proposition, in enum order.
    $props = Get-RArray (Get-RField $A 'propositions') $script:MaxSmallList
    $order = $E['proposition_order']
    if ($props.Count -ne $order.Count) { throw 'REPORT_FIELD_INVALID' }
    $r.Props = [ordered]@{}
    for ($i = 0; $i -lt $props.Count; $i++) {
        $o = $props[$i]
        Assert-RKeys $o $script:PropositionKeys $script:PropositionKeys
        $p = Get-RField $o 'proposition'; Assert-REnum $p $E['proposition']
        if ($p -cne $order[$i]) { throw 'REPORT_FIELD_INVALID' }
        $ps = Get-RField $o 'proposition_status'; Assert-REnum $ps $E['proposition_status']
        $ds = Get-RField $o 'direct_status'; Assert-REnum $ds $E['proposition_status']
        $inf = Get-RField $o 'inferred'; Assert-RBool $inf
        $mg = Get-RField $o 'max_evidence_grade'; Assert-REnum $mg $E['evidence_grade'] -AllowNull
        $sup = Get-RStringList (Get-RField $o 'supporting_check_ids') $script:MaxIdList -Rx $script:RxCheckId -Unique
        foreach ($x in $sup) { Assert-RLedgerCheckId $Ctx $x }
        $imp = Get-RStringList (Get-RField $o 'implied_by') $script:MaxIdList -Rx $script:RxCheckId -Unique
        foreach ($x in $imp) { Assert-RLedgerCheckId $Ctx $x }
        $exd = Get-RStringList (Get-RField $o 'execution_details') $script:MaxSmallList -Set $E['execution_detail'] -Unique
        $ped = Get-RStringList (Get-RField $o 'persistence_details') $script:MaxSmallList -Set $E['persistence_detail'] -Unique
        $r.Props[$p] = @{ Status = $ps; Direct = $ds; Inferred = $inf; MaxGrade = $mg; Supporting = $sup; Implied = $imp; Exec = $exd; Pers = $ped }
    }

    $pf = Get-RField $A 'phase_flags'
    $phaseKeys = @($script:PhaseMap.Keys)
    Assert-RKeys $pf $phaseKeys $phaseKeys
    $r.Phases = [ordered]@{}
    foreach ($k in $phaseKeys) { $v = Get-RField $pf $k; Assert-REnum $v $E['proposition_status']; $r.Phases[$k] = $v }

    $gaps = Get-RArray (Get-RField $A 'coverage_gaps') $script:MaxGaps
    $r.Gaps = New-Object 'System.Collections.Generic.List[object]'
    foreach ($o in $gaps) {
        Assert-RKeys $o $script:GapKeys $script:GapKeys
        $g = @{}
        $g.Code = Get-RField $o 'gap_code'; Assert-REnum $g.Code $Ctx.Codes['gap_codes']
        $g.Source = Get-RField $o 'source'; Assert-REnum $g.Source $Ctx.Codes['gap_sources']
        $g.Status = Get-RField $o 'coverage_status'; Assert-REnum $g.Status $E['coverage_status'] -AllowNull
        $g.ReasonCode = Get-RField $o 'coverage_reason'; Assert-REnum $g.ReasonCode $E['coverage_reason'] -AllowNull
        $g.Window = Get-RField $o 'coverage_window'; Assert-REnum $g.Window $E['coverage_window'] -AllowNull
        $g.Fatal = Get-RField $o 'fatal'; Assert-RBool $g.Fatal
        $r.Gaps.Add($g)
    }

    $notes = Get-RArray (Get-RField $A 'engine_notes') $script:MaxEngineNotes
    $r.EngineNotes = New-Object 'System.Collections.Generic.List[object]'
    foreach ($o in $notes) {
        Assert-RKeys $o @('note_code', 'check_id', 'finding_code') @('note_code', 'check_id', 'finding_code')
        $n = @{}
        $n.Code = Get-RField $o 'note_code'; Assert-REnum $n.Code $Ctx.Codes['engine_note_codes']
        $n.Check = Get-RField $o 'check_id'; Assert-RLedgerCheckId $Ctx $n.Check -AllowNull
        $n.Finding = Get-RField $o 'finding_code'; Assert-RMatch $n.Finding $script:RxCode -AllowNull
        if (($null -ne $n.Finding) -and -not $Ctx.LedgerCodes.ContainsKey($n.Finding)) { throw 'REPORT_FIELD_INVALID' }
        $r.EngineNotes.Add($n)
    }

    $fs = Get-RArray (Get-RField $A 'findings') $script:MaxFindings
    $r.Findings = New-Object 'System.Collections.Generic.List[object]'
    foreach ($o in $fs) {
        Assert-RKeys $o $script:FindingKeys $script:FindingKeys
        $f = @{}
        $f.Check = Get-RField $o 'check_id'; Assert-RMatch $f.Check $script:RxCheckId
        $f.Code = Get-RField $o 'finding_code'; Assert-RMatch $f.Code $script:RxCode
        $f.Prop = Get-RField $o 'proposition'; Assert-REnum $f.Prop $E['proposition']
        if (-not $Ctx.LedgerCodes.ContainsKey($f.Code)) { throw 'REPORT_FIELD_INVALID' }
        $le = $Ctx.LedgerCodes[$f.Code]
        if (($le[0] -cne $f.Check) -or ($le[1] -cne $f.Prop)) { throw 'REPORT_FIELD_INVALID' }
        $f.Status = Get-RField $o 'finding_status'; Assert-REnum $f.Status $E['finding_status']
        $f.Cov = Get-RField $o 'coverage_status'; Assert-REnum $f.Cov $E['coverage_status']
        $f.CovReason = Get-RField $o 'coverage_reason'; Assert-REnum $f.CovReason $E['coverage_reason']
        $f.Window = Get-RField $o 'coverage_window'; Assert-REnum $f.Window $E['coverage_window']
        $f.Grade = Get-RField $o 'evidence_grade'; Assert-REnum $f.Grade $E['evidence_grade'] -AllowNull
        $f.PStatus = Get-RField $o 'proposition_status'; Assert-REnum $f.PStatus $E['proposition_status']
        $f.InGrade = Get-RField $o 'input_evidence_grade'; Assert-REnum $f.InGrade $E['evidence_grade'] -AllowNull
        $f.InPStatus = Get-RField $o 'input_proposition_status'; Assert-REnum $f.InPStatus $E['proposition_status']
        $f.Integrity = Get-RField $o 'evidence_integrity'; Assert-REnum $f.Integrity @($script:EvidenceIntegrityLabel.Keys) -AllowNull
        $f.Exec = Get-RField $o 'execution_detail'; Assert-REnum $f.Exec $E['execution_detail']
        $f.Pers = Get-RField $o 'persistence_detail'; Assert-REnum $f.Pers $E['persistence_detail']
        $f.Implied = Get-RStringList (Get-RField $o 'implied_by') $script:MaxIdList -Rx $script:RxCheckId -Unique
        foreach ($x in $f.Implied) { Assert-RLedgerCheckId $Ctx $x }
        $f.Kind = Get-RField $o 'source_kind'; Assert-REnum $f.Kind $E['source_kind']
        $f.Alias = Get-RField $o 'source_id'; Assert-RMatch $f.Alias $script:RxAlias -AllowNull
        $f.Time = Get-RField $o 'observed_time_utc'; Assert-RUtc $f.Time -AllowNull
        $f.TimeBasis = Get-RField $o 'time_basis'; Assert-REnum $f.TimeBasis $E['time_basis']
        $r.Findings.Add($f)
    }

    $r.Accepted = Get-RField $A 'findings_accepted_count'; Assert-RCount $r.Accepted
    $r.BaselineIgnored = Get-RField $A 'baseline_ignored_count'; Assert-RCount $r.BaselineIgnored
    $r.Interpretable = Get-RField $A 'input_interpretable'; Assert-RBool $r.Interpretable
    $r.RejectedCount = Get-RField $A 'input_rejected_count'; Assert-RCount $r.RejectedCount
    $r.RejectionCodes = Get-RStringList (Get-RField $A 'input_rejection_codes') $script:MaxSmallList -Set $Ctx.Codes['rejection_codes'] -Unique
    $rej = Get-RArray (Get-RField $A 'input_rejections') $script:MaxRejections
    $rejCodes = New-Object 'System.Collections.Generic.List[string]'
    foreach ($o in $rej) {
        Assert-RKeys $o @('finding_index', 'code') @('finding_index', 'code')
        $fi = Get-RField $o 'finding_index'
        if ($null -ne $fi) { Assert-RCount $fi }
        $c = Get-RField $o 'code'; Assert-REnum $c $Ctx.Codes['rejection_codes']
        if (-not $rejCodes.Contains($c)) { $rejCodes.Add($c) }
    }

    # ---- consistency between existing decision fields (no recomputation from findings)
    $bad = 'REPORT_DECISION_INCONSISTENT'
    if ($r.Level -ceq 'X3') { throw 'REPORT_X3_NOT_SUPPORTED' }
    $rowKey = '{0}|{1}|{2}' -f $r.Level, $r.Reason, $r.Rule
    if (-not $script:DecisionRows.ContainsKey($rowKey)) { throw $bad }
    if (-not ($script:DecisionRows[$rowKey] -ccontains $r.Message)) { throw $bad }
    if ($r.CoverageWarning -ne ($r.Gaps.Count -gt 0)) { throw $bad }
    if ($r.Accepted -ne $r.Findings.Count) { throw $bad }
    if ($r.RejectedCount -ne $rej.Count) { throw $bad }
    if (-not (Test-RSameSet $r.RejectionCodes $rejCodes.ToArray())) { throw $bad }
    if (($r.Level -ceq 'X1') -and ($r.X1Basis.Count -eq 0)) { throw $bad }
    if (($r.Reason -ceq 'suspicious_unresolved') -and ($r.SuspBasis.Count -eq 0)) { throw $bad }
    if (-not $r.Interpretable) {
        if (($r.Level -cne 'XU') -or ($r.Reason -cne 'coverage_insufficient') -or ($r.Findings.Count -ne 0) -or ($r.RejectedCount -eq 0)) { throw $bad }
    }
    if (($null -eq $r.InputSchema) -and $r.Interpretable) { throw $bad }
    return $r
}

# ---------------------------------------------------------------- parser report 0.1 validation (supplementary)
function Read-RParser {
    param($P, $Ctx)
    $inv = 'REPORT_PARSER_REPORT_INVALID'
    if (-not (Test-RObj $P)) { throw $inv }
    $sv = Get-RField $P 'schema_version'
    if (-not (($sv -is [string]) -and ($sv -ceq $script:ParserReportSchema))) { throw 'REPORT_PARSER_REPORT_UNSUPPORTED' }
    Assert-RKeys $P $script:ParserTopRequired @() $inv $inv $inv -IgnoreUnknown
    $r = @{}
    $r.Version = Get-RField $P 'parser_version'; Assert-RMatch $r.Version $script:RxParserVersion -AllowNull -Err $inv
    $r.CollectorVersion = Get-RField $P 'collector_version_status'; Assert-REnum $r.CollectorVersion @($script:ParserCollectorVersionLabel.Keys) -Err $inv
    $r.TargetScope = Get-RField $P 'target_scope_status'; Assert-REnum $r.TargetScope $Ctx.Enums['target_scope_status'] -Err $inv

    $ig = Get-RField $P 'integrity'
    Assert-RKeys $ig $script:ParserIntegrityRequired @() $inv $inv $inv -IgnoreUnknown
    $r.RootHash = Get-RField $ig 'root_hash_status'; Assert-REnum $r.RootHash @($script:ParserRootHashLabel.Keys) -Err $inv
    $r.ExtIndex = Get-RField $ig 'external_index_comparison'; Assert-REnum $r.ExtIndex @($script:ParserExternalHashLabel.Keys) -AllowNull -Err $inv
    $r.ExtSummary = Get-RField $ig 'external_summary_comparison'; Assert-REnum $r.ExtSummary @($script:ParserExternalHashLabel.Keys) -AllowNull -Err $inv
    $r.IndexSyntax = Get-RField $ig 'index_syntax'; Assert-REnum $r.IndexSyntax @($script:ParserIndexSyntaxLabel.Keys) -Err $inv
    $r.IndexContent = Get-RField $ig 'index_content'; Assert-REnum $r.IndexContent @($script:ParserIndexContentLabel.Keys) -Err $inv
    $r.NegativeAllowed = Get-RField $ig 'negative_evidence_allowed'; Assert-RBool $r.NegativeAllowed -Err $inv

    $src = Get-RField $P 'sources'
    if (($null -eq $src) -or -not ($src -is [System.Array])) { throw $inv }
    if ($src.Count -gt $script:MaxParserSources) { throw 'REPORT_INPUT_TOO_LARGE' }
    $r.Sources = New-Object 'System.Collections.Generic.List[object]'
    foreach ($o in $src) {
        Assert-RKeys $o $script:ParserSourceKeys @() $inv $inv $inv -IgnoreUnknown
        $s = @{}
        $s.Source = Get-RField $o 'source'; Assert-REnum $s.Source @($script:ParserSourceLabel.Keys) -Err $inv
        $s.Alias = Get-RField $o 'source_id'; Assert-RMatch $s.Alias $script:RxAlias -AllowNull -Err $inv
        $s.Variant = Get-RField $o 'variant'; Assert-REnum $s.Variant $script:ParserVariants -AllowNull -Err $inv
        $s.CollStatus = Get-RField $o 'collection_status'; Assert-REnum $s.CollStatus $Ctx.Enums['coverage_status'] -Err $inv
        $s.CollReason = Get-RField $o 'collection_reason'; Assert-REnum $s.CollReason $Ctx.Enums['coverage_reason'] -Err $inv
        $s.Analysis = Get-RField $o 'analysis'; Assert-REnum $s.Analysis @($script:ParserAnalysisLabel.Keys) -Err $inv
        $s.CovStatus = Get-RField $o 'coverage_status'; Assert-REnum $s.CovStatus $Ctx.Enums['coverage_status'] -Err $inv
        $s.CovReason = Get-RField $o 'coverage_reason'; Assert-REnum $s.CovReason $Ctx.Enums['coverage_reason'] -Err $inv
        $r.Sources.Add($s)
    }

    $chk = Get-RField $P 'checks'
    if (($null -eq $chk) -or -not ($chk -is [System.Array])) { throw $inv }
    if ($chk.Count -gt $script:MaxParserChecks) { throw 'REPORT_INPUT_TOO_LARGE' }
    $r.Checks = New-Object 'System.Collections.Generic.List[object]'
    foreach ($o in $chk) {
        Assert-RKeys $o @('finding_code', 'check_id', 'state') @() $inv $inv $inv -IgnoreUnknown
        $c = @{}
        $c.Code = Get-RField $o 'finding_code'; Assert-RMatch $c.Code $script:RxCode -Err $inv
        $c.Check = Get-RField $o 'check_id'; Assert-RMatch $c.Check $script:RxCheckId -Err $inv
        if (-not $Ctx.LedgerCodes.ContainsKey($c.Code)) { throw $inv }
        if ($Ctx.LedgerCodes[$c.Code][0] -cne $c.Check) { throw $inv }
        $c.State = Get-RField $o 'state'; Assert-REnum $c.State @($script:ParserCheckStateLabel.Keys) -Err $inv
        $r.Checks.Add($c)
    }
    # R1: optional supplementary sections (absent = not provided; present = used and strictly validated).
    # R1-R03 (owner-approved): a section that fails its OWN validation (REPORT_PARSER_REPORT_INVALID) or its OWN row limit
    # (REPORT_INPUT_TOO_LARGE) is dropped and recorded by fixed name only; the report states that it could not be used.
    # Any other error (internal error, required field, schema) still refuses the whole report.
    $top = Get-RKeys $P
    $r.K2F = $null; $r.Chromium = $null; $r.Ts = $null; $r.Variant = $null; $r.Preservation = $null
    $r.Failed = New-Object 'System.Collections.Generic.List[string]'
    if ($top -ccontains 'k2f_residual') {
        try { $r.K2F = Read-RParserK2F (Get-RField $P 'k2f_residual') $Ctx }
        catch { if (Test-ROptionalFailure $_) { $r.K2F = $null; $r.Failed.Add('k2f_residual') } else { throw } }
    }
    if ($top -ccontains 'chromium_analysis') {
        try { $r.Chromium = Read-RParserChromium (Get-RField $P 'chromium_analysis') $Ctx }
        catch { if (Test-ROptionalFailure $_) { $r.Chromium = $null; $r.Failed.Add('chromium_analysis') } else { throw } }
    }
    if ($top -ccontains 'transport_security_analysis') {
        try { $r.Ts = Read-RParserTs (Get-RField $P 'transport_security_analysis') }
        catch { if (Test-ROptionalFailure $_) { $r.Ts = $null; $r.Failed.Add('transport_security_analysis') } else { throw } }
    }
    if ($top -ccontains 'preservation_state') {
        try { $r.Preservation = Read-RParserPreservation (Get-RField $P 'preservation_state') $Ctx }
        catch { if (Test-ROptionalFailure $_) { $r.Preservation = $null; $r.Failed.Add('preservation_state') } else { throw } }
    }
    if ($top -ccontains 'variant_observation') {
        try { $r.Variant = Read-RParserVariant (Get-RField $P 'variant_observation') }
        catch { if (Test-ROptionalFailure $_) { $r.Variant = $null; $r.Failed.Add('variant_observation') } else { throw } }
    }
    return $r
}

function Test-ROptionalFailure {
    <# R1-R03: true only for the two fixed codes an optional section reader throws for its own input; the exception text
       is compared, never kept or written. Everything else (internal errors included) is rethrown by the caller. #>
    param($ErrorRecord)
    $m = [string]$ErrorRecord.Exception.Message
    return (@('REPORT_PARSER_REPORT_INVALID', 'REPORT_INPUT_TOO_LARGE') -ccontains $m)
}

# ---------------------------------------------------------------- R1 supplementary sections (validation)
function Get-RPArray {
    param($V, [int]$Max = $script:MaxR1Rows)
    $inv = 'REPORT_PARSER_REPORT_INVALID'
    if (($null -eq $V) -or -not ($V -is [System.Array])) { throw $inv }
    if ($V.Count -gt $Max) { throw 'REPORT_INPUT_TOO_LARGE' }
    return , $V
}

function Get-RPCount { param($V) Assert-RCount $V 0 $script:MaxR1Count 'REPORT_PARSER_REPORT_INVALID'; return [long]$V }

function Get-RPCountMap {
    # object with (at least) the given count keys -> hashtable of [long]; other keys are ignored
    param($O, [string[]]$Keys)
    $inv = 'REPORT_PARSER_REPORT_INVALID'
    Assert-RKeys $O $Keys @() $inv $inv $inv -IgnoreUnknown
    $h = @{}
    foreach ($k in $Keys) { $h[$k] = Get-RPCount (Get-RField $O $k) }
    return $h
}

function Get-RPStrings {
    param($V, [string[]]$Set, [int]$Max = $script:MaxSmallList)
    $inv = 'REPORT_PARSER_REPORT_INVALID'
    $a = Get-RPArray $V $Max
    $l = New-Object 'System.Collections.Generic.List[string]'
    foreach ($x in $a) { Assert-REnum $x $Set -Err $inv; if ($l.Contains($x)) { throw $inv }; $l.Add($x) }
    return , $l.ToArray()
}

function Read-RPHint {
    param($V, $Ctx)
    $inv = 'REPORT_PARSER_REPORT_INVALID'
    if ($null -eq $V) { return $null }
    Assert-RKeys $V @('coverage_status', 'coverage_reason') @() $inv $inv $inv -IgnoreUnknown
    $s = Get-RField $V 'coverage_status'; Assert-REnum $s $Ctx.Enums['coverage_status'] -Err $inv
    $c = Get-RField $V 'coverage_reason'; Assert-REnum $c $Ctx.Enums['coverage_reason'] -Err $inv
    return @{ Status = $s; Reason = $c }
}

function Read-RParserK2F {
    param($K, $Ctx)
    $inv = 'REPORT_PARSER_REPORT_INVALID'
    Assert-RKeys $K @('mode', 'status', 'error_code', 'e3_enabled', 'load_evaluated', 'current_state_evaluated', 'coverage_warning', 'propositions', 'findings', 'evidence_groups', 'overlaps_assess_p3_02') @() $inv $inv $inv -IgnoreUnknown
    if ((Get-RField $K 'mode') -cne 'shadow_not_used_in_assess_input') { throw $inv }
    # not approved: E3 output, DLL load and current state evaluation
    foreach ($n in @('e3_enabled', 'load_evaluated', 'current_state_evaluated')) { $v = Get-RField $K $n; Assert-RBool $v $inv; if ($v) { throw $inv } }
    $r = @{}
    $r.Status = Get-RField $K 'status'; Assert-REnum $r.Status @('analysed', 'observation_unavailable', 'result_error') -Err $inv
    $r.Findings = New-Object 'System.Collections.Generic.List[object]'
    $r.Groups = New-Object 'System.Collections.Generic.List[object]'
    $fs = Get-RPArray (Get-RField $K 'findings')
    $gs = Get-RPArray (Get-RField $K 'evidence_groups')
    if ($r.Status -cne 'analysed') {
        $ec = Get-RField $K 'error_code'; Assert-RMatch $ec $script:RxR1K2FError -Err $inv
        $r.NotRun = ($ec -ceq 'K2F_OBSERVATION_NOT_RUN')
        if (($fs.Count -ne 0) -or ($gs.Count -ne 0)) { throw $inv }
        return $r
    }
    if ($null -ne (Get-RField $K 'error_code')) { throw $inv }
    $r.CoverageWarning = Get-RField $K 'coverage_warning'; Assert-RBool $r.CoverageWarning $inv
    $r.Overlap = Get-RField $K 'overlaps_assess_p3_02'; Assert-RBool $r.Overlap $inv
    $pr = Get-RField $K 'propositions'
    Assert-RKeys $pr @('persistence_install', 'cleanup', 'persistence_load') @() $inv $inv $inv -IgnoreUnknown
    $r.Props = [ordered]@{}
    foreach ($p in @('persistence_install', 'cleanup', 'persistence_load')) {
        $o = Get-RField $pr $p
        Assert-RKeys $o @('proposition_status', 'max_grade', 'evaluated') @() $inv $inv $inv -IgnoreUnknown
        $st = Get-RField $o 'proposition_status'; Assert-REnum $st $Ctx.Enums['proposition_status'] -Err $inv
        $mg = Get-RField $o 'max_grade'; Assert-REnum $mg @('E1', 'E2') -AllowNull -Err $inv
        $ev = Get-RField $o 'evaluated'; Assert-RBool $ev $inv
        if ($p -ceq 'persistence_load') { if ($ev -or ($st -cne 'unknown') -or ($null -ne $mg)) { throw $inv } }
        elseif (-not $ev) { throw $inv }
        $r.Props[$p] = $st
    }
    $groupIds = New-Object 'System.Collections.Generic.List[string]'
    foreach ($o in $gs) {
        Assert-RKeys $o @('group_id', 'source_id', 'scope', 'members', 'correlation', 'copies_unverified', 'max_grade', 'e3_candidate', 'detected_propositions', 'e3_blockers') @() $inv $inv $inv -IgnoreUnknown
        $g = @{}
        $id = Get-RField $o 'group_id'; Assert-RMatch $id $script:RxR1Group -Err $inv
        if ($groupIds.Contains($id)) { throw $inv }
        $groupIds.Add($id)
        $g.Id = $id
        $g.Sid = Get-RField $o 'source_id'; Assert-RMatch $g.Sid $script:RxR1Sid -AllowNull -Err $inv
        $g.Scope = Get-RField $o 'scope'; Assert-REnum $g.Scope @($script:K2FScopeLabel.Keys) -Err $inv
        $g.Members = Get-RPStrings (Get-RField $o 'members') $script:K2FMembers
        if ($g.Members.Count -eq 0) { throw $inv }
        $g.Corr = Get-RField $o 'correlation'; Assert-REnum $g.Corr @($script:K2FCorrelationFact.Keys) -Err $inv
        $g.Unverified = Get-RPCount (Get-RField $o 'copies_unverified')
        $g.MaxGrade = Get-RField $o 'max_grade'; Assert-REnum $g.MaxGrade @('E1', 'E2') -AllowNull -Err $inv
        $g.E3 = Get-RField $o 'e3_candidate'; Assert-RBool $g.E3 $inv
        $g.Blockers = Get-RPStrings (Get-RField $o 'e3_blockers') @($script:K2FBlockerLabel.Keys)
        # a group built only from copies that could not be verified has no detected finding: never shown as a fact
        $g.Detected = Get-RPStrings (Get-RField $o 'detected_propositions') $Ctx.Enums['proposition']
        if ($g.E3 -and ($g.Detected.Count -eq 0)) { throw $inv }
        # a verified same-path correlation is exactly an E3 candidate group (K2F module rule)
        if (($g.Corr -ceq 'com_dll_same_path_verified') -ne $g.E3) { throw $inv }
        $r.Groups.Add($g)
    }
    foreach ($o in $fs) {
        Assert-RKeys $o @('check_id', 'finding_code', 'proposition', 'finding_status', 'coverage_status', 'coverage_reason', 'evidence_grade', 'proposition_status', 'source_id', 'evidence_integrity', 'evidence_group', 'e3_evaluation', 'e3_blockers') @() $inv $inv $inv -IgnoreUnknown
        $f = @{}
        $f.Code = Get-RField $o 'finding_code'; Assert-REnum $f.Code @($script:K2FCodeLabel.Keys) -Err $inv
        $f.Check = Get-RField $o 'check_id'; Assert-RMatch $f.Check $script:RxCheckId -Err $inv
        $f.Prop = Get-RField $o 'proposition'; Assert-REnum $f.Prop $Ctx.Enums['proposition'] -Err $inv
        if (-not $Ctx.LedgerCodes.ContainsKey($f.Code)) { throw $inv }
        $le = $Ctx.LedgerCodes[$f.Code]
        if (($le[0] -cne $f.Check) -or ($le[1] -cne $f.Prop)) { throw $inv }
        $f.Status = Get-RField $o 'finding_status'; Assert-REnum $f.Status $Ctx.Enums['finding_status'] -Err $inv
        $f.Cov = Get-RField $o 'coverage_status'; Assert-REnum $f.Cov $Ctx.Enums['coverage_status'] -Err $inv
        $f.CovReason = Get-RField $o 'coverage_reason'; Assert-REnum $f.CovReason $Ctx.Enums['coverage_reason'] -Err $inv
        $f.Grade = Get-RField $o 'evidence_grade'; Assert-REnum $f.Grade @('E1', 'E2') -AllowNull -Err $inv
        $f.PStatus = Get-RField $o 'proposition_status'; Assert-REnum $f.PStatus $Ctx.Enums['proposition_status'] -Err $inv
        $f.Sid = Get-RField $o 'source_id'; Assert-RMatch $f.Sid $script:RxR1Sid -AllowNull -Err $inv
        $f.Integrity = Get-RField $o 'evidence_integrity'; Assert-REnum $f.Integrity @($script:EvidenceIntegrityLabel.Keys) -Err $inv
        $f.Group = Get-RField $o 'evidence_group'; Assert-RMatch $f.Group $script:RxR1Group -AllowNull -Err $inv
        if (($null -ne $f.Group) -and -not $groupIds.Contains($f.Group)) { throw $inv }
        $f.E3 = Get-RField $o 'e3_evaluation'; Assert-REnum $f.E3 @($script:K2FE3Label.Keys) -Err $inv
        $f.Blockers = Get-RPStrings (Get-RField $o 'e3_blockers') @($script:K2FBlockerLabel.Keys)
        # a non-detected finding carries no grade; a detected one carries one (no silent upgrade / downgrade)
        if (($f.Status -ceq 'detected') -ne ($null -ne $f.Grade)) { throw $inv }
        # R1-R02: E3 evaluation only on a detected COM registration finding; a candidate has no blocker, a blocked one has
        if ($f.E3 -cne 'not_applicable') {
            if (($f.Code -cne 'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL') -or ($f.Status -cne 'detected') -or ($null -eq $f.Group)) { throw $inv }
            if (($f.E3 -ceq 'candidate') -and ($f.Blockers.Count -ne 0)) { throw $inv }
            if (($f.E3 -ceq 'blocked') -and ($f.Blockers.Count -eq 0)) { throw $inv }
        }
        $r.Findings.Add($f)
    }
    foreach ($g in $r.Groups) { Assert-RK2FGroup $g $r.Findings }
    return $r
}

function Get-RK2FCorrelation {
    <# R1-R02: the correlation token the K2F module derives from the members (same order of rules); $E3 = group candidate #>
    param([string[]]$M, [bool]$E3)
    $dll = ($M -ccontains 'peh_dll') -or ($M -ccontains 'legacy_dll')
    if (($M -ccontains 'com_registration') -and $dll) { if ($E3) { return 'com_dll_same_path_verified' } else { return 'com_dll_same_path_blocked' } }
    if ($M -ccontains 'com_registration') { return 'com_only' }
    if (($M -ccontains 'com_default_empty') -and ($M.Count -gt 1)) { return 'empty_com_with_remnants' }
    if ($M -ccontains 'com_default_empty') { return 'empty_com_only' }
    if ($M -ccontains 'peh_dll') { return 'dll_without_com_link' }
    return 'remnants_only'
}

function Assert-RK2FGroup {
    <#
      R1-R02: a candidate group is shown as a fact only when it agrees with its findings (K2F module rules re-checked, no
      new rule): correlation = f(members, E3); detected_propositions = the propositions of the detected findings of the
      group; an anonymous group account matches the accounts of its findings; an E3 candidate group has exactly the
      candidate COM finding and the detected PEH DLL finding, no blocker; a same-path blocked group has a blocked COM
      finding. Any contradiction refuses the section (REPORT_PARSER_REPORT_INVALID).
    #>
    param($G, $Findings)
    $inv = 'REPORT_PARSER_REPORT_INVALID'
    if ((Get-RK2FCorrelation $G.Members $G.E3) -cne $G.Corr) { throw $inv }
    $props = New-Object 'System.Collections.Generic.List[string]'
    $cand = 0; $blocked = 0; $peh = 0; $blk = New-Object 'System.Collections.Generic.List[string]'
    foreach ($f in $Findings) {
        if ($f.Group -cne $G.Id) { continue }
        if (($null -ne $G.Sid) -and ($null -ne $f.Sid) -and ($f.Sid -cne $G.Sid)) { throw $inv }
        foreach ($b in $f.Blockers) { if (-not $blk.Contains($b)) { $blk.Add($b) } }
        if ($f.Status -cne 'detected') { continue }
        if (-not $props.Contains($f.Prop)) { $props.Add($f.Prop) }
        if ($f.E3 -ceq 'candidate') { $cand++ } elseif ($f.E3 -ceq 'blocked') { $blocked++ }
        if ($f.Code -ceq 'PEH_64HEX_DLL_PRESENT') { $peh++ }
    }
    if (-not (Test-RSameSet $props.ToArray() $G.Detected)) { throw $inv }
    if (-not (Test-RSameSet $blk.ToArray() $G.Blockers)) { throw $inv }
    if ($G.E3) { if (($cand -ne 1) -or ($peh -lt 1) -or ($G.Blockers.Count -ne 0) -or -not ($G.Members -ccontains 'peh_dll')) { throw $inv } }
    elseif ($cand -ne 0) { throw $inv }
    if (($G.Corr -ceq 'com_dll_same_path_blocked') -and ($blocked -lt 1)) { throw $inv }
}

function Read-RParserChromium {
    param($C, $Ctx)
    $inv = 'REPORT_PARSER_REPORT_INVALID'
    Assert-RKeys $C @('mode', 'e3_integration', 'total_limit_reached', 'code_cache', 'leveldb') @() $inv $inv $inv -IgnoreUnknown
    if ((Get-RField $C 'mode') -cne 'shadow_not_used_in_assess_input') { throw $inv }
    if ((Get-RField $C 'e3_integration') -cne 'held_real_format_unverified') { throw $inv }
    $r = @{}
    $r.TotalLimit = Get-RField $C 'total_limit_reached'; Assert-RBool $r.TotalLimit $inv
    foreach ($store in @('code_cache', 'leveldb')) {
        $rows = New-Object 'System.Collections.Generic.List[object]'
        foreach ($o in (Get-RPArray (Get-RField $C $store))) {
            $req = @('source_id', 'variant', 'files', 'read_status', 'file_status', 'analysis_hint')
            if ($store -ceq 'code_cache') { $req += @('known_name', 'key_verified_candidates', 'name_key_inconsistent') }
            else { $req += @('raw_string_files', 'key_valid_origin_unverified_files', 'key_valid_e3_candidate_files') }
            Assert-RKeys $o $req @() $inv $inv $inv -IgnoreUnknown
            $w = @{}
            $w.Sid = Get-RField $o 'source_id'; Assert-RMatch $w.Sid $script:RxR1Sid -AllowNull -Err $inv
            $w.Variant = Get-RField $o 'variant'; Assert-REnum $w.Variant $script:ParserVariants -Err $inv
            $w.Files = Get-RPCount (Get-RField $o 'files')
            $rs = Get-RPCountMap (Get-RField $o 'read_status') $script:CcReadKeys
            $fsKeys = $script:LdbFileKeys; if ($store -ceq 'code_cache') { $fsKeys = $script:CcFileKeys }
            $fsm = Get-RPCountMap (Get-RField $o 'file_status') $fsKeys
            $w.Hint = Read-RPHint (Get-RField $o 'analysis_hint') $Ctx
            # consistency: target files = files - other names; parsed <= read <= target
            $w.Target = $w.Files - $rs['not_target_name']
            $read = $rs['analysed']; $fsum = [long]0; foreach ($k in $fsKeys) { $fsum += $fsm[$k] }
            if (($w.Target -lt 0) -or ($read -gt $w.Target) -or ($fsum -gt $read)) { throw $inv }
            $w.Parsed = $fsm['analysed']
            if ($store -ceq 'code_cache') {
                $w.Failed = $w.Target - $w.Parsed
                $w.Known = Get-RPCount (Get-RField $o 'known_name'); $w.Key = Get-RPCount (Get-RField $o 'key_verified_candidates'); $w.Inconsistent = Get-RPCount (Get-RField $o 'name_key_inconsistent')
                # NAME_KEY_INCONSISTENT = a known internal key whose file name does not correspond (the name need not be known)
                if (($w.Known -gt $read) -or ($w.Key -gt $w.Known) -or ($w.Inconsistent -gt $w.Parsed) -or (($w.Key + $w.Inconsistent) -gt $w.Parsed)) { throw $inv }
            }
            else {
                $w.RawOnly = $fsm['raw_only']; $w.Limit = $fsm['limit']
                $w.Failed = $w.Target - $w.Parsed - $w.RawOnly
                $w.Raw = Get-RPCount (Get-RField $o 'raw_string_files'); $w.Origin = Get-RPCount (Get-RField $o 'key_valid_origin_unverified_files'); $w.E3 = Get-RPCount (Get-RField $o 'key_valid_e3_candidate_files')
                if (($w.Raw -gt $read) -or (($w.Origin + $w.E3) -gt $read)) { throw $inv }
            }
            $rows.Add($w)
        }
        $r[$store] = $rows
    }
    return $r
}

function Read-RParserTs {
    param($T)
    $inv = 'REPORT_PARSER_REPORT_INVALID'
    Assert-RKeys $T @('mode', 'status', 'e3_enabled', 'rows') @() $inv $inv $inv -IgnoreUnknown
    if ((Get-RField $T 'mode') -cne 'shadow_not_used_in_assess_input') { throw $inv }
    $e3 = Get-RField $T 'e3_enabled'; Assert-RBool $e3 $inv; if ($e3) { throw $inv }
    $r = @{}
    $r.Status = Get-RField $T 'status'; Assert-REnum $r.Status @('built', 'report_error') -Err $inv
    $r.Rows = New-Object 'System.Collections.Generic.List[object]'
    $rows = Get-RPArray (Get-RField $T 'rows')
    if (($r.Status -ceq 'report_error') -and ($rows.Count -ne 0)) { throw $inv }
    foreach ($o in $rows) {
        Assert-RKeys $o @('source_id', 'variant', 'evidence_state', 'ioc_summary') @() $inv $inv $inv -IgnoreUnknown
        $w = @{}
        $w.Sid = Get-RField $o 'source_id'; Assert-RMatch $w.Sid $script:RxR1Sid -AllowNull -Err $inv
        $w.Variant = Get-RField $o 'variant'; Assert-REnum $w.Variant $script:ParserVariants -Err $inv
        $w.State = Get-RField $o 'evidence_state'; Assert-REnum $w.State @($script:TsEvidenceLabel.Keys) -Err $inv
        $w.Ioc = Get-RField $o 'ioc_summary'; Assert-REnum $w.Ioc @($script:TsIocLabel.Keys) -Err $inv
        $r.Rows.Add($w)
    }
    return $r
}

function Read-RParserVariant {
    param($V)
    $inv = 'REPORT_PARSER_REPORT_INVALID'
    Assert-RKeys $V @('mode', 'rows') @() $inv $inv $inv -IgnoreUnknown
    if ((Get-RField $V 'mode') -cne 'diagnostic_not_used_in_assess_input') { throw $inv }
    $r = @{ Rows = (New-Object 'System.Collections.Generic.List[object]') }
    foreach ($o in (Get-RPArray (Get-RField $V 'rows'))) {
        Assert-RKeys $o @('source_id', 'variant', 'observed_state', 'collection_quality') @() $inv $inv $inv -IgnoreUnknown
        $w = @{}
        $w.Sid = Get-RField $o 'source_id'; Assert-RMatch $w.Sid $script:RxR1Sid -AllowNull -Err $inv
        $w.Variant = Get-RField $o 'variant'; Assert-REnum $w.Variant $script:ParserVariants -Err $inv
        $w.State = Get-RField $o 'observed_state'; Assert-REnum $w.State @($script:VariantStateLabel.Keys) -Err $inv
        $w.Quality = Get-RField $o 'collection_quality'; Assert-REnum $w.Quality @($script:VariantQualityLabel.Keys) -Err $inv
        $r.Rows.Add($w)
    }
    return $r
}

# ---------------------------------------------------------------- Markdown helpers
function Format-RC { param([string]$S) return ('`' + $S + '`') }
function Get-RL { param([string]$Table, [string]$V) return $script:Label[$Table][$V] }
function Format-RGrade { param($G) if ($null -eq $G) { return 'なし' } return $G }
function Format-RList { param([string[]]$Items) if (@($Items).Count -eq 0) { return 'なし' } return (@($Items) -join '、') }
function Format-RCodes { param([string[]]$Items) if (@($Items).Count -eq 0) { return 'なし' } return (@($Items | ForEach-Object { Format-RC $_ }) -join ' ') }

function Add-RNoteText {
    param($Out, $R, $Ctx, [string[]]$Codes)
    foreach ($c in $Codes) { if ($R.Notes -ccontains $c) { $Out.Add('- ' + $Ctx.Texts['notes'][$c]) } }
}

# ---------------------------------------------------------------- R1 supplementary sections (display only)
function Format-RSid { param($S) if ($null -eq $S) { return $script:R1Text['account_unknown'] } return (Format-RC $S) }
function Format-RN { param([string]$Key, $N) return ($script:R1Text[$Key] -f [string]$N) }
function Format-RCov {
    param([string]$Status, [string]$Reason)
    $t = Get-RL 'coverage_status' $Status
    if ($Reason -cne 'none') { $t += '（' + (Get-RL 'coverage_reason' $Reason) + '）' }
    return $t
}
function Add-RBlock {
    # one of the three fixed blocks (facts / inference / unknown); an empty block says 'なし'
    param($Out, [string]$Head, $Lines)
    $Out.Add($script:R1Text[$Head]); $Out.Add('')
    if ($Lines.Count -eq 0) { $Out.Add($script:R1Text['none']) } else { foreach ($l in $Lines) { $Out.Add($l) } }
    $Out.Add('')
}

function Add-RChromiumStore {
    param($Out, $Rows, [string]$Store, [bool]$TotalLimit)
    $facts = New-Object 'System.Collections.Generic.List[string]'
    $inf = New-Object 'System.Collections.Generic.List[string]'
    $unk = New-Object 'System.Collections.Generic.List[string]'
    $parsed = [long]0; $failed = [long]0; $incomplete = $false
    foreach ($w in $Rows) {
        $parsed += $w.Parsed; $failed += $w.Failed
        if (($w.Failed -gt 0) -or (($null -ne $w.Hint) -and ($w.Hint.Status -cne 'complete'))) { $incomplete = $true }
    }
    if ($Store -ceq 'code_cache') {
        $Out.Add($script:R1Text['cc_heading']); $Out.Add('')
        $known = [long]0; $key = [long]0; $inc = [long]0
        foreach ($w in $Rows) { $known += $w.Known; $key += $w.Key; $inc += $w.Inconsistent }
        if ($Rows.Count -gt 0) {
            $Out.Add('| 対象 | 種類 | ファイル数 | 解析の対象 | 解析できた | 解析できなかった | 既知の名前 | 内部キーも整合（候補） | 名前とキーが不整合 | 解析の状態 |')
            $Out.Add('|---|---|---|---|---|---|---|---|---|---|')
            foreach ($w in $Rows) {
                $h = $script:R1Text['no_hint']; if ($null -ne $w.Hint) { $h = Format-RCov $w.Hint.Status $w.Hint.Reason }
                $Out.Add('| ' + (Format-RSid $w.Sid) + ' | ' + (Format-RC $w.Variant) + ' | ' + $w.Files + ' | ' + $w.Target + ' | ' + $w.Parsed + ' | ' + $w.Failed + ' | ' + $w.Known + ' | ' + $w.Key + ' | ' + $w.Inconsistent + ' | ' + $h + ' |')
            }
            $Out.Add('')
        }
        if ($known -gt 0) { $facts.Add((Format-RN 'cc_known' $known)) }
        if ($key -gt 0) { $facts.Add((Format-RN 'cc_key' $key)) }
        if ($inc -gt 0) { $facts.Add((Format-RN 'cc_inconsistent' $inc)) }
        if (($known -eq 0) -and ($inc -eq 0)) { if ($parsed -gt 0) { $facts.Add($script:R1Text['cc_nothing']) } else { $facts.Add($script:R1Text['cc_no_files']) } }
        if ($key -gt 0) { $inf.Add($script:R1Text['cc_inf_key']) } elseif ($known -gt 0) { $inf.Add($script:R1Text['cc_inf_name']) }
        $unk.Add($script:R1Text['cc_no_exec'])
        if ($inc -gt 0) { $unk.Add($script:R1Text['cc_inconsistent_unk']) }
        if ($known -gt 0) { $unk.Add($script:R1Text['cc_overlap']) }
    }
    else {
        $Out.Add($script:R1Text['ldb_heading']); $Out.Add('')
        $raw = [long]0; $org = [long]0; $e3 = [long]0
        foreach ($w in $Rows) { $raw += $w.Raw; $org += $w.Origin; $e3 += $w.E3 }
        if ($Rows.Count -gt 0) {
            $Out.Add('| 対象 | 種類 | ファイル数 | 解析の対象 | 構造まで解析 | 文字列検索のみ | 解析できなかった | 文字列の検出 | 有効なキー（オリジン未検証） | 有効なキー（候補） | 解析の状態 |')
            $Out.Add('|---|---|---|---|---|---|---|---|---|---|---|')
            foreach ($w in $Rows) {
                $h = $script:R1Text['no_hint']; if ($null -ne $w.Hint) { $h = Format-RCov $w.Hint.Status $w.Hint.Reason }
                $Out.Add('| ' + (Format-RSid $w.Sid) + ' | ' + (Format-RC $w.Variant) + ' | ' + $w.Files + ' | ' + $w.Target + ' | ' + $w.Parsed + ' | ' + $w.RawOnly + ' | ' + $w.Failed + ' | ' + $w.Raw + ' | ' + $w.Origin + ' | ' + $w.E3 + ' | ' + $h + ' |')
                $parsed += $w.RawOnly
            }
            $Out.Add('')
        }
        if ($raw -gt 0) { $facts.Add((Format-RN 'ldb_raw' $raw)) }
        if ($org -gt 0) { $facts.Add((Format-RN 'ldb_origin' $org)) }
        if ($e3 -gt 0) { $facts.Add((Format-RN 'ldb_e3' $e3)) }
        if (($raw + $org + $e3) -eq 0) { if ($parsed -gt 0) { $facts.Add($script:R1Text['ldb_nothing']) } else { $facts.Add($script:R1Text['ldb_no_files']) } }
        if ($e3 -gt 0) { $inf.Add($script:R1Text['ldb_inf_e3']) } elseif (($raw + $org) -gt 0) { $inf.Add($script:R1Text['ldb_inf_weak']) }
        $unk.Add($script:R1Text['ldb_no_action'])
        $unk.Add($script:R1Text['ldb_no_fragment'])
    }
    if ($Rows.Count -eq 0) { $unk.Add($script:R1Text['store_no_rows']) }
    if ($incomplete) { $unk.Add($script:R1Text['store_incomplete']) }
    if ($TotalLimit) { $unk.Add($script:R1Text['store_total_limit']) }
    $unk.Add($script:R1Text['store_unverified'])
    Add-RBlock $Out 'facts' $facts
    Add-RBlock $Out 'inference' $inf
    Add-RBlock $Out 'unknown' $unk
}

function Add-RSupplementAnalysis {
    # 3.4: Code Cache / LevelDB / HSTS detail / launcher variants (only the sections the parser report carries)
    param($Out, $Par)
    $fl = $Par.Failed
    if (($null -eq $Par.Chromium) -and ($null -eq $Par.Ts) -and ($null -eq $Par.Variant) -and -not ($fl.Contains('chromium_analysis') -or $fl.Contains('transport_security_analysis') -or $fl.Contains('variant_observation'))) { return }
    $Out.Add($script:R1Begin)
    $Out.Add($script:R1Text['s34_heading']); $Out.Add('')
    $Out.Add($script:R1Text['banner']); $Out.Add('')
    $Out.Add($script:R1Text['strength']); $Out.Add('')
    if ($null -ne $Par.Chromium) {
        Add-RChromiumStore $Out $Par.Chromium['code_cache'] 'code_cache' $Par.Chromium.TotalLimit
        Add-RChromiumStore $Out $Par.Chromium['leveldb'] 'leveldb' $Par.Chromium.TotalLimit
    }
    elseif ($fl.Contains('chromium_analysis')) { $Out.Add($script:R1Text['cc_ldb_heading']); $Out.Add(''); $Out.Add($script:R1Text['fail_chromium']); $Out.Add('') }
    if ($null -ne $Par.Ts) {
        $Out.Add($script:R1Text['ts_heading']); $Out.Add('')
        $facts = New-Object 'System.Collections.Generic.List[string]'
        $inf = New-Object 'System.Collections.Generic.List[string]'
        $unk = New-Object 'System.Collections.Generic.List[string]'
        if ($Par.Ts.Status -ceq 'report_error') { $unk.Add($script:R1Text['ts_error']) }
        else {
            # R1-R04: a record counts as a negative only when fully analysed with "no match in this copy"; a record that was
            # not analysed, partly analysed or undetermined is "open" and is never folded into the negative statement.
            $match = 0; $nonc = 0; $neg = 0; $open = 0
            if ($Par.Ts.Rows.Count -gt 0) {
                $Out.Add('| 対象 | 種類 | 解析の状態 | 既知の関連ドメインとの一致 |')
                $Out.Add('|---|---|---|---|')
                foreach ($w in $Par.Ts.Rows) {
                    $Out.Add('| ' + (Format-RSid $w.Sid) + ' | ' + (Format-RC $w.Variant) + ' | ' + $script:TsEvidenceLabel[$w.State] + ' | ' + $script:TsIocLabel[$w.Ioc] + ' |')
                    if ($w.Ioc -ceq 'match_candidate') { $match++ } elseif ($w.Ioc -ceq 'noncanonical_match_only') { $nonc++ }
                    if (($w.Ioc -ceq 'not_detected_in_copy') -and ($w.State -ceq 'analysed_complete')) { $neg++ }
                    elseif ((@('undetermined', 'not_analysed', 'not_detected_in_copy') -ccontains $w.Ioc) -or ($w.State -cne 'analysed_complete')) { $open++ }
                }
                $Out.Add('')
            }
            if ($match -gt 0) { $facts.Add((Format-RN 'ts_match' $match)); $inf.Add($script:R1Text['ts_inf_match']) }
            if ($nonc -gt 0) { $facts.Add((Format-RN 'ts_nonc' $nonc)) }
            if (($match -eq 0) -and ($nonc -eq 0)) {
                if (($neg -gt 0) -and ($open -eq 0)) { $facts.Add($script:R1Text['ts_nothing']) }
                elseif ($neg -gt 0) { $facts.Add((Format-RN 'ts_nothing_partial' $neg)) }
                else { $facts.Add($script:R1Text['ts_none_conclusive']) }
            }
            if ($open -gt 0) { $unk.Add((Format-RN 'ts_open' $open)) }
            if ($Par.Ts.Rows.Count -eq 0) { $unk.Add($script:R1Text['ts_incomplete']) }
            $unk.Add($script:R1Text['ts_limits'])
        }
        Add-RBlock $Out 'facts' $facts
        Add-RBlock $Out 'inference' $inf
        Add-RBlock $Out 'unknown' $unk
    }
    elseif ($fl.Contains('transport_security_analysis')) { $Out.Add($script:R1Text['ts_heading']); $Out.Add(''); $Out.Add($script:R1Text['fail_ts']); $Out.Add('') }
    if ($null -ne $Par.Variant) {
        $Out.Add($script:R1Text['var_heading']); $Out.Add('')
        if ($Par.Variant.Rows.Count -gt 0) {
            $Out.Add('| 対象 | 種類 | 保全時の状態 | 保全の品質 |')
            $Out.Add('|---|---|---|---|')
            foreach ($w in $Par.Variant.Rows) { $Out.Add('| ' + (Format-RSid $w.Sid) + ' | ' + (Format-RC $w.Variant) + ' | ' + $script:VariantStateLabel[$w.State] + ' | ' + $script:VariantQualityLabel[$w.Quality] + ' |') }
            $Out.Add('')
        }
        $Out.Add($script:R1Text['var_note'])
        $Out.Add($script:R1Text['var_scope'])
        $Out.Add('')
    }
    elseif ($fl.Contains('variant_observation')) { $Out.Add($script:R1Text['var_heading']); $Out.Add(''); $Out.Add($script:R1Text['fail_variant']); $Out.Add('') }
    $Out.Add($script:R1Text['no_double_count'])
    $Out.Add('')
    $Out.Add($script:R1End)
    $Out.Add('')
}

function Add-RK2FSection {
    # 5.1: K2F residual (collection-time snapshot). Never evaluates DLL load or the current state.
    # $PresenceOnly (M-R04): number of findings of the main evaluation that rest on a recorded DLL name without a usable copy. Display only: the states of
    # this section keep their own meaning, but the reader is told that such a file was there.
    param($Out, $K, $Ctx, [long]$PresenceOnly = 0)
    $Out.Add($script:R1Begin)
    $Out.Add($script:R1Text['k2f_heading']); $Out.Add('')
    $Out.Add($script:R1Text['banner']); $Out.Add('')
    if ($null -eq $K) {
        # R1-R03: the section failed its own validation - fixed text only, no fact / inference / negative
        $Out.Add($script:R1Text['fail_k2f']); $Out.Add('')
        if ($PresenceOnly -gt 0) { $Out.Add(($script:R1Text['k2f_presence_only'] -f [string]$PresenceOnly)); $Out.Add('') }
        $Out.Add($script:R1End); $Out.Add('')
        return
    }
    $Out.Add($script:R1Text['strength']); $Out.Add('')
    if ($K.Status -cne 'analysed') {
        if ($K.Status -ceq 'result_error') { $Out.Add($script:R1Text['k2f_failed']) }
        elseif ($K.NotRun) { $Out.Add($script:R1Text['k2f_not_run']) }
        else { $Out.Add($script:R1Text['k2f_obs_failed']) }
        $Out.Add($script:R1Text['k2f_unavailable'])
        if ($PresenceOnly -gt 0) { $Out.Add(($script:R1Text['k2f_presence_only'] -f [string]$PresenceOnly)) }
        $Out.Add('')
        $Out.Add($script:R1End)
        $Out.Add('')
        return
    }
    if ($K.CoverageWarning) { $Out.Add($script:R1Text['k2f_ok_gaps']) } else { $Out.Add($script:R1Text['k2f_ok']) }
    # accounts: anonymous ids of the findings (no raw value); null = not attributable to an account
    $sids = New-Object 'System.Collections.Generic.List[string]'; $noSid = $false
    foreach ($f in $K.Findings) {
        if (@('PEH_64HEX_DLL_KNOWN_HASH', 'DLL_LOAD_EVENT_RELIABLE') -ccontains $f.Code) { continue }
        if ($null -eq $f.Sid) { $noSid = $true } elseif (-not $sids.Contains($f.Sid)) { $sids.Add($f.Sid) }
    }
    $acc = @($sids.ToArray() | ForEach-Object { Format-RC $_ })
    if ($noSid) { $acc += 'PC全体の項目、またはアカウントを特定できない項目あり' }
    $Out.Add('- 対象アカウント（匿名ID）：' + (Format-RList $acc))
    $Out.Add($script:R1Text['k2f_time'])
    $Out.Add($script:R1Text['k2f_out_of_scope'])
    $pl = @()
    foreach ($p in $K.Props.Keys) {
        $st = Get-RL 'proposition_status' $K.Props[$p]
        if ($p -ceq 'persistence_load') { $st = '評価していない' }
        $pl += ((Get-RL 'proposition' $p) + '［' + $st + '］')
    }
    $Out.Add('- K2F調査としての評価（判定には未使用）：' + ($pl -join '、'))
    $Out.Add('')

    $facts = New-Object 'System.Collections.Generic.List[string]'
    $inf = New-Object 'System.Collections.Generic.List[string]'
    $unk = New-Object 'System.Collections.Generic.List[string]'
    $n = 0; $anyE3 = $false
    foreach ($g in $K.Groups) {
        $n++
        $who = '候補' + $n + '（対象：' + (Format-RSid $g.Sid) + '、範囲：' + $script:K2FScopeLabel[$g.Scope] + '）'
        if ($g.Detected.Count -eq 0) {
            # only unverified copies: not a fact, no inference
            $unk.Add('- ' + $who + '：' + $script:R1Text['k2f_group_unverified'])
            continue
        }
        # R1-R05: the fact is built from the DETECTED findings of the group (a detected file finding = a verified, RESOLVED
        # copy), never from the members alone. A member without a detected finding is only "a record exists, the copy is
        # not verified" (unknown block). The inference uses the same key as the fact, so it never exceeds the facts.
        $comDet = $false; $emptyDet = $false; $pehDet = $false; $remDet = $false
        foreach ($f in $K.Findings) {
            if (($f.Group -cne $g.Id) -or ($f.Status -cne 'detected')) { continue }
            switch -CaseSensitive ($f.Code) {
                'HKCU_COM_POINTS_TO_SUSPICIOUS_DLL' { $comDet = $true }
                'COM_CLSID_DEFAULT_EMPTY' { $emptyDet = $true }
                'PEH_64HEX_DLL_PRESENT' { $pehDet = $true }
                'DLL_OLD_REMNANT' { $remDet = $true }
            }
        }
        $key = $null; $fact = $null
        if ($g.Corr -ceq 'com_dll_same_path_verified') { $key = $g.Corr }   # R1-R02: candidate COM + detected PEH DLL guaranteed
        elseif ($comDet) {
            if (($g.Corr -ceq 'com_dll_same_path_blocked') -and $pehDet) { $key = 'com_dll_same_path_blocked' }
            elseif ($g.Corr -ceq 'com_dll_same_path_blocked') { $key = 'com_only'; $fact = $script:R1Text['k2f_fact_com_dll_unverified'] }
            else { $key = 'com_only' }
        }
        elseif ($emptyDet) { if ($remDet) { $key = 'empty_com_with_remnants' } else { $key = 'empty_com_only' } }
        elseif ($pehDet) { $key = 'dll_without_com_link' }
        elseif ($remDet) { $key = 'remnants_only' }
        else { $unk.Add('- ' + $who + '：' + $script:R1Text['k2f_group_unverified']); continue }
        if ($null -eq $fact) { $fact = $script:K2FCorrelationFact[$key] }
        $line = '- ' + $who + '：' + $fact
        if ($g.Unverified -gt 0) { $line += 'このうち保全コピーの検証が完了していないファイルが ' + $g.Unverified + ' 件あります。' }
        $facts.Add($line)
        $dllMember = ($g.Members -ccontains 'peh_dll') -or ($g.Members -ccontains 'legacy_dll')
        if ($dllMember -and (-not $pehDet) -and ($key -cne 'com_dll_same_path_verified')) { $unk.Add('- 候補' + $n + '：' + $script:R1Text['k2f_unverified_dll']) }
        if ((($g.Members -ccontains 'dll_old') -or ($g.Members -ccontains 'old_clsid_txt')) -and (-not $remDet)) { $unk.Add('- 候補' + $n + '：' + $script:R1Text['k2f_unverified_remnant']) }
        $il = '- 候補' + $n + '：' + $script:K2FCorrelationInference[$key]
        if ($null -ne $g.MaxGrade) { $il += '（K2F調査での証拠等級：' + $g.MaxGrade + '）' }
        $inf.Add($il)
        if ($g.E3) { $anyE3 = $true }
        if ($g.Blockers.Count -gt 0) {
            $bl = @($g.Blockers | ForEach-Object { $script:K2FBlockerLabel[$_] })
            $unk.Add('- 候補' + $n + 'を強い証拠とするための条件のうち、満たされていないもの：' + ($bl -join '、'))
        }
    }
    # R1-R01: a detected finding outside every candidate group (the K2F module never emits one) is still a detected record:
    # shown as a fact with its fixed label only, without any correspondence claim or inference. "Nothing confirmed" lines
    # are written only when no finding is detected at all; "nothing found" only for a clean, gap-free negative.
    $det = 0; $neg = 0; $unverifiedGroups = 0
    foreach ($g in $K.Groups) { if ($g.Detected.Count -eq 0) { $unverifiedGroups++ } }
    foreach ($f in $K.Findings) {
        if ($f.Status -ceq 'detected') {
            $det++
            if ($null -eq $f.Group) { $facts.Add('- ' + $script:K2FCodeLabel[$f.Code] + '（対象：' + (Format-RSid $f.Sid) + '）：' + $script:R1Text['k2f_detected_ungrouped']) }
        }
        elseif ($f.Status -ceq 'not_detected') { $neg++ }
    }
    if ($PresenceOnly -gt 0) { $facts.Add(($script:R1Text['k2f_presence_only'] -f [string]$PresenceOnly)) }
    elseif ($det -eq 0) {
        if (($neg -gt 0) -and (-not $K.CoverageWarning) -and ($unverifiedGroups -eq 0)) { $facts.Add($script:R1Text['k2f_nothing']) } else { $facts.Add($script:R1Text['k2f_nothing_gaps']) }
    }
    if ($anyE3) { $inf.Add($script:R1Text['k2f_e3_note']) }
    $unk.Add($script:R1Text['k2f_no_load'])
    $unk.Add($script:R1Text['k2f_no_current'])
    $unk.Add($script:R1Text['k2f_no_hash'])
    $unk.Add($script:R1Text['k2f_no_flow'])
    if ($det -eq 0) { $unk.Add($script:R1Text['k2f_no_proof']) }
    Add-RBlock $Out 'facts' $facts
    Add-RBlock $Out 'inference' $inf
    Add-RBlock $Out 'unknown' $unk

    if ($K.Findings.Count -gt 0) {
        $Out.Add('調査の状態（K2F調査の所見ごと）：')
        $Out.Add('')
        $Out.Add('| No. | チェックID | 所見コード | 内容 | 対象 | 検出状態 | 調査の状態 | 証拠等級（K2F調査） | 証拠の完全性 | 対応する候補 | 強い証拠（E3）の扱い |')
        $Out.Add('|---|---|---|---|---|---|---|---|---|---|---|')
        # display-side numbering of the groups (the input group id is never written)
        $j = 0
        foreach ($f in $K.Findings) {
            $j++
            $cand = 'なし'
            if ($null -ne $f.Group) { $cand = '候補' + (Get-RK2FGroupNo $K $f.Group) }
            $Out.Add('| ' + $j + ' | ' + (Format-RC $f.Check) + ' | ' + (Format-RC $f.Code) + ' | ' + $script:K2FCodeLabel[$f.Code] + ' | ' + (Format-RSid $f.Sid) + ' | ' + (Get-RL 'finding_status' $f.Status) + ' | ' + (Format-RCov $f.Cov $f.CovReason) + ' | ' + (Format-RGrade $f.Grade) + ' | ' + $script:EvidenceIntegrityLabel[$f.Integrity] + ' | ' + $cand + ' | ' + $script:K2FE3Label[$f.E3] + ' |')
        }
        $Out.Add('')
        $Out.Add('「未検出（検索した範囲）」以外の状態（判定不能・未対応など）は、調査できていないことを示し、痕跡がないことを意味しません。')
        $Out.Add('')
    }
    if ($K.Overlap) { $Out.Add($script:R1Text['k2f_overlap']) }
    $Out.Add($script:R1Text['no_double_count'])
    $Out.Add('')
    $Out.Add($script:R1End)
    $Out.Add('')
}

function Get-RK2FGroupNo {
    param($K, [string]$Id)
    $i = 0
    foreach ($g in $K.Groups) { $i++; if ($g.Id -ceq $Id) { return $i } }
    throw 'REPORT_PARSER_REPORT_INVALID'
}

function Read-RParserPreservation {
    # preservation_state of the parser report: closed keys, non-negative counts, known ledger codes only
    param($O, $Ctx)
    $inv = 'REPORT_PARSER_REPORT_INVALID'
    Assert-RKeys $O @('counts', 'presence_only_findings', 'record_lists') @() $inv $inv $inv -IgnoreUnknown
    $rl = Get-RField $O 'record_lists'; if (-not (($rl -is [string]) -and (@('readable', 'not_readable') -ccontains $rl))) { throw $inv }
    $r = @{ N = (Get-RPCountMap (Get-RField $O 'counts') @('copies_missing', 'copies_changed', 'copies_unreadable', 'not_saved_security_product', 'not_saved_path_too_long', 'not_saved_space_or_limit', 'not_saved_other', 'temp_folder_not_scanned')) }
    $r.ListsReadable = ($rl -ceq 'readable')
    $r.Presence = New-Object 'System.Collections.Generic.List[object]'
    foreach ($x in (Get-RPArray (Get-RField $O 'presence_only_findings'))) {
        Assert-RKeys $x @('finding_code', 'count') @() $inv $inv $inv -IgnoreUnknown
        $c = Get-RField $x 'finding_code'
        if (-not (($c -is [string]) -and $script:PresenceLabel.Contains($c) -and $Ctx.LedgerCodes.ContainsKey($c))) { throw $inv }
        $r.Presence.Add(@{ Code = $c; Count = (Get-RPCount (Get-RField $x 'count')) })
    }
    return $r
}

function Add-RSummaryWarnings {
    # The most important facts about the SAVED RECORDS (counts of the parser report only; nothing here changes the judgement). Nothing to warn -> no block.
    param($Out, $Par)
    if ($null -eq $Par) { return }
    $T = $script:SummaryText; $w = New-Object 'System.Collections.Generic.List[string]'
    if ($Par.Failed.Contains('preservation_state')) { $w.Add($T['warn_state']) }
    elseif ($null -ne $Par.Preservation) {
        $n = $Par.Preservation.N
        if (-not $Par.Preservation.ListsReadable) { $w.Add($T['warn_state']) }   # the lists of saved / not saved files could not be read: 0 below is not 'none'
        foreach ($x in $Par.Preservation.Presence) { if ($x.Count -gt 0) { $w.Add(($T['warn_presence'] -f $script:PresenceLabel[$x.Code], [string]$x.Count)) } }
        $lost = $n['copies_missing'] + $n['copies_changed'] + $n['copies_unreadable']
        if ($lost -gt 0) { $w.Add(($T['warn_lost'] -f [string]$lost)) }
        if ($n['not_saved_security_product'] -gt 0) { $w.Add(($T['warn_av'] -f [string]$n['not_saved_security_product'])) }
        if ($n['not_saved_path_too_long'] -gt 0) { $w.Add(($T['warn_path'] -f [string]$n['not_saved_path_too_long'])) }
        if ($n['not_saved_space_or_limit'] -gt 0) { $w.Add(($T['warn_space'] -f [string]$n['not_saved_space_or_limit'])) }
        if ($n['not_saved_other'] -gt 0) { $w.Add(($T['warn_other'] -f [string]$n['not_saved_other'])) }
        if ($n['temp_folder_not_scanned'] -gt 0) { $w.Add($T['warn_temp']) }
    }
    if ($w.Count -eq 0) { return }
    # between its own markers: these lines come from the parser report and never change the judgement or the recommendations
    $Out.Add($script:RecBegin); $Out.Add($T['warnings']); $Out.Add('')
    foreach ($l in $w) { $Out.Add($l) }
    $Out.Add(''); $Out.Add($script:RecEnd); $Out.Add('')
}

function Add-RSummaryChecked {
    # What could / could not be examined, by source (the coverage the Parser reported; the detailed table is chapter 6.4). When the completeness of the
    # saved records is not confirmed (negative evidence not allowed), no source is listed as fully examined.
    param($Out, $R, $Par)
    if ((-not $R.Interpretable) -or ($null -eq $Par)) { return }
    $T = $script:SummaryText
    $g = @{ full = @(); part = @(); missing = @(); none = @() }; $any = $false
    foreach ($s in $script:ParserSourceLabel.Keys) {
        $rows = 0; $there = 0; $ok = 0; $pt = 0
        foreach ($x in $Par.Sources) {
            if ($x.Source -cne $s) { continue }
            $rows++
            if (@('missing', 'not_applicable') -ccontains $x.CovStatus) { continue }
            $there++; if ($x.CovStatus -ceq 'complete') { $ok++ } elseif ($x.CovStatus -ceq 'partial') { $pt++ }
        }
        if ($rows -eq 0) { continue }
        $any = $true
        if ($there -eq 0) { $g.missing += $script:ParserSourceLabel[$s] }
        elseif (($ok -eq $there) -and $Par.NegativeAllowed) { $g.full += $script:ParserSourceLabel[$s] }
        elseif (($ok + $pt) -gt 0) { $g.part += $script:ParserSourceLabel[$s] }
        else { $g.none += $script:ParserSourceLabel[$s] }
    }
    if (-not $any) { return }
    $Out.Add($script:RecBegin); $Out.Add($T['checked']); $Out.Add('')
    foreach ($k in @('full', 'part', 'missing', 'none')) { if ($g[$k].Count -gt 0) { $Out.Add(($T['checked_' + $k] -f ($g[$k] -join '、'))) } }
    $Out.Add(''); $Out.Add($script:RecEnd); $Out.Add('')
}

function Add-RSummary {
    <#
      PM-UX-TEXT-001-R1 / R2: the unnumbered "結果のまとめ" block. Fixed texts selected from the validated Assess values only:
      level label (XU by its official reason), meaning (level | reason, X0 by message code), the X1 / suspicious basis or
      the chapter-4 propositions of a positive result, the phase-1 contact state, the flow states, the Assess
      recommendations (same set, same order, catalog text), the coverage warning / fatal gap, and the private notice.
      Nothing is recomputed. Strings that tests count elsewhere (phase-1 line, level line, HSTS heading) are not reused.
      R2: summary label by SummaryLevelLabel (X0 by message, XU by reason); XU (coverage) never reads as an examined negative; an
      uninterpretable input is "not evaluated" (meaning, findings, contact); exfiltration and sending one line each from their own state.
    #>
    param($Out, $R, $Ctx, [bool]$Positive, [bool]$FatalGap, $Par = $null)
    $T = $script:SummaryText
    $Out.Add($T['heading']); $Out.Add('')
    $lk = $null
    foreach ($k in @(($R.Level + '|' + $R.Message), ($R.Level + '|' + $R.Reason), $R.Level)) { if (($null -eq $lk) -and $script:SummaryLevelLabel.Contains($k)) { $lk = $k } }
    if ($null -eq $lk) { throw 'REPORT_INTERNAL_ERROR' }   # every allowed decision row has a summary label (DecisionRows)
    $Out.Add(($T['result'] -f $R.Level, $script:SummaryLevelLabel[$lk])); $Out.Add('')
    $mk = $R.Level + '|' + $R.Message
    if (-not $script:SummaryMeaning.Contains($mk)) { $mk = $R.Level + '|' + $R.Reason }
    if (-not $R.Interpretable) { $Out.Add($T['meaning_uninterp']); $Out.Add('') }   # R2: Assess did not evaluate the findings
    elseif ($script:SummaryMeaning.Contains($mk)) { $Out.Add($script:SummaryMeaning[$mk]); $Out.Add('') }
    else { throw 'REPORT_INTERNAL_ERROR' }   # every allowed decision row has a meaning (DecisionRows)

    Add-RSummaryWarnings $Out $Par

    $Out.Add($T['findings']); $Out.Add('')
    $n = 0
    if ($R.Level -ceq 'X1') { foreach ($b in $R.X1Basis) { $Out.Add(($T['basis'] -f (Get-RL 'proposition' $b), (Get-RL 'proposition_status' $R.Props[$b].Status))); $n++ } }
    elseif ($R.Reason -ceq 'suspicious_unresolved') {
        foreach ($b in $R.SuspBasis) {
            # R2 (RV2-A MUST-01): sending / exfiltration are written once, by their own lines below
            if (@('upload_observed', 'exfiltration_content') -cnotcontains $b) { $Out.Add(($T['suspicious'] -f (Get-RL 'proposition' $b))) }
            $n++
        }
    }
    elseif ($Positive) {
        foreach ($p in @('collection', 'c2_contact', 'upload_observed', 'exfiltration_content')) {
            $st = $R.Props[$p].Status
            if (@('suspected', 'probable', 'observed') -ccontains $st) {
                # R2 (R-UX-02): sending and exfiltration are written once, by their own lines below (still counted as shown basis)
                if (@('upload_observed', 'exfiltration_content') -cnotcontains $p) { $Out.Add(($T['basis'] -f (Get-RL 'proposition' $p), (Get-RL 'proposition_status' $st))) }
                $n++
            }
        }
    }
    if ($n -eq 0) {
        # R-UX-01: a "nothing found beyond phase 1" line only for X0 (examined within the defined scope); an XU (coverage) never
        # reads as an examined negative; an uninterpretable input is "not evaluated".
        $anyDet = $false; foreach ($f in $R.Findings) { if ($f.Status -ceq 'detected') { $anyDet = $true } }
        if (-not $R.Interpretable) { $Out.Add($T['no_basis_uninterp']) }
        elseif (($R.Level -ceq 'XU') -and ($R.Reason -ceq 'coverage_insufficient')) {
            if ($R.Phase1Contact) { $Out.Add($T['no_basis_xu_contact']) }
            elseif ($anyDet) { $Out.Add($T['no_basis_xu_det']) }
            else { $Out.Add($T['no_basis_xu']) }
        }
        elseif ($R.Level -ceq 'X0') {
            if ($R.Phase1Contact) { $Out.Add($T['no_basis_contact']) }
            elseif ($R.Message -ceq 'MSG_X0_LOW_SPECIFICITY') { $Out.Add($T['no_basis_low']) }
            elseif ($anyDet) { $Out.Add($T['no_basis_det']) }
            else { $Out.Add($T['no_basis']) }
        }
        elseif ($anyDet) { $Out.Add($T['no_basis_det']) }
        else { $Out.Add($T['no_basis']) }
    }
    # R-UX-04: phase-1 contact is "not evaluated" when the input was not interpretable (never a negative)
    if (-not $R.Interpretable) { $Out.Add($T['contact_uninterp']) }
    elseif ($R.Phase1Contact) { $Out.Add(($T['contact_yes'] -f (Get-RL 'proposition_status' $R.Props['exposure'].Status))) }
    else { $Out.Add($T['contact_no']) }
    # R-UX-02: external sending and exfiltration content each by its own Assess status (suspected / probable never shown as confirmed;
    # sending traces or volume are never shown as exfiltration)
    $up = [string]$R.Props['upload_observed'].Status; $ex = [string]$R.Props['exfiltration_content'].Status
    if (-not $T.Contains('up_' + $up)) { throw 'REPORT_INTERNAL_ERROR' }
    if (-not $T.Contains('ex_' + $ex)) { throw 'REPORT_INTERNAL_ERROR' }
    $Out.Add($T['ex_' + $ex])
    $Out.Add($T['up_' + $up])
    if ((@('suspected', 'probable', 'observed') -ccontains $up) -and (@('unknown', 'none_observed') -ccontains $ex)) { $Out.Add($T['flow_upload_not_exfil']) }
    if ($R.Findings.Count -gt 0) {
        $det = 0; foreach ($f in $R.Findings) { if ($f.Status -ceq 'detected') { $det++ } }
        $Out.Add(($T['finding_count'] -f [string]$det, [string]$R.Findings.Count))
    }
    $Out.Add('')

    Add-RSummaryChecked $Out $R $Par

    $Out.Add($T['actions']); $Out.Add('')
    if ($R.Recs.Count -eq 0) { $Out.Add($T['actions_none']) }
    else {
        $i = 0; foreach ($c in $R.Recs) { $i++; $Out.Add(('{0}. ' -f $i) + $Ctx.Texts['recommendations'][$c]) }
        $Out.Add(''); $Out.Add($T['actions_ref'])
    }
    $Out.Add('')

    $Out.Add($T['scope']); $Out.Add('')
    if (-not $R.Interpretable) { $Out.Add($T['scope_uninterp']) }
    elseif ($R.CoverageWarning) { $Out.Add($T['scope_warn']) } else { $Out.Add($T['scope_ok']) }
    if ($FatalGap) { if ($Positive) { $Out.Add($T['scope_fatal_pos']) } else { $Out.Add($T['scope_fatal_neg']) } }
    if (($R.Level -ceq 'X0') -or (($R.Level -ceq 'XU') -and ($R.Reason -ceq 'coverage_insufficient'))) { $Out.Add($T['scope_not_proof']) }
    $Out.Add($T['scope_private'])
    $Out.Add('')
}

function Build-RMarkdown {
    param($R, $Ctx, $Par)
    $o = New-Object 'System.Collections.Generic.List[string]'
    $levelLabel = Get-RL 'exfiltration_level' $R.Level
    # E-RC1 P-4 (display only): the overall XU is labelled by its OFFICIAL reason; an unknown reason keeps the generic label (never guessed)
    if (($R.Level -ceq 'XU') -and $script:XuOverallLabel.Contains([string]$R.Reason)) { $levelLabel = $script:XuOverallLabel[[string]$R.Reason] }
    $positive = (@('X1', 'X2', 'X4') -ccontains $R.Level)
    $fatalGap = $false; foreach ($g in $R.Gaps) { if ($g.Fatal) { $fatalGap = $true } }

    $o.Add($script:MarkdownTitle)
    $o.Add('')
    $o.Add($script:SummaryText['intro'])
    $o.Add('')
    Add-RSummary $o $R $Ctx $positive $fatalGap $Par

    # 1 ------------------------------------------------------------------
    $o.Add('## 1. 調査結果の要約')
    $o.Add('')
    $o.Add('- 総合判定（Xレベル）：**' + $levelLabel + '**')
    $o.Add('- 判定の理由：' + (Get-RL 'assessment_reason' $R.Reason) + '（' + (Format-RC $R.Reason) + '）')
    $o.Add('- Assessの結論：' + $Ctx.Texts['messages'][$R.Message])
    $o.Add('')
    $lxKey = $R.Level + '|' + $R.Message
    if ($script:LevelExplanationByMessage.Contains($lxKey)) { $o.Add($script:LevelExplanationByMessage[$lxKey]) }
    else { $o.Add($script:LevelExplanation[$R.Level + '|' + $R.Reason]) }
    $o.Add('')
    if (($R.Level -ceq 'XU') -and ($R.Reason -ceq 'coverage_insufficient')) {
        $anyDetected = $false
        foreach ($f in $R.Findings) { if ($f.Status -ceq 'detected') { $anyDetected = $true } }
        if ($anyDetected) { $o.Add($script:LevelSupplement['xu_coverage_with_detected']); $o.Add('') }
    }
    if (-not $R.Interpretable) {
        $o.Add('> Assessは入力を解釈できなかったため、所見を評価していません。このXUは、Assessが正式に出力した判定です（このレポートの入力エラーではありません）。')
        $o.Add('')
    }
    if ($R.Level -ceq 'X1') {
        $o.Add('X1の根拠（判定に採用された項目）：')
        $o.Add('')
        foreach ($b in $R.X1Basis) { $o.Add('- ' + (Get-RL 'proposition' $b) + '（' + (Format-RC $b) + '）：' + (Get-RL 'proposition_status' $R.Props[$b].Status)) }
        $o.Add('')
    }
    if ($R.Reason -ceq 'suspicious_unresolved') {
        $o.Add('疑わしい痕跡がある項目：')
        $o.Add('')
        foreach ($b in $R.SuspBasis) { $o.Add('- ' + (Get-RL 'proposition' $b) + '（' + (Format-RC $b) + '）') }
        $o.Add('')
    }
    $o.Add('- 第1段階（配信元への接触）の痕跡：' + $(if ($R.Phase1Contact) { 'あり（命題の状態：' + (Get-RL 'proposition_status' $R.Props['exposure'].Status) + '）' } else { 'Assessは記録していません（接触がなかったことの証明ではありません）' }))
    if ($R.CoverageWarning) { $o.Add('- 調査範囲の警告：**あり**（一部の調査対象を確認できていません。「6. 調査範囲・不足・不明点」を参照してください）') }
    else { $o.Add('- 調査範囲の警告：なし（規定の調査範囲についての結果です。すべてを調査したという意味ではありません）') }
    if ($positive -and $fatalGap) { $o.Add('- 注意：陽性の判定は維持されています。ただし致命的な調査不足があるため、確認できなかった範囲にさらに痕跡がある可能性があります。') }
    $o.Add('')
    $o.Add('判定エンジンからの注意事項：')
    $o.Add('')
    if ($R.Notes.Count -eq 0) { $o.Add('- なし') } else { foreach ($c in $R.Notes) { $o.Add('- ' + $Ctx.Texts['notes'][$c]) } }
    $o.Add('')
    if ($R.Level -ceq 'X1') {
        $o.Add('補足：X1は防御対応の優先度を示す区分で、情報流出を意味するものではありません。外部送信や情報流出の有無は「4. 情報収集・外部送信・情報流出」で個別に示します。')
        $o.Add('')
    }

    # 2 ------------------------------------------------------------------
    $o.Add('## 2. 攻撃フェーズ別の評価')
    $o.Add('')
    $o.Add('各段階は独立に評価しています。「どこまで到達したか」を1つの段階で表すものではありません。')
    $o.Add('')
    $o.Add('| 段階 | 評価 | 対象とする命題 |')
    $o.Add('|---|---|---|')
    foreach ($k in $script:PhaseMap.Keys) {
        $def = $script:PhaseMap[$k]
        $names = @($def[1] | ForEach-Object { Get-RL 'proposition' $_ })
        $o.Add('| ' + $def[0] + ' | ' + (Get-RL 'proposition_status' $R.Phases[$k]) + ' | ' + ($names -join '、') + ' |')
    }
    $o.Add('')
    $o.Add('- 「調査した範囲では観測されず」は、現在確認した既知の痕跡がないという意味であり、その段階が起きなかったことの証明ではありません。')
    $o.Add('- 「不明」は、その段階について評価を確定できないことを示します。一部の調査結果が得られていても、未評価または不完全な範囲が残っている場合があります。')
    $o.Add('')

    # 3 ------------------------------------------------------------------
    $o.Add('## 3. 検出所見と証拠等級')
    $o.Add('')
    $o.Add('### 3.1 命題ごとの評価')
    $o.Add('')
    $o.Add('| 命題 | 判定に採用した状態 | 直接観測の状態 | 推論 | 最大の証拠等級 | 根拠のチェックID | 推論の元 | 詳細 |')
    $o.Add('|---|---|---|---|---|---|---|---|')
    foreach ($p in $R.Props.Keys) {
        $a = $R.Props[$p]
        $inf = 'なし'; if ($a.Inferred) { $inf = 'あり（直接観測ではない）' }
        $det = @()
        foreach ($x in $a.Exec) { if ($x -cne 'unknown') { $det += (Get-RL 'execution_detail' $x) } }
        foreach ($x in $a.Pers) { if ($x -cne 'unknown') { $det += (Get-RL 'persistence_detail' $x) } }
        $o.Add('| ' + (Get-RL 'proposition' $p) + ' ' + (Format-RC $p) + ' | ' + (Get-RL 'proposition_status' $a.Status) + ' | ' + (Get-RL 'proposition_status' $a.Direct) + ' | ' + $inf + ' | ' + (Format-RGrade $a.MaxGrade) + ' | ' + (Format-RCodes $a.Supporting) + ' | ' + (Format-RCodes $a.Implied) + ' | ' + (Format-RList $det) + ' |')
    }
    $o.Add('')
    $o.Add('- 「調査した範囲では観測されず」は、確認できた範囲で既知の痕跡が観測されなかったことを示すもので、対象の不存在や未調査範囲での非実行を証明しません。')
    $o.Add('- 「不明」には、一部の調査結果が得られていても、未評価または不完全な調査が残っているため、命題全体を確定できない場合が含まれます。')
    $o.Add('')
    $o.Add('「推論」が「あり」の命題は、別の痕跡から推論したもので、直接観測したものではありません。直接観測の状態は「直接観測の状態」の列を見てください。')
    $o.Add('')
    $o.Add('### 3.2 所見の一覧')
    $o.Add('')
    if ($R.Findings.Count -eq 0) {
        if (-not $R.Interpretable) { $o.Add('Assessが入力を解釈できなかったため、所見は評価されていません。') }
        else { $o.Add('Assessが受理した所見はありません。痕跡がないことの証明ではありません。') }
    }
    else {
        $o.Add('| No. | チェックID | 所見コード | 命題 | 検出状態 | 証拠等級（元 → 採用） | 命題の状態（元 → 採用） | 証拠の完全性 | 調査の状態 | 対象 | 時刻 |')
        $o.Add('|---|---|---|---|---|---|---|---|---|---|---|')
        $i = 0
        foreach ($f in $R.Findings) {
            $i++
            $g = Format-RGrade $f.InGrade
            if ($f.InGrade -cne $f.Grade) { $g = (Format-RGrade $f.InGrade) + ' → ' + (Format-RGrade $f.Grade) + '（上限処理）' }
            $s = Get-RL 'proposition_status' $f.InPStatus
            if ($f.InPStatus -cne $f.PStatus) { $s = (Get-RL 'proposition_status' $f.InPStatus) + ' → ' + (Get-RL 'proposition_status' $f.PStatus) + '（上限処理）' }
            $integ = '記録なし（旧形式の入力）'; if ($null -ne $f.Integrity) { $integ = $script:EvidenceIntegrityLabel[$f.Integrity] }
            $cov = Get-RL 'coverage_status' $f.Cov
            if ($f.CovReason -cne 'none') { $cov += '（' + (Get-RL 'coverage_reason' $f.CovReason) + '）' }
            $who = 'なし'; if ($null -ne $f.Alias) { $who = Format-RC $f.Alias }
            $t = Get-RL 'time_basis' $f.TimeBasis
            if ($null -ne $f.Time) { $t = (Format-RC $f.Time) + '（' + (Get-RL 'time_basis' $f.TimeBasis) + '）' }
            $o.Add('| ' + $i + ' | ' + (Format-RC $f.Check) + ' | ' + (Format-RC $f.Code) + ' | ' + (Get-RL 'proposition' $f.Prop) + ' | ' + (Get-RL 'finding_status' $f.Status) + ' | ' + $g + ' | ' + $s + ' | ' + $integ + ' | ' + $cov + ' | ' + $who + ' | ' + $t + ' |')
        }
    }
    $o.Add('')
    if ($R.BaselineIgnored -gt 0) { $o.Add('通常の環境にも存在する項目 ' + $R.BaselineIgnored + ' 件は、判定から除外されました。') ; $o.Add('') }
    # R03 A1: only when the Assess output has HSTS findings. complete = analysed; not_applicable = out of scope (never
    # counted as complete, R03-R07); every other coverage status = coverage gap / incomplete analysis.
    $hsTotal = 0; $hsComplete = 0; $hsNotApplicable = 0; $hsIndetComplete = $false
    foreach ($f in $R.Findings) {
        if ($f.Kind -cne 'hsts') { continue }
        $hsTotal++
        if ($f.Cov -ceq 'complete') { $hsComplete++ }
        elseif ($f.Cov -ceq 'not_applicable') { $hsNotApplicable++ }
        if (($f.Status -ceq 'indeterminate') -and ($f.Cov -ceq 'complete')) { $hsIndetComplete = $true }
    }
    $hsIncomplete = $hsTotal - $hsComplete - $hsNotApplicable
    if ($hsTotal -gt 0) {
        $o.Add($script:HstsText['heading'])
        $o.Add('')
        $o.Add($script:HstsText['weak'])
        $o.Add($script:HstsText['absence'])
        if ($hsIndetComplete) { $o.Add($script:HstsText['indeterminate_complete']) }
        if ($hsIncomplete -gt 0) { $o.Add($script:HstsText['incomplete']) }
        if (($hsComplete -gt 0) -and ($hsIncomplete -gt 0)) { $o.Add($script:HstsText['partially_complete']) }
        if ($hsNotApplicable -gt 0) { $o.Add($script:HstsText['not_applicable']) }
        $o.Add('')
    }
    $o.Add('### 3.3 上限処理・推論の注記')
    $o.Add('')
    if ($R.EngineNotes.Count -eq 0) { $o.Add('- なし') }
    else {
        foreach ($n in $R.EngineNotes) {
            $who = @()
            if ($null -ne $n.Check) { $who += (Format-RC $n.Check) }
            if ($null -ne $n.Finding) { $who += (Format-RC $n.Finding) }
            $prefix = ''; if ($who.Count -gt 0) { $prefix = ($who -join ' ') + '：' }
            $o.Add('- ' + $prefix + $script:EngineNoteLabel[$n.Code] + '（' + (Format-RC $n.Code) + '）')
        }
    }
    $o.Add('')
    $o.Add('- 証拠等級は E1（弱い）から E4（強い）の4段階です。E1だけでは被害の証明に使いません。')
    $o.Add('- 「元」は入力された等級・状態、「採用」はAssessが判定に使った等級・状態です。')
    $o.Add('- 等級や状態の引き下げ（上限処理）は、痕跡がなかったことを意味しません。痕跡は記録されており、判定にどの強さで採用したかを示しています。')
    $o.Add('')
    if ($null -ne $Par) { Add-RSupplementAnalysis $o $Par }

    # 4 ------------------------------------------------------------------
    $o.Add('## 4. 情報収集・外部送信・情報流出')
    $o.Add('')
    $o.Add('情報収集・外部送信・情報流出と、攻撃者サーバーへの接続は、それぞれ別に評価しています。収集の痕跡があっても、外部送信や情報流出があったとは限りません。')
    $o.Add('')
    foreach ($p in @('collection', 'upload_observed', 'exfiltration_content', 'c2_contact')) {
        $st = $R.Props[$p].Status
        $line = '- **' + (Get-RL 'proposition' $p) + '**（' + (Format-RC $p) + '）［' + (Get-RL 'proposition_status' $st) + '］ ' + $script:FlowStatusText[$st]
        if ($R.Props[$p].Inferred) { $line += '推論による状態を含みます（直接観測の状態：' + (Get-RL 'proposition_status' $R.Props[$p].Direct) + '）。' }
        $o.Add($line)
    }
    # R03 A5 (R03-R08): a detected HSTS analytics finding as Assess adopted it - hsts / c2_contact / E2 / suspected
    # (one basis among possibly others; never shown as the only basis).
    $hstsC2 = $false
    foreach ($f in $R.Findings) {
        if (($f.Code -ceq $script:HstsAnalyticsCode) -and ($f.Kind -ceq 'hsts') -and ($f.Prop -ceq 'c2_contact') -and ($f.Status -ceq 'detected') -and
            ($f.PStatus -ceq 'suspected') -and ($f.Grade -ceq 'E2')) { $hstsC2 = $true }
    }
    if ($hstsC2) { $o.Add($script:HstsText['analytics']) }
    $o.Add('')
    $upRank = @('suspected', 'probable', 'observed') -ccontains $R.Props['upload_observed'].Status
    if ($upRank -and ($R.Props['exfiltration_content'].Status -cne 'observed')) {
        $o.Add('- 外部への送信の痕跡はありますが、送信された内容は確認されていないため、情報流出とは判断していません。')
    }
    Add-RNoteText $o $R $Ctx @('NOTE_EXFILTRATION_NOT_CONFIRMED', 'NOTE_CONTENT_NOT_CONFIRMED', 'NOTE_UPLOAD_TRACE_UNCORRELATED', 'NOTE_WEAK_NETWORK_TRACE')
    $o.Add('- SRUMの通信量、HSTS、DNS、接続許可の記録などの弱い通信痕跡だけでは、外部送信や情報流出とは判断しません。')
    $o.Add('- SRUM（通信量の履歴）の専用調査：専用調査の結果が未提供のため、この項目は判断できません。')
    $o.Add('')

    # 5 ------------------------------------------------------------------
    $o.Add('## 5. K2F残存・永続化の評価')
    $o.Add('')
    foreach ($p in @('persistence_install', 'persistence_load', 'cleanup')) {
        $a = $R.Props[$p]
        $det = @()
        foreach ($x in $a.Pers) { if ($x -cne 'unknown') { $det += (Get-RL 'persistence_detail' $x) } }
        $line = '- **' + (Get-RL 'proposition' $p) + '**（' + (Format-RC $p) + '）［' + (Get-RL 'proposition_status' $a.Status) + '］ ' + $script:FlowStatusText[$a.Status]
        if ($det.Count -gt 0) { $line += '詳細：' + ($det -join '、') + '。' }
        $o.Add($line)
    }
    $del = @($R.Deletion | ForEach-Object { Get-RL 'deletion_attribution' $_ })
    $o.Add('- 痕跡が消えた原因の候補：' + (Format-RList $del))
    $o.Add('- 上の評価は、過去に永続化が設置・読み込みされた痕跡についてのものです。現在も端末に残っている、または動作していることを示すものではありません。')
    $o.Add('- 永続化の痕跡が見つからないことは、現在確認した既知の永続化の痕跡がないという意味であり、永続化がなかったことの証明ではありません。')
    $k2f = $null; $k2fFailed = $false
    if ($null -ne $Par) { $k2f = $Par.K2F; $k2fFailed = $Par.Failed.Contains('k2f_residual') }
    if ($k2fFailed) { $o.Add($script:R1Text['k2f_line_failed']) }
    elseif ($null -eq $k2f) { $o.Add($script:K2FNotProvided['ch5']) }
    else { $o.Add($script:R1Text['k2f_line_provided']) }
    $o.Add('')
    if (($null -ne $k2f) -or $k2fFailed) { 
        $po = [long]0; if ($null -ne $Par.Preservation) { foreach ($x in $Par.Preservation.Presence) { if ($x.Code -ceq 'PEH_64HEX_DLL_PRESENT') { $po += [long]$x.Count } } }
        Add-RK2FSection $o $k2f $Ctx $po
    }

    # 6 ------------------------------------------------------------------
    $o.Add('## 6. 調査範囲・不足・不明点')
    $o.Add('')
    $o.Add('- 調査対象（アカウント・インストール先）の特定：' + (Get-RL 'target_scope_status' $R.TargetScope))
    $o.Add('- 調査期間の開始点の根拠：' + (Get-RL 'period_start_basis' $R.PeriodBasis))
    if ($null -ne $R.EvalStart) { $o.Add('- 評価の開始時刻（UTC）：' + (Format-RC $R.EvalStart)) } else { $o.Add('- 評価の開始時刻（UTC）：なし') }
    $o.Add('- 調査範囲の警告：' + $(if ($R.CoverageWarning) { 'あり' } else { 'なし（すべてを調査したという意味ではありません）' }))
    $o.Add('')
    $o.Add('### 6.1 Assessが記録した調査不足')
    $o.Add('')
    if ($R.Gaps.Count -eq 0) { $o.Add('Assessが記録した調査不足はありません。これは規定の調査範囲についての結果であり、すべてを調査したという意味ではありません。') }
    else {
        $o.Add('| 不足の内容 | 対象 | 状態 | 理由 | 期間 | 致命的 |')
        $o.Add('|---|---|---|---|---|---|')
        foreach ($g in $R.Gaps) {
            $st = 'なし'; if ($null -ne $g.Status) { $st = Get-RL 'coverage_status' $g.Status }
            $rs = 'なし'; if ($null -ne $g.ReasonCode) { $rs = Get-RL 'coverage_reason' $g.ReasonCode }
            $wd = 'なし'; if ($null -ne $g.Window) { $wd = Get-RL 'coverage_window' $g.Window }
            $ft = 'いいえ'; if ($g.Fatal) { $ft = '**はい**' }
            $o.Add('| ' + $script:GapLabel[$g.Code] + ' ' + (Format-RC $g.Code) + ' | ' + $script:GapSourceLabel[$g.Source] + ' | ' + $st + ' | ' + $rs + ' | ' + $wd + ' | ' + $ft + ' |')
        }
        if ($fatalGap -and -not $positive) { $o.Add(''); $o.Add('致命的な調査不足があるため、陰性（X0）とは判定されていません。') }
        if ($fatalGap -and $positive) { $o.Add(''); $o.Add('陽性の判定は、調査不足があっても取り消されません。調査不足は警告として併記しています。') }
    }
    $o.Add('')
    if ($R.RejectedCount -gt 0) {
        $o.Add('入力のうち ' + $R.RejectedCount + ' 件が受理されませんでした（コード：' + (Format-RCodes $R.RejectionCodes) + '）。受理されなかった入力の内容は、このレポートに含めていません。')
        $o.Add('')
    }
    $o.Add('### 6.2 状態の読み方')
    $o.Add('')
    $o.Add('- 検出状態：「検出」「未検出（検索した範囲）」「判定不能」は別の状態です。「未検出」は、検索した範囲で見つからなかったという意味で、調査範囲全体で陰性という意味ではありません。')
    $o.Add('- 調査の状態：「完了」「一部のみ」「存在しない・欠落」「未対応」「未収集」「権限不足で読めず」「エラー」「保存期間切れ」「記録機能が無効」「対象外」は、それぞれ別の状態です。')
    $o.Add('- 調査できなかった項目（未収集・未対応・権限不足・エラーなど）は「未検出」ではなく、調査不足として扱います。')
    $o.Add('- 「検出」で、証拠の完全性が「未検証」、調査の状態が「一部のみ」の所見には、ファイルがあったという記録だけで、内容を確認できていないものがあります（「結果のまとめ」の「重要な警告」に表示します）。感染の確定ではありません。')
    $o.Add('- 「未検出（検索した範囲）」で調査の状態が「一部のみ（収集結果を利用できない）」の所見は、検索は終わっていますが、調査記録の一部が欠けている・変わっているなど、記録の完全性を確認できないため、陰性の根拠には使っていません。')
    $o.Add('')
    $o.Add('### 6.3 専用調査の連携状況')
    $o.Add('')
    $o.Add('- SRUM（通信量の履歴）：専用調査の結果が未提供のため、この項目は判断できません。')
    if ($k2fFailed) { $o.Add($script:R1Text['k2f_63_failed']) }
    elseif ($null -eq $k2f) { $o.Add($script:K2FNotProvided['ch63']) } else { $o.Add($script:R1Text['k2f_63_provided']) }
    $o.Add('')
    $o.Add('### 6.4 収集・解析の状態（Parserの補足情報）')
    $o.Add('')
    if ($null -eq $Par) {
        $o.Add('Parserレポートは提供されていません。判定はAssessの結果だけに基づきます。')
    }
    else {
        $o.Add('> この補足情報は、上の判定と同じケースのものか照合できません。判定と推奨対応には影響しません。')
        $o.Add('')
        $o.Add('- 保全ツールのバージョン：' + $script:ParserCollectorVersionLabel[$Par.CollectorVersion])
        $o.Add('- 調査対象の特定（Parser）：' + (Get-RL 'target_scope_status' $Par.TargetScope))
        $o.Add('- ケースのルートハッシュ：' + $script:ParserRootHashLabel[$Par.RootHash])
        $ei = '記録なし'; if ($null -ne $Par.ExtIndex) { $ei = $script:ParserExternalHashLabel[$Par.ExtIndex] }
        $es = '記録なし'; if ($null -ne $Par.ExtSummary) { $es = $script:ParserExternalHashLabel[$Par.ExtSummary] }
        $o.Add('- ケース索引の外部照合：' + $ei)
        $o.Add('- 要約ファイルの外部照合：' + $es)
        $o.Add('- 索引の形式：' + $script:ParserIndexSyntaxLabel[$Par.IndexSyntax] + '、索引の内容：' + $script:ParserIndexContentLabel[$Par.IndexContent])
        $o.Add('- 陰性の判断に使えるか（Parserの判断）：' + $(if ($Par.NegativeAllowed) { '使える' } else { '使えない' }))
        $o.Add('')
        if ($Par.Sources.Count -gt 0) {
            $o.Add('| 調査対象 | 対象 | 種類 | 収集の状態 | 解析機能 | 調査の状態 |')
            $o.Add('|---|---|---|---|---|---|')
            foreach ($s in $Par.Sources) {
                $who = 'なし'; if ($null -ne $s.Alias) { $who = Format-RC $s.Alias }
                $var = 'なし'; if ($null -ne $s.Variant) { $var = Format-RC $s.Variant }
                $cs = Get-RL 'coverage_status' $s.CollStatus; if ($s.CollReason -cne 'none') { $cs += '（' + (Get-RL 'coverage_reason' $s.CollReason) + '）' }
                $vs = Get-RL 'coverage_status' $s.CovStatus; if ($s.CovReason -cne 'none') { $vs += '（' + (Get-RL 'coverage_reason' $s.CovReason) + '）' }
                $o.Add('| ' + $script:ParserSourceLabel[$s.Source] + ' | ' + $who + ' | ' + $var + ' | ' + $cs + ' | ' + $script:ParserAnalysisLabel[$s.Analysis] + ' | ' + $vs + ' |')
            }
            $o.Add('')
            $o.Add('「収集の状態」は保全できたか、「解析機能」はこの版のParserが解析できるか、「調査の状態」は両方を合わせた結果です。')
            $o.Add('')
        }
        if ($Par.Checks.Count -gt 0) {
            $o.Add('| チェックID | 所見コード | 実装状況 |')
            $o.Add('|---|---|---|')
            foreach ($c in $Par.Checks) { $o.Add('| ' + (Format-RC $c.Check) + ' | ' + (Format-RC $c.Code) + ' | ' + $script:ParserCheckStateLabel[$c.State] + ' |') }
            $o.Add('')
            $o.Add('未実装のチェックは、検索していないため「未検出」ではありません。')
        }
    }
    $o.Add('')

    # 7 ------------------------------------------------------------------
    $o.Add('## 7. 推奨対応')
    $o.Add('')
    if ($R.Recs.Count -eq 0) { $o.Add('推奨対応の指定はありません。') }
    else { $i = 0; foreach ($c in $R.Recs) { $i++; $o.Add(('{0}. ' -f $i) + $Ctx.Texts['recommendations'][$c]) } }
    $o.Add('')
    $o.Add('これらは判定結果に応じて指定された対応です。このレポートが独自に追加・削除したものはありません。「結果のまとめ」の「今後の対応」と同じ内容・同じ順序です。')
    $o.Add('')

    # 8 ------------------------------------------------------------------
    $o.Add('## 8. 技術情報とレポートの制約')
    $o.Add('')
    $o.Add('| 項目 | 値 |')
    $o.Add('|---|---|')
    $o.Add('| レポート生成器 | ' + (Format-RC ('report ' + $script:ReportVersion)) + ' |')
    $o.Add('| Assess出力スキーマ | ' + (Format-RC $script:AssessOutputSchema) + ' |')
    $o.Add('| Assessエンジン | ' + (Format-RC $R.EngineVersion) + ' |')
    $o.Add('| IOC台帳 | ' + (Format-RC $R.LedgerVersion) + ' |')
    $inS = 'なし（入力を解釈できなかった）'; if ($null -ne $R.InputSchema) { $inS = Format-RC $R.InputSchema }
    $o.Add('| Assess入力スキーマ | ' + $inS + ' |')
    $o.Add('| 判定の項目名（JSON） | ' + (Format-RC 'exfiltration_level') + ' ' + (Format-RC $R.Level) + '、' + (Format-RC 'assessment_reason') + ' ' + (Format-RC $R.Reason) + ' |')
    $o.Add('| 判定表の該当行 | ' + $R.Rule + ' |')
    $o.Add('| 結論のコード | ' + (Format-RC $R.Message) + ' |')
    $o.Add('| 受理された所見 | ' + $R.Accepted + ' 件 |')
    $o.Add('| 判定から除外した項目 | ' + $R.BaselineIgnored + ' 件 |')
    $o.Add('| 受理されなかった入力 | ' + $R.RejectedCount + ' 件 |')
    if ($null -eq $Par) { $o.Add('| Parserレポート | 未提供 |') }
    else {
        $pv = Format-RC $script:ParserReportSchema
        if ($null -ne $Par.Version) { $pv += ' ' + (Format-RC $Par.Version) }
        $o.Add('| Parserレポート | ' + $pv + '（同じケースか未照合） |')
    }
    $o.Add('')
    $o.Add('- このレポートはAssessの判定結果を表示するもので、判定をやり直していません。')
    $o.Add('- 「未検出」や「X0」は、感染していないことや情報が流出していないことの証明ではありません。')
    $o.Add('- 調査できなかった項目は「未検出」ではなく、調査不足として表示しています。')
    $o.Add('- フォレンジック調査としての完全性は主張しません。')
    $o.Add('- 現行のAssessはX3（外部送信が強く疑われる）を判定しないため、このレポートもX3を表示しません。')
    $o.Add('- このレポートは許可した固定の値だけで組み立てており、ユーザー名、PC名、SID、パス、ログの本文、認証情報などは含めない設計です。')
    $o.Add('- このレポートと、調査に使った記録・解析結果は private の成果物です。原則として外部に共有せず、AIサービス、SNS、クラウド、GitHubのIssue等にアップロードしないでください。')
    $o.Add('- ファイル名に「共有」などの語が含まれていても、それだけで共有してよいと判断しないでください。このレポートは共有用のファイルではありません。')
    $o.Add('- 最終行の完了マーカーがないファイルは、作成が途中で止まった不完全なものです。正式なレポートとして扱わないでください。')
    $o.Add('')
    $o.Add($script:MarkdownEndMarker)
    return ($o -join "`n")
}

function Assert-RSafeText {
    # Defence in depth: everything written comes from allowlists; still refuse control / bidi characters.
    param([string]$Text)
    foreach ($ch in $Text.ToCharArray()) {
        $n = [int]$ch
        if (($n -lt 0x20) -and ($n -ne 0x0A)) { throw 'REPORT_INTERNAL_ERROR' }
        if (($n -eq 0x7F) -or (($n -ge 0x80) -and ($n -le 0x9F))) { throw 'REPORT_INTERNAL_ERROR' }
        if ((($n -ge 0x200B) -and ($n -le 0x200F)) -or (($n -ge 0x2028) -and ($n -le 0x202E)) -or (($n -ge 0x2066) -and ($n -le 0x2069)) -or ($n -eq 0xFEFF)) { throw 'REPORT_INTERNAL_ERROR' }
    }
}

# ---------------------------------------------------------------- public API
function Get-NikkeReportErrorCatalog {
    <# Fixed error codes and their safe Japanese texts. #>
    $o = [ordered]@{}
    foreach ($k in $script:ErrorCatalog.Keys) { $o[$k] = $script:ErrorCatalog[$k] }
    return $o
}

function Get-NikkeReportInfo {
    return [ordered]@{
        report_version            = $script:ReportVersion
        assess_output_schema      = $script:AssessOutputSchema
        supported_engine_versions = @($script:SupportedEngineVersions)
        supported_ledger_versions = @($script:SupportedLedgerVersions)
        parser_report_schema      = $script:ParserReportSchema
        markdown_title            = $script:MarkdownTitle
        markdown_end_marker       = $script:MarkdownEndMarker
    }
}

function Get-NikkeReportLabelCatalog {
    <# Copy of every Japanese display label / fixed sentence table of this module (review material; display only). #>
    $o = [ordered]@{}
    foreach ($k in @('exfiltration_level', 'assessment_reason', 'proposition', 'proposition_status', 'finding_status', 'coverage_status', 'coverage_reason',
            'coverage_window', 'execution_detail', 'persistence_detail', 'deletion_attribution', 'time_basis', 'source_kind', 'target_scope_status', 'period_start_basis')) {
        $o[$k] = $script:Label[$k]
    }
    $o['evidence_integrity'] = $script:EvidenceIntegrityLabel
    $o['presence_only'] = $script:PresenceLabel
    $o['gap_code'] = $script:GapLabel
    $o['gap_source'] = $script:GapSourceLabel
    $o['engine_note'] = $script:EngineNoteLabel
    $lk = [string[]]@($script:LevelExplanation.Keys); [System.Array]::Sort($lk, [System.StringComparer]::Ordinal)
    $lx = [ordered]@{}; foreach ($k in $lk) { $lx[$k] = $script:LevelExplanation[$k] }
    $o['level_explanation'] = $lx
    $ph = [ordered]@{}; foreach ($k in $script:PhaseMap.Keys) { $ph[$k] = $script:PhaseMap[$k][0] }
    $o['phase'] = $ph
    $fl = [ordered]@{}; foreach ($k in $script:Label['proposition_status'].Keys) { $fl[$k] = $script:FlowStatusText[$k] }
    $o['flow_status_text'] = $fl
    $o['hsts_note'] = $script:HstsText
    $o['level_explanation_by_message'] = $script:LevelExplanationByMessage
    $o['level_supplement'] = $script:LevelSupplement
    $o['parser_source'] = $script:ParserSourceLabel
    $o['parser_analysis'] = $script:ParserAnalysisLabel
    $o['parser_check_state'] = $script:ParserCheckStateLabel
    $o['parser_collector_version'] = $script:ParserCollectorVersionLabel
    $o['parser_root_hash'] = $script:ParserRootHashLabel
    $o['parser_external_hash'] = $script:ParserExternalHashLabel
    $o['parser_index_syntax'] = $script:ParserIndexSyntaxLabel
    $o['parser_index_content'] = $script:ParserIndexContentLabel
    $o['summary_text'] = $script:SummaryText
    $o['summary_meaning'] = $script:SummaryMeaning
    $o['summary_level_label'] = $script:SummaryLevelLabel
    $o['k2f_not_provided'] = $script:K2FNotProvided
    $o['xu_overall'] = $script:XuOverallLabel
    $o['r1_text'] = $script:R1Text
    $o['r1_k2f_code'] = $script:K2FCodeLabel
    $o['r1_k2f_blocker'] = $script:K2FBlockerLabel
    $o['r1_k2f_scope'] = $script:K2FScopeLabel
    $o['r1_k2f_e3'] = $script:K2FE3Label
    $o['r1_k2f_correlation_fact'] = $script:K2FCorrelationFact
    $o['r1_k2f_correlation_inference'] = $script:K2FCorrelationInference
    $o['r1_hsts_evidence_state'] = $script:TsEvidenceLabel
    $o['r1_hsts_ioc_summary'] = $script:TsIocLabel
    $o['r1_variant_state'] = $script:VariantStateLabel
    $o['r1_variant_quality'] = $script:VariantQualityLabel
    $o['error'] = $script:ErrorCatalog
    return $o
}

function Invoke-NikkeReportBuild {
    <#
      Pure. Never throws. Returns { ok, error_code, error_ja, markdown }:
        success: ok=$true,  error_code=$null,         error_ja=$null,         markdown=<string>
        failure: ok=$false, error_code=<fixed code>,  error_ja=<fixed text>,  markdown=$null
    #>
    param(
        [AllowNull()] $AssessResult,
        [AllowNull()] $AssessCatalog,
        [AllowNull()] $AssessEnum,
        [AllowNull()] $Ledger,
        [AllowNull()] $ParserReport
    )
    $code = $null; $md = $null
    try {
        $ctx = New-RContext $AssessCatalog $AssessEnum $Ledger
        $r = Read-RAssess $AssessResult $ctx
        $p = $null
        if ($null -ne $ParserReport) { $p = Read-RParser $ParserReport $ctx }
        $md = Build-RMarkdown $r $ctx $p
        Assert-RSafeText $md
        if (-not ($md.StartsWith($script:MarkdownTitle, [StringComparison]::Ordinal) -and $md.EndsWith($script:MarkdownEndMarker, [StringComparison]::Ordinal))) { throw 'REPORT_INTERNAL_ERROR' }
    }
    catch {
        $m = [string]$_.Exception.Message
        if ($script:ErrorCatalog.Contains($m)) { $code = $m } else { $code = 'REPORT_INTERNAL_ERROR' }
        $md = $null
    }
    if ($null -ne $code) { return [ordered]@{ ok = $false; error_code = $code; error_ja = $script:ErrorCatalog[$code]; markdown = $null } }
    return [ordered]@{ ok = $true; error_code = $null; error_ja = $null; markdown = $md }
}

function ConvertTo-NikkeReportMarkdown {
    <#
      Pure. Returns the Japanese Markdown report, or throws exactly one code of Get-NikkeReportErrorCatalog.
    #>
    param(
        [Parameter(Mandatory = $true)] [AllowNull()] $AssessResult,
        [Parameter(Mandatory = $true)] $AssessCatalog,
        [Parameter(Mandatory = $true)] $AssessEnum,
        [Parameter(Mandatory = $true)] $Ledger,
        [AllowNull()] $ParserReport
    )
    $res = Invoke-NikkeReportBuild -AssessResult $AssessResult -AssessCatalog $AssessCatalog -AssessEnum $AssessEnum -Ledger $Ledger -ParserReport $ParserReport
    if ($res.ok -eq $true) { return $res.markdown }
    throw ([string]$res.error_code)
}

Export-ModuleMember -Function ConvertTo-NikkeReportMarkdown, Invoke-NikkeReportBuild, Get-NikkeReportErrorCatalog, Get-NikkeReportInfo, Get-NikkeReportLabelCatalog
