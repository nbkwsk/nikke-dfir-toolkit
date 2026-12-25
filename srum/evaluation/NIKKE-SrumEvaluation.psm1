#Requires -Version 5.1
<#
  NIKKE DFIR - SRE-1: SRUM traffic x infection-trace evaluation (pure functions, synthetic input only).

  Scope : SRE-1 only (see srum/evaluation/README.md). Internal contract 'nikke-srum-eval-input/sre1-0.2'
          (r1: SRE-R01..R07). NOT a connection contract with SRUM A / B0 / Core; SRE-2 decides the real mapping.
  Refs  : srum/analysis/NIKKE-SrumAnalysis.ps1 @ a1b21df (read only), parser/docs/Q05_X3_Attribution_Design_Draft_v0.2.md,
          assess/config/ioc-ledger.json, assess/src/Assess.psm1 (enums).

  PURITY CONTRACT: no file, registry, network, process or environment access. The input is an in-memory object.
  Output strings come only from closed enums, validated aliases (APP_nn / ACC_nn / SR_nnnn / FD_nnnn), ledger
  finding codes and the fixed Japanese catalog below. No input string is copied unless it matched one of those.
  The result is PRIVATE / local only (it holds byte counts). It is not a risk score and not an evidence grade;
  it never changes an Assess finding, grade, exfiltration level or recommendation, and it never enables
  P4-04, X3 or X4.
#>
Set-StrictMode -Version 2.0

$script:EngineVersion  = '0.6.1-sre3r1'                        # SRE-3-R1: R13 F-only preparation skipped on unconfirmed UTC (output contract unchanged)
$script:InputContract  = 'nikke-srum-eval-input/sre2-0.5'      # SRE-2d (R22): sre2-0.4 + required srum_time_basis (unchanged in SRE-3)
$script:OutputContract = 'nikke-srum-eval-output/sre3-0.6'     # SRE-3 (R25): + srum_time_basis, + statements.conditional_observations (OBS_*)
# SRE-3 (R25): with srum_time_basis 'utc_unconfirmed' a statement that rests on the overlap (or the absence of an overlap)
# of SRUM record intervals with the focus window is NOT a confirmed fact: it goes to statements.conditional_observations
# as the matching OBS_*_TIME_UNCONFIRMED text. F is then not evaluated at all (evaluation_state 'not_evaluable', no scan).
# With 'utc_confirmed' the output is the same as sre2-0.5 apart from the two new keys.
$script:TimeFactObs = @{
    FACT_UNATTRIBUTED      = 'OBS_UNATTRIBUTED_TIME_UNCONFIRMED'
    FACT_NAME_ONLY         = 'OBS_NAME_ONLY_TIME_UNCONFIRMED'
    FACT_TARGET_SENT       = 'OBS_TARGET_SENT_TIME_UNCONFIRMED'
    FACT_NO_TARGET_RECORDS = 'OBS_NO_TARGET_RECORDS_TIME_UNCONFIRMED'
    FACT_TARGET_SENT_ZERO  = 'OBS_TARGET_SENT_ZERO_TIME_UNCONFIRMED'
}

# \z (not $): '$' would also match before a trailing newline.
$script:UtcPattern    = '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,7})?Z\z'
# SRE-R10-R2: canonical aliases (at least 2 digits, no extra leading zero): APP_01..APP_09, APP_10..APP_99999.
# One string per number, so the same app / account can never appear under two spellings (APP_1 / APP_01 / APP_001).
$script:AppRefPattern = '^APP_(0[1-9]|[1-9][0-9]{1,4})\z'
$script:AccRefPattern = '^ACC_(0[1-9]|[1-9][0-9]{1,4})\z'
$script:RecIdPattern  = '^SR_[0-9]{4,6}\z'
$script:FndIdPattern  = '^FD_[0-9]{4,6}\z'

# Provisional evaluation window for F: [event, event + 10 min). Borrowed from the Q-05 v0.2 sec. 3.5 strict window
# value only; it is NOT the Q-05 X3 correlation and proves no process, session or order (SRE-R06).
$script:AlignWindowTicks = [TimeSpan]::FromMinutes(10).Ticks
$script:MaxRecords  = 500000
$script:MaxFindings = 5000
# SRE-R10 processing limits. Over a limit the affected part is NOT evaluated and says so (never "not found").
$script:MaxErrors   = 1000    # error objects kept in validation.errors; validation.errors_total counts all
$script:MaxPairs    = 20000   # finding x C-bucket combinations per category (D, E, F), checked before evaluation
# SRE-R10-R1 (F): over a limit F is NOT evaluated (evaluation_state = limit_exceeded); nothing partial is returned.
$script:MaxFScan    = 2000000 # records examined by the F time check (whole F)
$script:MaxFPairIds = 1000    # record ids kept for one F pair
$script:MaxFIds     = 50000   # record ids kept over all F pairs
# SRE-R10-R2: explicit caps on distinct apps / accounts (input rejected above them, never truncated)
$script:MaxApps     = 20000
$script:MaxAccounts = 10000

$script:Enum = @{
    case_link          = @('verified', 'user_reported', 'unconfirmed', 'mismatch')
    preservation       = @('complete', 'partial', 'not_acquired', 'failed', 'not_evaluated')
    db_read            = @('parsed', 'partially_parsed', 'parse_failed', 'unsupported', 'not_acquired', 'not_evaluated')
    attribution        = @('complete', 'partial', 'failed', 'not_evaluated')
    focus_coverage     = @('covered', 'gap_in_records', 'outside_retention', 'not_evaluated')
    finding_match      = @('available', 'partial', 'unavailable', 'not_evaluated')
    app_relation       = @('path_verified', 'name_only', 'unverified_candidate', 'unrelated', 'unknown')
    attribution_state  = @('resolved', 'unresolved')
    finding_status     = @('detected', 'not_detected', 'indeterminate')
    evidence_grade     = @('E1', 'E2', 'E3', 'E4')
    proposition_status = @('unknown', 'none_observed', 'suspected', 'probable', 'observed')
    time_basis         = @('event_utc', 'file_metadata_utc', 'record_local_assumed', 'inferred_year_local', 'unavailable')
    evidence_integrity = @('verified', 'case_only', 'unverified')
    srum_time_basis    = @('utc_confirmed', 'utc_unconfirmed')   # R22: SRUM record times confirmed as UTC or not (U-5)
}
$script:StatusRank = @{ unknown = 0; none_observed = 1; suspected = 2; probable = 3; observed = 4 }
$script:GradeRank  = @{ E1 = 1; E2 = 2; E3 = 3; E4 = 4 }
$script:GradeStatusCap = @{ E1 = 'suspected'; E2 = 'suspected'; E3 = 'probable'; E4 = 'observed' }

# Every finding_code of assess/config/ioc-ledger.json (0.1.0-sprintA): ledger max_grade, max_status, SRE class, stage.
# No code or grade is added and the ledger is not changed. SRE classes (SRE-R03 / R05):
#   infection_strong    may support D; unconditional only at E3+ / probable+ / integrity verified|case_only
#   infection_limited   D only as a conditional inference (start failure after init, persistence remnants)
#   collection_name     collection file NAME only: D/E conditional, never F
#   collection_support  collection support code: "supported" only at E3+ / probable+ / verified|case_only, else limited
#   supplementary       attack-related but weak (request only, magic only, raw string, HSTS/DNS/WFP, exposure,
#                       cleanup traces): kept as observed facts, never a basis for D-F on its own
#   not_used            baseline, official cleanup, P4-04 (deferred), upload / content records (X3/X4 disabled)
# Stages keep payload request/download, agent stage/init/start/start-failure, persistence install/load apart.
# The test harness checks this table against the ledger file.
$script:Ledger = [ordered]@{
    HTTP_CACHE_JS_BODY_HASH_MATCH             = @('E4', 'observed',  'supplementary',      'exposure')
    LAUNCHER_JS_NAME_ONLY                     = @('E1', 'suspected', 'not_used',           'baseline')
    CODE_CACHE_KNOWN_NAME                     = @('E2', 'suspected', 'supplementary',      'exposure')
    CODE_CACHE_KEY_VERIFIED                   = @('E3', 'probable',  'supplementary',      'exposure')
    HSTS_INSIGHTJS_COM                        = @('E2', 'suspected', 'supplementary',      'exposure')
    HSTS_INSIGHTJS_ORG                        = @('E2', 'suspected', 'supplementary',      'exposure')
    DNS_CACHE_IOC_DOMAIN                      = @('E1', 'suspected', 'supplementary',      'exposure')
    DNS_HOSTS_STATIC_ENTRY                    = @('E1', 'suspected', 'not_used',           'baseline')
    HSTS_ANALYTICS_INSIGHTJS_COM              = @('E2', 'suspected', 'supplementary',      'c2_contact')
    C2_TRAFFIC_RECORD_DIRECT                  = @('E4', 'observed',  'infection_strong',   'c2_contact')
    WFP_CONNECTION_ALLOWED_IOC_IP             = @('E2', 'suspected', 'supplementary',      'c2_contact')
    TINYGET_BUNDLE_REQUEST_ONLY               = @('E2', 'suspected', 'supplementary',      'payload_request')
    TINYGET_BUNDLE_DOWNLOAD_SUCCESS           = @('E3', 'probable',  'infection_strong',   'payload_download')
    PAYLOAD_KNOWN_HASH                        = @('E4', 'observed',  'infection_strong',   'payload_download')
    LUAJIT_MAGIC_ONLY                         = @('E2', 'suspected', 'supplementary',      'payload_download')
    K2F_AGENT_STATE_RAW_STRING                = @('E2', 'suspected', 'supplementary',      'agent_stage_reached')
    K2F_AGENT_STATE_KEY_VALID                 = @('E3', 'probable',  'infection_strong',   'agent_stage_reached')
    K2F_CHAN_REGISTERED                       = @('E4', 'observed',  'infection_strong',   'agent_initialization')
    AGENT_STARTED_SAME_SESSION                = @('E4', 'observed',  'infection_strong',   'agent_started')
    STARTUP_FAILED_EIO_SAME_SESSION           = @('E4', 'observed',  'infection_limited',  'agent_start_failed')
    HKCU_COM_POINTS_TO_SUSPICIOUS_DLL         = @('E3', 'probable',  'infection_strong',   'persistence_install')
    PEH_64HEX_DLL_PRESENT                     = @('E3', 'probable',  'infection_strong',   'persistence_install')
    PEH_64HEX_DLL_KNOWN_HASH                  = @('E4', 'observed',  'infection_strong',   'persistence_install')
    CHROME_PEH_FOLDER_ONLY                    = @('E1', 'suspected', 'not_used',           'baseline')
    COM_CLSID_DEFAULT_EMPTY                   = @('E2', 'suspected', 'supplementary',      'cleanup')
    DLL_OLD_REMNANT                           = @('E2', 'suspected', 'supplementary',      'cleanup')
    COM_REMNANTS_CORRELATED                   = @('E3', 'suspected', 'infection_limited',  'persistence_install')
    DLL_LOAD_EVENT_RELIABLE                   = @('E4', 'observed',  'infection_strong',   'persistence_load')
    K2F_BCREDS_NAME_IN_TARGET_TEMP            = @('E2', 'suspected', 'collection_name',    'collection')
    K2F_BCREDS_VERIFIED_TEMP                  = @('E3', 'probable',  'collection_support', 'collection')
    K2F_BCREDS_USN_RECORD                     = @('E3', 'probable',  'collection_support', 'collection')
    K2F_BCREDS_NAME_OUTSIDE_TEMP              = @('E1', 'suspected', 'not_used',           'baseline')
    K2F_SCREEN_OR_KEYSCAN_NAME_IN_TARGET_TEMP = @('E2', 'suspected', 'collection_name',    'collection')
    SRUM_BYTES_SENT_ANOMALY                   = @('E1', 'suspected', 'not_used',           'srum_volume')
    UPLOAD_RECORD_DESTINATION_IDENTIFIED      = @('E3', 'probable',  'not_used',           'upload_record')
    EXFIL_CONTENT_RELIABLE_RECORD             = @('E4', 'observed',  'not_used',           'content_record')
    OFFICIAL_CLEANUP_HISTORY                  = @('E3', 'probable',  'not_used',           'official_cleanup')
}
# Fixed condition code for infection_limited codes.
$script:LimitedReason = @{ STARTUP_FAILED_EIO_SAME_SESSION = 'AGENT_START_FAILED_NOT_STARTED'; COM_REMNANTS_CORRELATED = 'PERSISTENCE_REMNANT_ONLY' }

# ---------------------------------------------------------------- fixed Japanese catalog (message IDs)
$script:Msg = @{
    CAT_A = 'A：SRUMの記録を評価できない（未取得、解析失敗、入力不正など）。通信量について推察できない。'
    CAT_B = 'B：通信記録はあるが、NIKKE関連アプリへの帰属を確認できない通信量がある。この通信量を対象と無関係とは判断しない。'
    CAT_C = 'C：NIKKE関連と確認されたアプリの送信量の記録がある。ただし、正常な通信と不正な通信は区別できない。'
    CAT_D = 'D：感染に関連する痕跡があり、関連アプリの送信量の記録もある。攻撃に関連した送信の可能性を否定できない。'
    CAT_E = 'E：情報収集に関連する痕跡があり、関連アプリの送信量の記録もある。ただし、実際の収集と送信の対応関係は確認されていない。'
    CAT_F = 'F：情報収集を裏付ける所見と送信量の記録について、端末・対象アカウント・アプリ・信頼できる時刻の整合がある。外部送信を疑う補助的な根拠となるが、流出を確定するものではない。'
    CAT_NONE = '評価できた範囲では、A〜Fのいずれの区分も成立しなかった。これは安全や未感染を示さない。'
    COND_USER_REPORTED = 'この推察は、SRUMの記録とB0ケースが同じ端末のものであるという利用者の申告を前提とした条件付きの説明である。'
    COND_COLLECTION_NAME_ONLY = '情報収集の痕跡はファイル名の一致だけ、または裏付けとして十分な等級・状態・完全性を持たない所見であり、実際の収集を裏付けるものではない。'
    COND_LINK_UNCONFIRMED = '所見と通信記録の間で、アカウント・アプリ・時刻の対応の一部が確認できていない条件付きの推察である。'
    COND_FINDING_LIMITED = '根拠の所見は、等級・状態・完全性が限定的であるか、起動の失敗や永続化の残骸など限定的な事象を示すものであり、条件付きの推察である。'
    FACT_EVALUATED = 'SRUMの通信記録を評価の入力として受け取った。'
    FACT_TARGET_SENT = 'NIKKE関連と確認されたアプリについて、重点期間と重なる記録区間に送信量の記録がある。'
    FACT_UNATTRIBUTED = 'アプリに帰属できない通信記録が、重点期間と重なる記録区間にある。'
    FACT_NAME_ONLY = '名称だけが一致する、または関連が未確認のアプリの通信記録が、重点期間と重なる記録区間にある。'
    FACT_INFECTION_FINDING = '既存の解析で、攻撃に関連する所見が検出されている。'
    FACT_SUPPLEMENTARY_FINDING = '既存の解析で、攻撃に関連する補助的な所見（取得要求、弱い接触や露出の痕跡、削除の痕跡など）が検出されている。これらは単独ではD以上の根拠にしない。'
    FACT_COLLECTION_NAME_ONLY = '既存の解析で、情報収集に関連するファイル名の一致が検出されている（ファイル名の一致だけでは収集の成功を示さない）。'
    FACT_COLLECTION_LIMITED = '既存の解析で、情報収集に関連する所見が検出されているが、等級・状態・完全性が十分でないため、収集の裏付けとはしない。'
    FACT_COLLECTION_SUPPORTED = '既存の解析で、情報収集を裏付ける所見（E3以上・probable以上、完全性の条件を満たす）が検出されている。'
    FACT_TIME_ALIGNED = '信頼できるUTC時刻を持つ情報収集の所見について、その時刻から10分間の暫定的な評価窓、重点期間、同じアカウント・同じアプリのSRUM推定記録区間の3つが共通に重なる記録がある。これはQ-05の正式なX3相関の成立ではなく、同一プロセス・同一セッション・通信の順序を示さない。'
    FACT_NO_TARGET_RECORDS = '読み取った記録の範囲では、NIKKE関連と確認されたアプリの、重点期間と重なる記録はなかった。これは通信がなかったこと、または未感染であることを示さない。'
    FACT_TARGET_SENT_ZERO = 'NIKKE関連と確認されたアプリの、重点期間と重なる記録はあるが、送信量はすべて0として記録されている。これは通信がなかったこと、または未感染であることを示さない。'
    CANNOT_DEST = 'SRUMは送信先、送信内容、個別のプロセスを記録しないため、これらは確認できない。'
    CANNOT_TIME = 'SRUMの記録区間は推定であり、実際の通信時刻や、通信量の厳密な下限・上限は確認できない。'
    CANNOT_EXFIL = 'この評価だけでは、情報流出を確定できない。'
    CANNOT_ORDER = '同じ記録区間や評価窓に収集と通信が含まれていても、どちらが先に起きたかは確定できない。同じプロセス・同じセッションの通信であることも確認できない。'
    CANNOT_UNOBSERVED = '記録の欠落・保持期間外・カバレッジ未評価の時間帯の通信は確認できない。'
    CANNOT_UNATTRIBUTED = '帰属できない通信がNIKKE関連アプリによるものかどうかは確認できない。'
    CANNOT_TARGET_SENT_UNKNOWN = 'NIKKE関連と確認されたアプリの記録のうち、送信量が不明のものがあるため、送信量の有無は確認できない。'
    CANNOT_COLLECTION_NAME_ONLY = '情報収集のファイル名の一致や、裏付けとして不十分な所見だけでは、実際に情報が収集されたかどうかは確認できない。'
    CANNOT_MISMATCH_UNRELATED = 'アカウントやアプリが一致しない所見と通信の組み合わせは推察の根拠にしていないが、攻撃と無関係であることを示すものではない。'
    CANNOT_TIME_UNCONFIRMED = '信頼できるUTC時刻のない所見については、通信記録との時間的な対応は確認されていない。'
    CANNOT_CASE_UNCONFIRMED = 'SRUMの記録とB0ケースが同じ端末のものかどうか確認できていないため、感染痕跡との照合による推察は行わない。'
    CANNOT_CASE_MISMATCH = 'SRUMの記録とB0ケースの端末が一致しないため、感染痕跡との照合による推察は行わない。'
    CANNOT_FINDING_MATCH = '感染痕跡との照合ができないため、D〜Fの推察は行わない。'
    CANNOT_NOT_EVALUABLE = '評価不能のため、通信量の有無は確認できない。0バイトとは扱わない。'
    LIM_NOT_SCORE = '区分はリスクスコアや証拠等級ではない。既存のAssess判定（所見・等級・流出レベル・推奨対応）は変更しない。'
    LIM_P404 = 'P4-04（SRUM送信量の異常）とX3・X4の判定は有効にしていない。通信量の閾値や送受信の比による異常判定は行わない。'
    LIM_WINDOW_PROVISIONAL = '時刻の整合には、所見の時刻から10分間の暫定的な評価窓を使った。これは補足評価用の値であり、Q-05の正式な相関条件ではない。'
    LIM_PARTIAL_OVERLAP = '重点期間に一部だけ重なる記録区間の通信量は、按分せずに区別して保持した。'
    LIM_BYTES_UNKNOWN = '通信量が不明の記録がある。不明は0として扱っておらず、既知の値の合計とは区別している。'
    LIM_PRESERVATION_PARTIAL = '保全が不完全なセットからの評価である。'
    LIM_DB_PARTIAL = 'データベースの解析状態が「一部解析」である（読み取れない行があった場合と、IDを帰属できなかった場合のどちらも含み得る。ID帰属の状態は別の項目で示す）。観測された記録は保持したが、観測されなかったことは根拠にしない。'
    LIM_ATTRIBUTION_PARTIAL = 'AppId・UserIdの帰属が一部だけ完了している。'
    LIM_COVERAGE_GAP = '重点期間に記録の欠落がある。'
    LIM_COVERAGE_RETENTION = '重点期間の一部が記録の保持期間外である。'
    LIM_COVERAGE_NOT_EVALUATED = '重点期間の記録カバレッジは評価されていない。'
    LIM_FINDING_MATCH_PARTIAL = '感染痕跡との照合は一部だけ可能である。'
    LIM_FINDING_INTEGRITY_UNVERIFIED = '完全性が未検証の証拠に基づく所見を含む。この所見は確認済みの事実として扱わず、条件付きの推察にだけ使った。'
    LIM_CASE_ONLY_INTEGRITY = '完全性が「ケース内でのみ整合」（case_only）の所見を含む。外部のハッシュなどで検証済みという意味ではない。'
    LIM_FINDING_UNVERIFIED_REPORTED = '完全性が未検証の証拠に基づく所見の報告がある（参照の所見）。これらは確認済みの感染・情報収集の事実としては扱わない。推察に使った場合も条件付きに限る。'
    LIM_PAIR_LIMIT = '所見と通信記録の組み合わせ数が処理上限を超えたため、該当する区分の推察は行わなかった（制限付きの評価）。これはその区分に該当しないことを示さない。'
    LIM_F_LIMIT = 'Fの時刻の整合の評価で、調べる通信記録の数または保持する根拠IDの数が処理上限を超えたため、Fは評価しなかった（制限付きの評価）。これはFに該当しないことを示さない。他の区分の結果はそのまま有効である。'
    LIM_FINDINGS_NOT_USED = 'ベースライン、公式の削除履歴、外部の送信・内容の記録、P4-04の所見は、この評価では使用していない。'
    LIM_INPUT_INVALID = '入力の検証に失敗したため評価しなかった。'
    LIM_SRUM_UTC_UNCONFIRMED = 'SRUMの記録の時刻をUTCとして読むことは確認されていない（U-5）。重点期間との重複や記録区間は、この時刻の解釈を前提とした観測結果であり、確認済みの時刻の事実としては扱わない。感染痕跡との厳格な時刻の整合（F）は評価しない。'
    COND_SRUM_TIME_UNCONFIRMED = 'SRUMの記録の時刻がUTCとして確認されていないため、重点期間との重複に基づく推察は条件付きである。'
    # SRE-3 (R25): conditional observations (SRUM UTC reading unconfirmed). Not confirmed facts.
    OBS_UNATTRIBUTED_TIME_UNCONFIRMED      = 'アプリに帰属できない通信記録がある。SRUMの時刻をUTCとして読む前提では、その記録区間の一部は重点期間と重なる（時刻の解釈は未確認であり、確認済みの事実ではない）。'
    OBS_NAME_ONLY_TIME_UNCONFIRMED         = '名称だけが一致する、または関連が未確認のアプリの通信記録がある。SRUMの時刻をUTCとして読む前提では、その記録区間の一部は重点期間と重なる（時刻の解釈は未確認であり、確認済みの事実ではない）。'
    OBS_TARGET_SENT_TIME_UNCONFIRMED       = 'NIKKE関連と確認されたアプリの送信量の記録がある。SRUMの時刻をUTCとして読む前提では、その記録区間は重点期間と重なる（時刻の解釈は未確認であり、確認済みの事実ではない）。'
    OBS_NO_TARGET_RECORDS_TIME_UNCONFIRMED = 'SRUMの時刻をUTCとして読む前提では、NIKKE関連と確認されたアプリの、重点期間と重なる記録はなかった（時刻の解釈は未確認）。これは通信がなかったこと、または未感染であることを示さない。'
    OBS_TARGET_SENT_ZERO_TIME_UNCONFIRMED  = 'SRUMの時刻をUTCとして読む前提では、NIKKE関連と確認されたアプリの、重点期間と重なる記録の送信量はすべて0として記録されている（時刻の解釈は未確認）。これは通信がなかったこと、または未感染であることを示さない。'
}

# R23: ledger codes are matched ORDINALLY (the keys of an [ordered] table compare case-insensitively)
$script:LedgerCodeSet = [System.Collections.Generic.HashSet[string]]::new([string[]]@($script:Ledger.Keys), [StringComparer]::Ordinal)

# ---------------------------------------------------------------- helpers (pure)
function Test-SreObject($o) { return (($o -is [System.Collections.IDictionary]) -or ($o -is [System.Management.Automation.PSCustomObject])) }
function Test-SreHas($o, [string]$Name) {
    if ($o -is [System.Collections.IDictionary]) { return $o.Contains($Name) }
    if ($o -is [System.Management.Automation.PSCustomObject]) { return ($null -ne $o.PSObject.Properties[$Name]) }
    return $false
}
function Get-SreField($o, [string]$Name) {
    # ', $x' keeps a list as one object (PowerShell would otherwise unroll it on return).
    if (-not (Test-SreHas $o $Name)) { return $null }
    if ($o -is [System.Collections.IDictionary]) { return , $o[$Name] }
    return , $o.PSObject.Properties[$Name].Value
}
function Test-SreEnum([string]$Kind, $v) { return (($v -is [string]) -and ($script:Enum[$Kind] -ccontains $v)) }
function Test-SreAlias($v, [string]$Pattern) { return (($v -is [string]) -and ($v -cmatch $Pattern)) }
function Test-SreList($v) { return (($null -ne $v) -and ($v -is [System.Collections.IList]) -and -not ($v -is [string])) }

function ConvertFrom-SreUtc($v) {
    # Returns UTC ticks, or $null when the value is not a strict UTC string that round-trips to a real instant.
    if (-not (Test-SreAlias $v $script:UtcPattern)) { return $null }
    $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
    $d = [DateTime]::MinValue
    if (-not [DateTime]::TryParse($v, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$d)) { return $null }
    return $d.Ticks
}

function ConvertTo-SreBytes($v) {
    # Byte count: $null = unknown (kept apart from 0). Only integer types; negative / non-integer / too large = invalid.
    if ($null -eq $v) { return @{ Ok = $true; Known = $false; Value = [long]0 } }
    foreach ($t in @([byte], [int16], [uint16], [int32], [uint32], [int64])) {
        if ($v -is $t) {
            if ($v -lt 0) { return @{ Ok = $false; Known = $false; Value = [long]0 } }
            return @{ Ok = $true; Known = $true; Value = [long]$v }
        }
    }
    if ($v -is [uint64]) {
        if ($v -gt [uint64][long]::MaxValue) { return @{ Ok = $false; Known = $false; Value = [long]0 } }
        return @{ Ok = $true; Known = $true; Value = [long]$v }
    }
    return @{ Ok = $false; Known = $false; Value = [long]0 }
}

function Add-SreChecked([long]$a, [long]$b) {
    # Both are non-negative. Returns $null on overflow (PowerShell would silently widen to double).
    if ($a -gt ([long]::MaxValue - $b)) { return $null }
    return [long]($a + $b)
}

# Per-direction byte accumulator (SRE-R04): known total, known / unknown / known-zero record counts.
function New-SreDir { return @{ total = [long]0; known = 0; unknown = 0; zero = 0 } }
function New-SreAcc { return @{ records = 0; sent = (New-SreDir); recvd = (New-SreDir) } }
function Add-SreDir($D, [bool]$Known, [long]$V) {
    if (-not $Known) { $D.unknown++; return $true }
    $s = Add-SreChecked $D.total $V; if ($null -eq $s) { return $false }
    $D.total = $s; $D.known++; if ($V -eq 0) { $D.zero++ }
    return $true
}
function Add-SreToAcc($Acc, $Rec) {
    $Acc.records++
    if (-not (Add-SreDir $Acc.sent $Rec.SentKnown $Rec.Sent)) { return $false }
    return (Add-SreDir $Acc.recvd $Rec.RecvdKnown $Rec.Recvd)
}
function Get-SreDirState($D, [int]$Records) {
    if ($Records -eq 0) { return 'no_records' }
    if ($D.unknown -eq 0) { return 'all_known' }
    if ($D.known -eq 0) { return 'all_unknown' }
    return 'mixed'
}
function ConvertTo-SreDirOut($D, [int]$Records) {
    # known_total is null when no value is known, so "all unknown" can never be read as 0 bytes.
    $tot = $null; if ($D.known -gt 0) { $tot = [long]$D.total }
    return [pscustomobject][ordered]@{
        state = (Get-SreDirState $D $Records); known_total = $tot; known_records = [int]$D.known
        unknown_records = [int]$D.unknown; known_zero_records = [int]$D.zero
    }
}
function ConvertTo-SreAccOut($Acc) {
    return [pscustomobject][ordered]@{ records = [int]$Acc.records; sent = (ConvertTo-SreDirOut $Acc.sent $Acc.records); recvd = (ConvertTo-SreDirOut $Acc.recvd $Acc.records) }
}

function Get-SreSortedUnique($Items) {
    # Ordinal sort + de-duplication of alias strings (deterministic, culture independent; HashSet, SRE-R07).
    $h = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($x in @($Items)) { if ($x -is [string]) { [void]$h.Add($x) } }
    $a = [string[]]::new($h.Count); $h.CopyTo($a); [Array]::Sort($a, [StringComparer]::Ordinal); return , $a
}

function New-SreStatement([string]$Id, $Refs) {
    if (-not $script:Msg.ContainsKey($Id)) { throw 'SRE_MSG_ID_UNKNOWN' }
    return [pscustomobject][ordered]@{ msg_id = $Id; text = $script:Msg[$Id]; refs = (Get-SreSortedUnique $Refs) }
}

# ---------------------------------------------------------------- input validation
function Read-SreInput($In) {
    # SRE-R10: every error is counted; only the first MaxErrors are kept as objects (explicitly flagged, never silent).
    $err = [System.Collections.Generic.List[object]]::new()
    $errTotal = @{ n = 0 }
    $E = { param([string]$Code, [int]$Index) $errTotal.n++; if ($err.Count -lt $script:MaxErrors) { $err.Add([pscustomobject][ordered]@{ code = $Code; index = $Index }) } }

    if (-not (Test-SreObject $In)) { & $E 'INPUT_NOT_OBJECT' -1; return @{ Errors = $err; ErrorsTotal = $errTotal.n } }
    if ((Get-SreField $In 'contract') -cne $script:InputContract) { & $E 'CONTRACT_UNSUPPORTED' -1 }

    $focus = Get-SreField $In 'focus'
    $fs = $null; $fe = $null
    if (-not (Test-SreObject $focus)) { & $E 'FOCUS_MISSING' -1 }
    else {
        $fs = ConvertFrom-SreUtc (Get-SreField $focus 'start_utc'); $fe = ConvertFrom-SreUtc (Get-SreField $focus 'end_utc')
        if (($null -eq $fs) -or ($null -eq $fe)) { & $E 'FOCUS_TIME_INVALID' -1 }
        elseif ($fs -ge $fe) { & $E 'FOCUS_ORDER_INVALID' -1 }
    }

    $caseLink = Get-SreField $In 'case_link'
    if (-not (Test-SreEnum 'case_link' $caseLink)) { & $E 'CASE_LINK_INVALID' -1 }
    $srumTb = Get-SreField $In 'srum_time_basis'
    if (-not (Test-SreEnum 'srum_time_basis' $srumTb)) { & $E 'SRUM_TIME_BASIS_INVALID' -1 }

    $comp = Get-SreField $In 'completeness'
    $c = @{}
    if (-not (Test-SreObject $comp)) { & $E 'COMPLETENESS_MISSING' -1 }
    else {
        foreach ($k in @('preservation', 'db_read', 'attribution', 'focus_coverage', 'finding_match')) {
            $v = Get-SreField $comp $k
            if (Test-SreEnum $k $v) { $c[$k] = $v } else { & $E ('COMPLETENESS_' + $k.ToUpperInvariant() + '_INVALID') -1 }
        }
    }

    $apps = @{}
    $appList = Get-SreField $In 'apps'
    if (-not (Test-SreList $appList)) { & $E 'APPS_NOT_LIST' -1 }
    elseif ($appList.Count -gt $script:MaxApps) { & $E 'APPS_TOO_MANY' -1 }
    else {
        for ($i = 0; $i -lt $appList.Count; $i++) {
            $a = $appList[$i]
            if (-not (Test-SreObject $a)) { & $E 'APP_NOT_OBJECT' $i; continue }
            $ref = Get-SreField $a 'app_ref'; $rel = Get-SreField $a 'nikke_relation'
            if (-not (Test-SreAlias $ref $script:AppRefPattern)) { & $E 'APP_REF_INVALID' $i; continue }
            if (-not (Test-SreEnum 'app_relation' $rel)) { & $E 'APP_RELATION_INVALID' $i; continue }
            if ($apps.ContainsKey($ref)) { & $E 'APP_REF_DUPLICATE' $i; continue }
            $apps[$ref] = $rel
        }
    }

    $attrUsable = $c.ContainsKey('attribution') -and (@('complete', 'partial') -ccontains $c['attribution'])
    $attrComplete = $c.ContainsKey('attribution') -and ($c['attribution'] -ceq 'complete')

    $recs = [System.Collections.Generic.List[object]]::new()
    $recList = Get-SreField $In 'records'
    if (-not (Test-SreList $recList)) { & $E 'RECORDS_NOT_LIST' -1 }
    elseif ($recList.Count -gt $script:MaxRecords) { & $E 'RECORDS_TOO_MANY' -1 }
    else {
        $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        # SRE-R10: the per-row checks below are the SAME rules as Get-SreField / Test-SreAlias / Test-SreEnum /
        # ConvertFrom-SreUtc / ConvertTo-SreBytes, written inline because a PowerShell 5.1 function call per field
        # dominated the cost. Nothing is skipped; the equivalence with the helper version is tested (N10).
        $enAttr = $script:Enum['attribution_state']
        $utcP = $script:UtcPattern; $recP = $script:RecIdPattern; $appP = $script:AppRefPattern; $accP = $script:AccRefPattern
        $inv = [System.Globalization.CultureInfo]::InvariantCulture
        $sty = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
        $dt = [DateTime]::MinValue
        for ($i = 0; $i -lt $recList.Count; $i++) {
            $r = $recList[$i]
            $id = $null; $vs = $null; $ve = $null; $aa = $null; $ar = $null; $ca = $null; $cr = $null; $vbs = $null; $vbr = $null
            if ($r -is [System.Collections.IDictionary]) {
                if ($r.Contains('record_id')) { $id = $r['record_id'] }
                if ($r.Contains('interval_start_utc')) { $vs = $r['interval_start_utc'] }
                if ($r.Contains('interval_end_utc')) { $ve = $r['interval_end_utc'] }
                if ($r.Contains('app_attribution')) { $aa = $r['app_attribution'] }
                if ($r.Contains('app_ref')) { $ar = $r['app_ref'] }
                if ($r.Contains('account_attribution')) { $ca = $r['account_attribution'] }
                if ($r.Contains('account_ref')) { $cr = $r['account_ref'] }
                $hasBs = $r.Contains('bytes_sent'); if ($hasBs) { $vbs = $r['bytes_sent'] }
                $hasBr = $r.Contains('bytes_recvd'); if ($hasBr) { $vbr = $r['bytes_recvd'] }
            }
            elseif ($r -is [System.Management.Automation.PSCustomObject]) {
                $pp = $r.PSObject.Properties
                $x = $pp['record_id']; if ($null -ne $x) { $id = $x.Value }
                $x = $pp['interval_start_utc']; if ($null -ne $x) { $vs = $x.Value }
                $x = $pp['interval_end_utc']; if ($null -ne $x) { $ve = $x.Value }
                $x = $pp['app_attribution']; if ($null -ne $x) { $aa = $x.Value }
                $x = $pp['app_ref']; if ($null -ne $x) { $ar = $x.Value }
                $x = $pp['account_attribution']; if ($null -ne $x) { $ca = $x.Value }
                $x = $pp['account_ref']; if ($null -ne $x) { $cr = $x.Value }
                $x = $pp['bytes_sent']; $hasBs = ($null -ne $x); if ($hasBs) { $vbs = $x.Value }
                $x = $pp['bytes_recvd']; $hasBr = ($null -ne $x); if ($hasBr) { $vbr = $x.Value }
            }
            else { & $E 'RECORD_NOT_OBJECT' $i; continue }
            $ok = $true
            if (-not (($id -is [string]) -and ($id -cmatch $recP))) { & $E 'RECORD_ID_INVALID' $i; $ok = $false }
            elseif (-not $seen.Add($id)) { & $E 'RECORD_ID_DUPLICATE' $i; $ok = $false }
            $rs = $null; $re = $null
            if (($vs -is [string]) -and ($vs -cmatch $utcP) -and [DateTime]::TryParse($vs, $inv, $sty, [ref]$dt)) { $rs = $dt.Ticks }
            if (($ve -is [string]) -and ($ve -cmatch $utcP) -and [DateTime]::TryParse($ve, $inv, $sty, [ref]$dt)) { $re = $dt.Ticks }
            if (($null -eq $rs) -or ($null -eq $re)) { & $E 'RECORD_TIME_INVALID' $i; $ok = $false }
            elseif ($rs -ge $re) { & $E 'RECORD_INTERVAL_ORDER_INVALID' $i; $ok = $false }
            if (-not (($aa -is [string]) -and ($enAttr -ccontains $aa))) { & $E 'RECORD_APP_ATTRIBUTION_INVALID' $i; $ok = $false }
            elseif ($aa -ceq 'resolved') {
                if (-not (($ar -is [string]) -and ($ar -cmatch $appP))) { & $E 'RECORD_APP_REF_INVALID' $i; $ok = $false }
                elseif (-not $apps.ContainsKey($ar)) { & $E 'RECORD_APP_REF_UNKNOWN' $i; $ok = $false }
                elseif (-not $attrUsable) { & $E 'RECORD_ATTRIBUTION_CONTRADICTS_COMPLETENESS' $i; $ok = $false }
            }
            elseif ($null -ne $ar) { & $E 'RECORD_APP_REF_WITHOUT_ATTRIBUTION' $i; $ok = $false }
            elseif ($attrComplete) { & $E 'ATTRIBUTION_COMPLETE_WITH_UNRESOLVED' $i; $ok = $false }   # SRE-R04: reject, never treat as complete
            if (-not (($ca -is [string]) -and ($enAttr -ccontains $ca))) { & $E 'RECORD_ACCOUNT_ATTRIBUTION_INVALID' $i; $ok = $false }
            elseif ($ca -ceq 'resolved') {
                if (-not (($cr -is [string]) -and ($cr -cmatch $accP))) { & $E 'RECORD_ACCOUNT_REF_INVALID' $i; $ok = $false }
                elseif (-not $attrUsable) { & $E 'RECORD_ATTRIBUTION_CONTRADICTS_COMPLETENESS' $i; $ok = $false }
            }
            elseif ($null -ne $cr) { & $E 'RECORD_ACCOUNT_REF_WITHOUT_ATTRIBUTION' $i; $ok = $false }
            elseif ($attrComplete) { & $E 'ATTRIBUTION_COMPLETE_WITH_UNRESOLVED' $i; $ok = $false }
            # bytes: null = unknown; int32 / int64 fast path, every other type through ConvertTo-SreBytes
            if ($null -eq $vbs) { $bsOk = $true; $bsK = $false; $bsV = [long]0 }
            elseif (($vbs -is [int32]) -or ($vbs -is [int64])) { if ($vbs -lt 0) { $bsOk = $false; $bsK = $false; $bsV = [long]0 } else { $bsOk = $true; $bsK = $true; $bsV = [long]$vbs } }
            else { $t = ConvertTo-SreBytes $vbs; $bsOk = $t.Ok; $bsK = $t.Known; $bsV = $t.Value }
            if ($null -eq $vbr) { $brOk = $true; $brK = $false; $brV = [long]0 }
            elseif (($vbr -is [int32]) -or ($vbr -is [int64])) { if ($vbr -lt 0) { $brOk = $false; $brK = $false; $brV = [long]0 } else { $brOk = $true; $brK = $true; $brV = [long]$vbr } }
            else { $t = ConvertTo-SreBytes $vbr; $brOk = $t.Ok; $brK = $t.Known; $brV = $t.Value }
            if (-not ($hasBs -and $hasBr)) { & $E 'RECORD_BYTES_FIELD_MISSING' $i; $ok = $false }
            if (-not $bsOk) { & $E 'RECORD_BYTES_SENT_INVALID' $i; $ok = $false }
            if (-not $brOk) { & $E 'RECORD_BYTES_RECVD_INVALID' $i; $ok = $false }
            if (-not $ok) { continue }
            $appRes = ($aa -ceq 'resolved'); $accRes = ($ca -ceq 'resolved')
            if (-not $appRes) { $ar = $null }
            if (-not $accRes) { $cr = $null }
            $recs.Add([pscustomobject]@{
                    Id = $id; Start = [long]$rs; End = [long]$re; AppRes = $appRes; App = $ar; AccRes = $accRes; Acc = $cr
                    SentKnown = $bsK; Sent = $bsV; RecvdKnown = $brK; Recvd = $brV
                })
        }
    }

    $fnd = [System.Collections.Generic.List[object]]::new()
    $fList = Get-SreField $In 'findings'
    if (-not (Test-SreList $fList)) { & $E 'FINDINGS_NOT_LIST' -1 }
    elseif ($fList.Count -gt $script:MaxFindings) { & $E 'FINDINGS_TOO_MANY' -1 }
    else {
        $seenF = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        # SRE-R10: same inline field access as for records (rules unchanged).
        $fnames = @('finding_id', 'finding_code', 'finding_status', 'evidence_grade', 'proposition_status', 'time_basis', 'observed_time_utc',
            'account_attribution', 'account_ref', 'app_attribution', 'app_ref', 'evidence_integrity')
        for ($i = 0; $i -lt $fList.Count; $i++) {
            $f = $fList[$i]
            $fv = @{}
            if ($f -is [System.Collections.IDictionary]) { foreach ($n in $fnames) { if ($f.Contains($n)) { $fv[$n] = $f[$n] } else { $fv[$n] = $null } } }
            elseif ($f -is [System.Management.Automation.PSCustomObject]) { $pp = $f.PSObject.Properties; foreach ($n in $fnames) { $x = $pp[$n]; if ($null -ne $x) { $fv[$n] = $x.Value } else { $fv[$n] = $null } } }
            else { & $E 'FINDING_NOT_OBJECT' $i; continue }
            $ok = $true
            $id = $fv['finding_id']
            if (-not (Test-SreAlias $id $script:FndIdPattern)) { & $E 'FINDING_ID_INVALID' $i; $ok = $false }
            elseif (-not $seenF.Add($id)) { & $E 'FINDING_ID_DUPLICATE' $i; $ok = $false }
            $code = $fv['finding_code']
            $led = $null
            if (($code -is [string]) -and $script:LedgerCodeSet.Contains($code)) { $led = $script:Ledger[$code] } else { & $E 'FINDING_CODE_UNKNOWN' $i; $ok = $false }
            $fs2 = $fv['finding_status']; $gr = $fv['evidence_grade']; $ps = $fv['proposition_status']
            if (-not (Test-SreEnum 'finding_status' $fs2)) { & $E 'FINDING_STATUS_INVALID' $i; $ok = $false }
            if (-not (Test-SreEnum 'proposition_status' $ps)) { & $E 'FINDING_PROPOSITION_STATUS_INVALID' $i; $ok = $false }
            if (($null -ne $gr) -and -not (Test-SreEnum 'evidence_grade' $gr)) { & $E 'FINDING_GRADE_INVALID' $i; $ok = $false }
            if ($ok) {
                $consistent = $false
                switch -CaseSensitive ($fs2) {
                    'detected'      { $consistent = (($null -ne $gr) -and ($script:StatusRank[$ps] -ge 2) -and ($script:StatusRank[$ps] -le $script:StatusRank[$script:GradeStatusCap[$gr]])) }
                    'not_detected'  { $consistent = (($null -eq $gr) -and (@('none_observed', 'unknown') -ccontains $ps)) }
                    'indeterminate' { $consistent = (($null -eq $gr) -and ($ps -ceq 'unknown')) }
                }
                if (-not $consistent) { & $E 'FINDING_STATUS_GRADE_INCONSISTENT' $i; $ok = $false }
                elseif (($null -ne $gr) -and (($script:GradeRank[$gr] -gt $script:GradeRank[$led[0]]) -or ($script:StatusRank[$ps] -gt $script:StatusRank[$led[1]]))) { & $E 'FINDING_ABOVE_LEDGER_CAP' $i; $ok = $false }
            }
            $tb = $fv['time_basis']; $tv = $fv['observed_time_utc']; $tt = $null
            if (-not (Test-SreEnum 'time_basis' $tb)) { & $E 'FINDING_TIME_BASIS_INVALID' $i; $ok = $false }
            elseif ($null -ne $tv) { $tt = ConvertFrom-SreUtc $tv; if ($null -eq $tt) { & $E 'FINDING_TIME_INVALID' $i; $ok = $false } }
            elseif ($tb -ceq 'event_utc') { & $E 'FINDING_EVENT_TIME_MISSING' $i; $ok = $false }
            $ca = $fv['account_attribution']; $cr = $fv['account_ref']
            if (-not (Test-SreEnum 'attribution_state' $ca)) { & $E 'FINDING_ACCOUNT_ATTRIBUTION_INVALID' $i; $ok = $false }
            elseif (($ca -ceq 'resolved') -and -not (Test-SreAlias $cr $script:AccRefPattern)) { & $E 'FINDING_ACCOUNT_REF_INVALID' $i; $ok = $false }
            elseif (($ca -ceq 'unresolved') -and ($null -ne $cr)) { & $E 'FINDING_ACCOUNT_REF_WITHOUT_ATTRIBUTION' $i; $ok = $false }
            $aa = $fv['app_attribution']; $ar = $fv['app_ref']
            if (-not (Test-SreEnum 'attribution_state' $aa)) { & $E 'FINDING_APP_ATTRIBUTION_INVALID' $i; $ok = $false }
            elseif (($aa -ceq 'resolved') -and -not ((Test-SreAlias $ar $script:AppRefPattern) -and $apps.ContainsKey($ar))) { & $E 'FINDING_APP_REF_INVALID' $i; $ok = $false }
            elseif (($aa -ceq 'unresolved') -and ($null -ne $ar)) { & $E 'FINDING_APP_REF_WITHOUT_ATTRIBUTION' $i; $ok = $false }
            $ig = $fv['evidence_integrity']
            if (-not (Test-SreEnum 'evidence_integrity' $ig)) { & $E 'FINDING_INTEGRITY_INVALID' $i; $ok = $false }
            if (-not $ok) { continue }
            $qual = (($fs2 -ceq 'detected') -and ($script:StatusRank[$ps] -ge 2))
            # SRE-R03 / R05: strength from the ACTUAL grade, status and integrity of this finding (grade is not rewritten)
            $full = $qual -and ($script:GradeRank[$gr] -ge 3) -and ($script:StatusRank[$ps] -ge 3) -and (@('verified', 'case_only') -ccontains $ig)
            $fnd.Add([pscustomobject]@{
                    Id = $id; Code = $code; Class = $led[2]; Stage = $led[3]; Status = $fs2; Grade = $gr; PStatus = $ps
                    Qualifying = $qual; FullStrength = $full
                    TimeBasis = $tb; EventTicks = $(if ($tb -ceq 'event_utc') { $tt } else { $null })
                    AccRes = ($ca -ceq 'resolved'); Acc = $(if ($ca -ceq 'resolved') { $cr } else { $null })
                    AppRes = ($aa -ceq 'resolved'); App = $(if ($aa -ceq 'resolved') { $ar } else { $null })
                    Integrity = $ig
                })
        }
    }

    $accSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($x in $recs) { if ($x.AccRes) { [void]$accSet.Add($x.Acc) } }
    foreach ($x in $fnd) { if ($x.AccRes) { [void]$accSet.Add($x.Acc) } }
    if ($accSet.Count -gt $script:MaxAccounts) { & $E 'ACCOUNTS_TOO_MANY' -1 }
    return @{ Errors = $err; ErrorsTotal = $errTotal.n; FocusStart = $fs; FocusEnd = $fe; CaseLink = $caseLink; SrumTimeBasis = $srumTb; C = $c; Apps = $apps; Records = $recs; Findings = $fnd }
}

# ---------------------------------------------------------------- finding roles (SRE-R03 / R05)
function Get-SreFindingRole($F) {
    # Returns role ('d_basis' | 'supplementary' | 'not_used' | 'not_detected'), the finding-level condition codes and
    # the collection strength ('supported' | 'support_insufficient' | 'name_only' | $null).
    $cond = [System.Collections.Generic.List[string]]::new(); $coll = $null
    if (-not $F.Qualifying) { return @{ Role = 'not_detected'; Cond = $cond; Coll = $null } }
    switch -CaseSensitive ($F.Class) {
        'infection_strong' {
            if (-not $F.FullStrength) {
                if ($F.Integrity -ceq 'unverified') { $cond.Add('FINDING_INTEGRITY_UNVERIFIED') }
                if (($script:GradeRank[$F.Grade] -lt 3) -or ($script:StatusRank[$F.PStatus] -lt 3)) { $cond.Add('FINDING_STRENGTH_LIMITED') }
            }
            return @{ Role = 'd_basis'; Cond = $cond; Coll = $null }
        }
        'infection_limited' {
            $cond.Add($script:LimitedReason[$F.Code])
            if ($F.Integrity -ceq 'unverified') { $cond.Add('FINDING_INTEGRITY_UNVERIFIED') }
            return @{ Role = 'd_basis'; Cond = $cond; Coll = $null }
        }
        'collection_name' {
            $cond.Add('COLLECTION_NAME_ONLY')
            if ($F.Integrity -ceq 'unverified') { $cond.Add('FINDING_INTEGRITY_UNVERIFIED') }
            return @{ Role = 'd_basis'; Cond = $cond; Coll = 'name_only' }
        }
        'collection_support' {
            if ($F.FullStrength) { $coll = 'supported' }
            else {
                $coll = 'support_insufficient'; $cond.Add('COLLECTION_SUPPORT_INSUFFICIENT')
                if ($F.Integrity -ceq 'unverified') { $cond.Add('FINDING_INTEGRITY_UNVERIFIED') }
            }
            return @{ Role = 'd_basis'; Cond = $cond; Coll = $coll }
        }
        'supplementary' { return @{ Role = 'supplementary'; Cond = $cond; Coll = $null } }
    }
    return @{ Role = 'not_used'; Cond = $cond; Coll = $null }
}

# ---------------------------------------------------------------- category record
function New-SreCategory([string]$Id) {
    return @{ id = $Id; established = $false; conditional = $false; basis = [System.Collections.Generic.List[string]]::new()
        missing = [System.Collections.Generic.List[string]]::new(); conditions = [System.Collections.Generic.List[string]]::new()
        finding_ids = [System.Collections.Generic.List[string]]::new(); app_refs = [System.Collections.Generic.List[string]]::new()
        account_refs = [System.Collections.Generic.List[string]]::new(); record_ids = [System.Collections.Generic.List[string]]::new()
        pairs = [System.Collections.Generic.List[object]]::new(); collection_basis = $null
        evaluation_state = 'evaluated' }   # SRE-R10-R1: evaluated | limit_exceeded | not_evaluable
}
function ConvertTo-SreCategoryOut($c) {
    return [pscustomobject][ordered]@{
        id = $c.id; established = [bool]$c.established; conditional = [bool]$c.conditional
        basis = (Get-SreSortedUnique $c.basis); missing = (Get-SreSortedUnique $c.missing); conditions = (Get-SreSortedUnique $c.conditions)
        finding_ids = (Get-SreSortedUnique $c.finding_ids); app_refs = (Get-SreSortedUnique $c.app_refs)
        account_refs = (Get-SreSortedUnique $c.account_refs); record_ids = (Get-SreSortedUnique $c.record_ids)
        pairs = @($c.pairs.ToArray()); collection_basis = $c.collection_basis; evaluation_state = $c.evaluation_state
    }
}

function New-SreOutput($Valid, $Errors, $C, $CaseLink, $Traffic, $Cats, $Headline, $Facts, $Inf, $Cannot, $Lims, $UsedIds, $Observed, [int]$ErrorsTotal = -1, $CondObs = @(), $SrumTimeBasis = $null) {
    if ($ErrorsTotal -lt 0) { $ErrorsTotal = @($Errors).Count }
    $comp = $null
    if ($null -ne $C) {
        $comp = [pscustomobject][ordered]@{ preservation = $C['preservation']; db_read = $C['db_read']; attribution = $C['attribution']; focus_coverage = $C['focus_coverage']; finding_match = $C['finding_match'] }
    }
    return [pscustomobject][ordered]@{
        contract = $script:OutputContract; engine_version = $script:EngineVersion; privacy = 'private_local_only'
        validation = [pscustomobject][ordered]@{ ok = [bool]$Valid; errors = @($Errors); errors_total = [int]$ErrorsTotal; errors_truncated = ($ErrorsTotal -gt @($Errors).Count) }
        case_link = $CaseLink; srum_time_basis = $SrumTimeBasis; completeness = $comp; traffic = $Traffic   # R25: time basis kept in the output ($null = input invalid)
        categories = @($Cats); headline_category = $Headline
        statements = [pscustomobject][ordered]@{ confirmed_facts = @($Facts); conditional_observations = @($CondObs); inferences = @($Inf); cannot_confirm = @($Cannot); limitations = @($Lims) }
        finding_ids_used = (Get-SreSortedUnique $UsedIds)
        findings_observed = @($Observed)
    }
}

function New-SreFailureOutput($Errors, [int]$ErrorsTotal = -1) {
    $cats = @()
    foreach ($id in @('A', 'B', 'C', 'D', 'E', 'F')) {
        $c = New-SreCategory $id
        if ($id -ceq 'A') { $c.established = $true; $c.basis.Add('INPUT_INVALID') } else { $c.missing.Add('SRUM_NOT_EVALUABLE'); $c.evaluation_state = 'not_evaluable' }
        $cats += (ConvertTo-SreCategoryOut $c)
    }
    $cannot = @((New-SreStatement 'CAT_A' $null), (New-SreStatement 'CANNOT_NOT_EVALUABLE' $null), (New-SreStatement 'CANNOT_EXFIL' $null))
    $lims = @((New-SreStatement 'LIM_INPUT_INVALID' $null), (New-SreStatement 'LIM_NOT_SCORE' $null), (New-SreStatement 'LIM_P404' $null))
    return (New-SreOutput $false $Errors $null $null $null $cats 'A' @() @() $cannot $lims @() @() $ErrorsTotal)
}

# ---------------------------------------------------------------- main entry
function Invoke-SrumEvaluation {
    <#
      .SYNOPSIS  SRE-1 evaluation of synthetic in-memory input. Pure; never reads files.
      .OUTPUTS   pscustomobject following 'nikke-srum-eval-output/sre3-0.6' (input 'nikke-srum-eval-input/sre2-0.5'; private, local only).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowNull()]$InputObject)
    try { return (Invoke-SreCore $InputObject) }
    catch { return (New-SreFailureOutput @([pscustomobject][ordered]@{ code = 'INTERNAL_ERROR'; index = -1 })) }
}

function Set-SreFIndex($B) {
    # SRE-R10: F lookup index of one bucket. FocusSent sorted by interval start (ties: ordinal record id) + the longest
    # interval, so a window [lo, hi) only scans records with start in (lo - maxDuration, hi). Same hits as a full scan.
    # Only a string[] is sorted in place: Sort(keys, items) may bind to the generic overload and sort a COPY of the
    # items (found by the N10 differential check), so the original position is carried inside the key instead.
    # SRE-3-R1 R13: built on demand (F scan with confirmed UTC only); same content as before.
    $fsArr = $B.FocusSent.ToArray()
    $sk = [string[]]::new($fsArr.Length); for ($q = 0; $q -lt $fsArr.Length; $q++) { $sk[$q] = $fsArr[$q].Start.ToString('D19') + '|' + $fsArr[$q].Id + '|' + $q }
    [Array]::Sort($sk, [StringComparer]::Ordinal)
    $sorted = [object[]]::new($fsArr.Length)
    for ($q = 0; $q -lt $sk.Length; $q++) { $sorted[$q] = $fsArr[[int]$sk[$q].Substring($sk[$q].LastIndexOf('|') + 1)] }
    $starts = [long[]]::new($sorted.Length); $maxDur = [long]0
    for ($q = 0; $q -lt $sorted.Length; $q++) { $starts[$q] = $sorted[$q].Start; $du = $sorted[$q].End - $sorted[$q].Start; if ($du -gt $maxDur) { $maxDur = $du } }
    $B.SortedSent = $sorted; $B.SentStarts = $starts; $B.MaxDur = $maxDur
    $script:FIndexBuilt++
}
$script:FIndexBuilt = 0   # tests only (R13): number of F lookup indexes built by the last Invoke-SreCore call
function Test-SreInFocus($Ticks, [long]$S, [long]$E) { return (($null -ne $Ticks) -and ([long]$Ticks -ge $S) -and ([long]$Ticks -lt $E)) }

function Invoke-SreCore($In) {
    $script:FIndexBuilt = 0
    $v = Read-SreInput $In
    if ($v.ErrorsTotal -gt 0) { return (New-SreFailureOutput $v.Errors.ToArray() $v.ErrorsTotal) }
    $C = $v.C
    $srumUtcOk = ($v.SrumTimeBasis -ceq 'utc_confirmed')   # R22
    $cats = [ordered]@{}; foreach ($id in @('A', 'B', 'C', 'D', 'E', 'F')) { $cats[$id] = New-SreCategory $id }
    $facts = [System.Collections.Generic.List[object]]::new(); $inf = [System.Collections.Generic.List[object]]::new()
    $cannot = [System.Collections.Generic.List[object]]::new(); $lims = [System.Collections.Generic.List[object]]::new()
    $used = [System.Collections.Generic.List[string]]::new()

    # ---- findings observed: every validated finding is kept as an observation with its role (SRE-R02 / R05)
    $roles = @{}
    $observed = [System.Collections.Generic.List[object]]::new()
    foreach ($fd in $v.Findings) {
        $ro = Get-SreFindingRole $fd; $roles[$fd.Id] = $ro
        $observed.Add([pscustomobject][ordered]@{
                finding_id = $fd.Id; finding_code = $fd.Code; sre_class = $fd.Class; stage = $fd.Stage; finding_status = $fd.Status
                evidence_grade = $fd.Grade; proposition_status = $fd.PStatus; evidence_integrity = $fd.Integrity; time_basis = $fd.TimeBasis
                account_ref = $fd.Acc; app_ref = $fd.App; role = $ro.Role; finding_conditions = (Get-SreSortedUnique $ro.Cond.ToArray()); collection_strength = $ro.Coll
                fact_status = 'not_reported'   # SRE-R08: set below to confirmed_fact | unverified_report | not_reported
            })
    }

    # ---- A: evaluability (preservation and DB read are independent)
    $aReasons = @()
    if (@('not_acquired', 'failed', 'not_evaluated') -ccontains $C['preservation']) { $aReasons += ('PRESERVATION_' + $C['preservation'].ToUpperInvariant()) }
    if (@('parse_failed', 'unsupported', 'not_acquired', 'not_evaluated') -ccontains $C['db_read']) { $aReasons += ('DB_READ_' + $C['db_read'].ToUpperInvariant()) }
    if ($aReasons.Count -gt 0) {
        $cats['A'].established = $true; foreach ($x in $aReasons) { $cats['A'].basis.Add($x) }
        foreach ($id in @('B', 'C', 'D', 'E', 'F')) { $cats[$id].missing.Add('SRUM_NOT_EVALUABLE'); $cats[$id].evaluation_state = 'not_evaluable' }
        $cannot.Add((New-SreStatement 'CAT_A' $null)); $cannot.Add((New-SreStatement 'CANNOT_NOT_EVALUABLE' $null))
        $cannot.Add((New-SreStatement 'CANNOT_EXFIL' $null))
        $lims.Add((New-SreStatement 'LIM_NOT_SCORE' $null)); $lims.Add((New-SreStatement 'LIM_P404' $null))
        $co = @(); foreach ($k in $cats.Keys) { $co += (ConvertTo-SreCategoryOut $cats[$k]) }
        return (New-SreOutput $true @() $C $v.CaseLink $null $co 'A' $facts.ToArray() $inf.ToArray() $cannot.ToArray() $lims.ToArray() @() $observed.ToArray() -SrumTimeBasis $v.SrumTimeBasis)
    }
    $cats['A'].missing.Add('SRUM_EVALUABLE')
    $facts.Add((New-SreStatement 'FACT_EVALUATED' $null))
    # R25: a statement about the overlap of SRUM record intervals with the focus window is a confirmed fact only when the
    # SRUM UTC reading is confirmed; otherwise the matching conditional observation is stated instead (same refs).
    $condObs = [System.Collections.Generic.List[object]]::new()
    $addTimeFact = { param([string]$Id, $Refs) if ($srumUtcOk) { $facts.Add((New-SreStatement $Id $Refs)) } else { $condObs.Add((New-SreStatement $script:TimeFactObs[$Id] $Refs)) } }

    # ---- aggregation per (app, account); [start, end) vs focus [s, e); no proration
    $s = [long]$v.FocusStart; $e = [long]$v.FocusEnd
    $buckets = @{}
    $anyPartial = $false; $anyUnknownBytes = $false
    foreach ($r in $v.Records) {
        if ($r.AppRes) { $appKey = $r.App } else { $appKey = '~' }
        if ($r.AccRes) { $accKey = $r.Acc } else { $accKey = '~' }
        $k = $appKey + '|' + $accKey
        $b = $buckets[$k]
        if ($null -eq $b) {
            $rel = $null; if ($r.AppRes) { $rel = $v.Apps[$r.App] }
            $b = @{ App = $r.App; AppRes = $r.AppRes; Rel = $rel; Acc = $r.Acc; AccRes = $r.AccRes
                Full = (New-SreAcc); Partial = (New-SreAcc); Outside = (New-SreAcc)
                FocusIds = [System.Collections.Generic.List[string]]::new(); FocusSent = [System.Collections.Generic.List[object]]::new() }
            $buckets[$k] = $b
        }
        if ((-not $r.SentKnown) -or (-not $r.RecvdKnown)) { $anyUnknownBytes = $true }
        if (($r.Start -ge $s) -and ($r.End -le $e)) { $acc = $b.Full }
        elseif (($r.Start -lt $e) -and ($r.End -gt $s)) { $acc = $b.Partial; $anyPartial = $true }
        else { $acc = $null }
        if ($null -ne $acc) {
            $b.FocusIds.Add($r.Id)
            if ($r.SentKnown -and ($r.Sent -gt 0)) { $b.FocusSent.Add($r) }   # SRE-R01: only focus-overlapping records can support C-F
        } else { $acc = $b.Outside }
        if (-not (Add-SreToAcc $acc $r)) { return (New-SreFailureOutput @([pscustomobject][ordered]@{ code = 'AGGREGATE_OVERFLOW'; index = -1 })) }
    }
    $keys = [string[]]@($buckets.Keys); [Array]::Sort($keys, [StringComparer]::Ordinal)
    $trafficOut = [System.Collections.Generic.List[object]]::new()
    foreach ($k in $keys) {
        $b = $buckets[$k]
        # SRE-R07: the focus-sent record ids of a bucket are computed and emitted ONCE; D/E pairs refer to the bucket.
        $ids = [System.Collections.Generic.List[string]]::new(); foreach ($r in $b.FocusSent) { $ids.Add($r.Id) }
        $b.FocusSentIds = Get-SreSortedUnique $ids.ToArray()
        # SRE-3-R1 R13: the F lookup index (Set-SreFIndex) is built only when F is actually scanned (confirmed UTC)
        $trafficOut.Add([pscustomobject][ordered]@{
                app_ref = $b.App; app_attribution = $(if ($b.AppRes) { 'resolved' } else { 'unresolved' }); app_relation = $b.Rel
                account_ref = $b.Acc; account_attribution = $(if ($b.AccRes) { 'resolved' } else { 'unresolved' })
                in_focus_full = (ConvertTo-SreAccOut $b.Full); in_focus_partial = (ConvertTo-SreAccOut $b.Partial); outside_focus = (ConvertTo-SreAccOut $b.Outside)
                focus_sent_record_ids = $b.FocusSentIds
            })
    }

    # ---- B: traffic in focus that cannot be attributed to a verified NIKKE app (never treated as unrelated)
    $unattrIds = [System.Collections.Generic.List[string]]::new(); $nameOnlyIds = [System.Collections.Generic.List[string]]::new(); $nameOnlyApps = @()
    foreach ($k in $keys) {
        $b = $buckets[$k]
        if ($b.FocusIds.Count -eq 0) { continue }
        if (-not $b.AppRes) { $unattrIds.AddRange($b.FocusIds) }
        elseif (@('name_only', 'unverified_candidate', 'unknown') -ccontains $b.Rel) { $nameOnlyIds.AddRange($b.FocusIds); $nameOnlyApps += $b.App }
    }
    if ($unattrIds.Count -gt 0) { $cats['B'].basis.Add('UNATTRIBUTED_TRAFFIC_IN_FOCUS'); & $addTimeFact 'FACT_UNATTRIBUTED' $null }
    if ($nameOnlyIds.Count -gt 0) { $cats['B'].basis.Add('APP_NAME_ONLY_OR_UNVERIFIED_TRAFFIC_IN_FOCUS'); & $addTimeFact 'FACT_NAME_ONLY' $nameOnlyApps }
    if ($cats['B'].basis.Count -gt 0) {
        $cats['B'].established = $true; $cats['B'].record_ids.AddRange($unattrIds); $cats['B'].record_ids.AddRange($nameOnlyIds)
        foreach ($x in $nameOnlyApps) { $cats['B'].app_refs.Add($x) }
        $inf.Add((New-SreStatement 'CAT_B' $null)); $cannot.Add((New-SreStatement 'CANNOT_UNATTRIBUTED' $null))
    } else { $cats['B'].missing.Add('NO_UNATTRIBUTED_TRAFFIC_IN_FOCUS') }

    # ---- C: verified NIKKE app with a known sent byte count > 0 in records overlapping the focus window
    $attrOk = (@('complete', 'partial') -ccontains $C['attribution'])
    $cBuckets = @()
    $targetFocusRecords = 0; $targetFocusUnknown = 0
    foreach ($k in $keys) {
        $b = $buckets[$k]
        if (-not ($b.AppRes -and ($b.Rel -ceq 'path_verified'))) { continue }
        $targetFocusRecords += $b.Full.records + $b.Partial.records
        $targetFocusUnknown += $b.Full.sent.unknown + $b.Partial.sent.unknown
        if ($b.FocusSent.Count -gt 0) { $cBuckets += , $b }
    }
    if (-not $attrOk) { $cats['C'].missing.Add('ATTRIBUTION_NOT_AVAILABLE') }
    elseif ($cBuckets.Count -eq 0) {
        $cats['C'].missing.Add('NO_VERIFIED_TARGET_SENT_IN_FOCUS')
        if ($nameOnlyIds.Count -gt 0) { $cats['C'].missing.Add('APP_NAME_ONLY_OR_UNVERIFIED') }
    }
    else {
        $cats['C'].established = $true; $cats['C'].basis.Add('VERIFIED_TARGET_APP_SENT_IN_FOCUS')
        foreach ($b in $cBuckets) {
            $cats['C'].app_refs.Add($b.App); if ($b.AccRes) { $cats['C'].account_refs.Add($b.Acc) }
            foreach ($r in $b.FocusSent) { $cats['C'].record_ids.Add($r.Id) }
        }
        & $addTimeFact 'FACT_TARGET_SENT' $cats['C'].app_refs.ToArray(); $inf.Add((New-SreStatement 'CAT_C' $null))
    }
    # SRE-R04: "no target records" / "known 0 bytes" / "unknown" are kept apart. Facts only when a verified target app
    # exists in the input and preservation, read, attribution and coverage are all complete.
    $fullyObserved = ($C['preservation'] -ceq 'complete') -and ($C['db_read'] -ceq 'parsed') -and ($C['attribution'] -ceq 'complete') -and ($C['focus_coverage'] -ceq 'covered')
    $verifiedTargetExists = (@($v.Apps.Values) -ccontains 'path_verified')
    if ((-not $cats['C'].established) -and $verifiedTargetExists) {
        if ($targetFocusUnknown -gt 0) { $cannot.Add((New-SreStatement 'CANNOT_TARGET_SENT_UNKNOWN' $null)) }
        elseif ($fullyObserved -and ($nameOnlyIds.Count -eq 0) -and ($unattrIds.Count -eq 0)) {
            if ($targetFocusRecords -eq 0) { & $addTimeFact 'FACT_NO_TARGET_RECORDS' $null }
            else { & $addTimeFact 'FACT_TARGET_SENT_ZERO' $null }
        }
    }

    # R22: B and C rest on records overlapping the focus window; with unconfirmed SRUM UTC they are conditional
    if (-not $srumUtcOk) { foreach ($cid in @('B', 'C')) { if ($cats[$cid].established) { $cats[$cid].conditional = $true; $cats[$cid].conditions.Add('SRUM_TIME_UNCONFIRMED') } } }

    # ---- findings by role
    $dBasis = @($v.Findings | Where-Object { $roles[$_.Id].Role -ceq 'd_basis' })
    $coll = @($dBasis | Where-Object { $null -ne $roles[$_.Id].Coll })
    $collStrong = @($coll | Where-Object { $roles[$_.Id].Coll -ceq 'supported' })
    $infectionB = @($dBasis | Where-Object { $null -eq $roles[$_.Id].Coll })
    $supp = @($v.Findings | Where-Object { $roles[$_.Id].Role -ceq 'supplementary' })
    $notUsed = @($v.Findings | Where-Object { $roles[$_.Id].Role -ceq 'not_used' })

    $gate = [System.Collections.Generic.List[string]]::new()
    switch -CaseSensitive ($v.CaseLink) {
        'mismatch'    { $gate.Add('CASE_LINK_MISMATCH'); $cannot.Add((New-SreStatement 'CANNOT_CASE_MISMATCH' $null)) }
        'unconfirmed' { $gate.Add('CASE_LINK_UNCONFIRMED'); $cannot.Add((New-SreStatement 'CANNOT_CASE_UNCONFIRMED' $null)) }
    }
    $findingsUsable = -not (@('unavailable', 'not_evaluated') -ccontains $C['finding_match'])
    if (-not $findingsUsable) { $gate.Add('FINDING_MATCH_NOT_AVAILABLE'); $cannot.Add((New-SreStatement 'CANNOT_FINDING_MATCH' $null)) }
    if (-not $cats['C'].established) { $gate.Add('C_NOT_ESTABLISHED') }
    $userReported = ($v.CaseLink -ceq 'user_reported')

    # SRE-R08: a finding whose evidence integrity is 'unverified' is never referenced by a confirmed fact. It stays in
    # findings_observed (fact_status = unverified_report) and is named in LIM_FINDING_UNVERIFIED_REPORTED, whether
    # or not it was used for an inference. Assess findings, grades and statuses are not rewritten.
    $factIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $unverReported = @($v.Findings | Where-Object { $_.Qualifying -and ($_.Integrity -ceq 'unverified') -and (@('d_basis', 'supplementary') -ccontains $roles[$_.Id].Role) })
    if ($findingsUsable) {
        $fi = @($infectionB | Where-Object { $_.Integrity -cne 'unverified' })
        $fs3 = @($supp | Where-Object { $_.Integrity -cne 'unverified' })
        $cn = @($coll | Where-Object { ($roles[$_.Id].Coll -ceq 'name_only') -and ($_.Integrity -cne 'unverified') })
        $ci = @($coll | Where-Object { ($roles[$_.Id].Coll -ceq 'support_insufficient') -and ($_.Integrity -cne 'unverified') })
        foreach ($grp in @(@('FACT_INFECTION_FINDING', $fi), @('FACT_SUPPLEMENTARY_FINDING', $fs3), @('FACT_COLLECTION_SUPPORTED', $collStrong), @('FACT_COLLECTION_NAME_ONLY', $cn), @('FACT_COLLECTION_LIMITED', $ci))) {
            $members = @($grp[1])
            if ($members.Count -eq 0) { continue }
            $ids = @($members | ForEach-Object { $_.Id }); foreach ($x in $ids) { [void]$factIds.Add($x) }
            $facts.Add((New-SreStatement $grp[0] $ids))
        }
    }
    $unverIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal); foreach ($x in $unverReported) { [void]$unverIds.Add($x.Id) }
    foreach ($ob in $observed) {
        if ($factIds.Contains($ob.finding_id)) { $ob.fact_status = 'confirmed_fact' }
        elseif ($unverIds.Contains($ob.finding_id)) { $ob.fact_status = 'unverified_report' }
    }

    # ---- D / E: one finding x one C bucket per pair (SRE-R02); conditions are never pooled across pairs
    $conflictSeen = $false; $timeUnconfirmedUsed = $false
    $pairEval = {
        # $DiagOnly (SRE-R10): the category is already blocked by a gate, so only the diagnostics are needed (the
        # conflict codes and whether any usable pair exists). No pair object is built; the result is the same.
        param($Cat, $Pool, [bool]$DiagOnly)
        $conf = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $UsedBuckets = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $anyUsable = $false
        foreach ($fd in $Pool) {
            if ($DiagOnly -and $anyUsable -and ($conf.Count -gt 0)) { break }
            foreach ($b in $cBuckets) {
                $pc = [System.Collections.Generic.List[string]]::new(); $bad = $false
                if ($fd.AccRes -and $b.AccRes) { if ($fd.Acc -cne $b.Acc) { [void]$conf.Add('ACCOUNT_MISMATCH'); $bad = $true } } else { $pc.Add('ACCOUNT_UNCONFIRMED') }
                if ($fd.AppRes) { if ($fd.App -cne $b.App) { [void]$conf.Add('APP_MISMATCH'); $bad = $true } } else { $pc.Add('APP_UNCONFIRMED') }
                if ($fd.TimeBasis -ceq 'event_utc') { if (-not (Test-SreInFocus $fd.EventTicks $s $e)) { [void]$conf.Add('EVENT_OUTSIDE_FOCUS'); $bad = $true } }
                else { $pc.Add('TIME_UNCONFIRMED') }
                if ($bad) { continue }
                $anyUsable = $true
                if ($DiagOnly) { continue }
                foreach ($x in $roles[$fd.Id].Cond) { $pc.Add($x) }
                if ($userReported) { $pc.Add('CASE_LINK_USER_REPORTED') }
                if (-not $srumUtcOk) { $pc.Add('SRUM_TIME_UNCONFIRMED') }   # R22: the record-in-focus side rests on unconfirmed UTC
                # record ids: every focus-sent record of this bucket = traffic.buckets[app_ref, account_ref].focus_sent_record_ids
                $Cat.pairs.Add([pscustomobject][ordered]@{
                        finding_id = $fd.Id; app_ref = $b.App; account_ref = $b.Acc; record_ids_ref = 'bucket_focus_sent'; record_count = [int]$b.FocusSentIds.Length
                        conditions = (Get-SreSortedUnique $pc.ToArray()); collection_strength = $roles[$fd.Id].Coll
                    })
                if ($UsedBuckets.Add([string]$b.App + '|' + [string]$b.Acc)) { $Cat.record_ids.AddRange([string[]]$b.FocusSentIds) }
            }
        }
        return @{ Conf = @($conf); AnyUsable = $anyUsable }
    }
    $pairLimitHit = $false; $fLimitHit = $false
    $collRank = @{ supported = 3; support_insufficient = 2; name_only = 1 }
    foreach ($cid in @('D', 'E')) {
        $cat = $cats[$cid]; foreach ($g in $gate) { $cat.missing.Add($g) }
        if ($cid -ceq 'D') { $pool = @($dBasis) } else { $pool = @($coll) }   # not $(if ..): it unrolls an empty array to $null
        if ($pool.Count -eq 0) {
            if ($cid -ceq 'D') { if ($supp.Count -gt 0) { $cat.missing.Add('ONLY_SUPPLEMENTARY_FINDINGS') } else { $cat.missing.Add('NO_ATTACK_FINDING') } }
            else { $cat.missing.Add('NO_COLLECTION_FINDING') }
        }
        if (($pool.Count -eq 0) -or (-not $cats['C'].established) -or (-not $findingsUsable)) { continue }
        # SRE-R10: the number of combinations is checked BEFORE any pair is evaluated; over the limit the category is
        # not evaluated (explicit PAIR_LIMIT_EXCEEDED + LIM_PAIR_LIMIT), never reported as "not applicable".
        if (([long]$pool.Count * [long]$cBuckets.Count) -gt $script:MaxPairs) { $cat.missing.Add('PAIR_LIMIT_EXCEEDED'); $cat.evaluation_state = 'limit_exceeded'; $pairLimitHit = $true; continue }
        $pr = & $pairEval $cat $pool ($cat.missing.Count -gt 0)
        $conf = $pr.Conf
        if ($conf.Count -gt 0) { $conflictSeen = $true }
        if (-not $pr.AnyUsable) { foreach ($x in $conf) { $cat.missing.Add($x) }; $cat.missing.Add('NO_USABLE_FINDING_TRAFFIC_PAIR') }
        if ($cat.missing.Count -gt 0) { $cat.pairs.Clear(); $cat.record_ids.Clear(); continue }   # gate (mismatch/unconfirmed) or no pair: nothing is established
        $cat.established = $true
        $uncond = @($cat.pairs | Where-Object { $_.conditions.Count -eq 0 })
        $cat.conditional = ($uncond.Count -eq 0)
        if ($cat.conditional) { foreach ($p in $cat.pairs) { foreach ($x in $p.conditions) { $cat.conditions.Add($x) } } }
        $cat.basis.Add($(if ($cid -ceq 'D') { 'ATTACK_FINDING_AND_TARGET_SENT_PAIR' } else { 'COLLECTION_FINDING_AND_TARGET_SENT_PAIR' }))
        foreach ($p in $cat.pairs) {
            $cat.finding_ids.Add($p.finding_id); $cat.app_refs.Add($p.app_ref); if ($null -ne $p.account_ref) { $cat.account_refs.Add($p.account_ref) }
            $used.Add($p.finding_id)
            if (@($p.conditions) -ccontains 'TIME_UNCONFIRMED') { $timeUnconfirmedUsed = $true }
        }
        if ($cid -ceq 'E') {
            $bestRank = 0; foreach ($p in $cat.pairs) { $rk = $collRank[$p.collection_strength]; if ($rk -gt $bestRank) { $bestRank = $rk; $cat.collection_basis = $p.collection_strength } }
        }
        $inf.Add((New-SreStatement ('CAT_' + $cid) $cat.finding_ids.ToArray()))
    }
    if ($conflictSeen) { $cannot.Add((New-SreStatement 'CANNOT_MISMATCH_UNRELATED' $null)) }
    if ($timeUnconfirmedUsed) { $cannot.Add((New-SreStatement 'CANNOT_TIME_UNCONFIRMED' $null)) }

    # ---- F: supported collection finding x bucket: verified link, same resolved account and app, event_utc inside the
    #      focus, and a common overlap of focus [s,e), record [rs,re) and window [t, t+10min) (SRE-R01 / R03)
    $f = $cats['F']; foreach ($g in $gate) { $f.missing.Add($g) }
    if ($coll.Count -eq 0) { $f.missing.Add('NO_COLLECTION_FINDING') }
    elseif ($collStrong.Count -eq 0) { $f.missing.Add('NO_SUPPORTED_COLLECTION_FINDING') }
    if ($userReported) { $f.missing.Add('CASE_LINK_NOT_VERIFIED') }
    if (-not $srumUtcOk) { $f.missing.Add('SRUM_UTC_UNCONFIRMED') }   # R22: never a strict time alignment on unconfirmed SRUM UTC (gate)
    $matchF = [System.Collections.Generic.List[object]]::new(); $matchR = [System.Collections.Generic.List[string]]::new()
    $matchApps = [System.Collections.Generic.List[string]]::new(); $matchAccs = [System.Collections.Generic.List[string]]::new()
    # SRE-3-R1 R13: the F-only preparation (bucket count, limit product, lookup index) is skipped on unconfirmed SRUM UTC
    $fBucketCount = 0; $fOverLimit = $false
    if ($srumUtcOk) {
        $fBucketCount = @($cBuckets | Where-Object { $_.AccRes }).Count
        $fOverLimit = (([long]$collStrong.Count * [long]$fBucketCount) -gt $script:MaxPairs)
    }
    $fLimitCode = $null
    # R25: on unconfirmed SRUM UTC, F is gated (SRUM_UTC_UNCONFIRMED above) and NOT evaluated: no limit check, no scan,
    # no diagnostic alignment codes; evaluation_state follows that (not_evaluable).
    if (-not $srumUtcOk) { $f.evaluation_state = 'not_evaluable' }
    elseif ($fOverLimit -and ($collStrong.Count -gt 0) -and $cats['C'].established -and $findingsUsable) { $f.missing.Add('PAIR_LIMIT_EXCEEDED'); $f.evaluation_state = 'limit_exceeded'; $pairLimitHit = $true }
    elseif (($collStrong.Count -gt 0) -and $cats['C'].established -and $findingsUsable) {
        # SRE-R10-R1: F is already blocked when a gate code is in 'missing' (case link not verified / mismatch /
        # unconfirmed, finding match unavailable). Then only the diagnostics are needed: existence of an aligned record
        # (first hit stops the scan), no record id is kept and no pair object is built; same missing codes as before.
        $fDiag = ($f.missing.Count -gt 0)
        foreach ($b in $cBuckets) { if ($b.AccRes) { Set-SreFIndex $b } }   # R13: only the buckets F scans (resolved account)
        $scan = [long]0; $keptIds = [long]0
        $seen = @{ acc = $false; app = $false; aligned = $false; candidate = $false }
        $anyTime = @($collStrong | Where-Object { $_.TimeBasis -ceq 'event_utc' }).Count -gt 0
        $anyInFocus = @($collStrong | Where-Object { ($_.TimeBasis -ceq 'event_utc') -and (Test-SreInFocus $_.EventTicks $s $e) }).Count -gt 0
        foreach ($cf in $collStrong) {
            if ($null -ne $fLimitCode) { break }
            if ($fDiag -and $seen.acc -and $seen.app -and $seen.aligned) { break }
            foreach ($b in $cBuckets) {
                if (-not $b.AccRes) { continue }
                $accOk = $cf.AccRes -and ($cf.Acc -ceq $b.Acc)
                $appOk = $cf.AppRes -and ($cf.App -ceq $b.App)
                if ($accOk) { $seen.acc = $true }; if ($appOk) { $seen.app = $true }
                if (-not ($accOk -and $appOk -and ($cf.TimeBasis -ceq 'event_utc') -and (Test-SreInFocus $cf.EventTicks $s $e))) { continue }
                $seen.candidate = $true
                $t0 = [long]$cf.EventTicks; $t1 = $t0 + $script:AlignWindowTicks
                $hits = [System.Collections.Generic.List[string]]::new()
                # common overlap max(s, rs, t0) < min(e, re, t1)  <=>  rs < hi0 and re > lo0 (with lo0 < hi0, rs < re)
                $lo0 = [Math]::Max($s, $t0); $hi0 = [Math]::Min($e, $t1)
                if ($lo0 -lt $hi0) {
                    $st = $b.SentStarts; $minStart = $lo0 - $b.MaxDur
                    $a = 0; $z = $st.Length   # first index with start > minStart (records starting earlier end by lo0)
                    while ($a -lt $z) { $m = [int][Math]::Floor(($a + $z) / 2); if ($st[$m] -le $minStart) { $a = $m + 1 } else { $z = $m } }
                    for ($q = $a; ($q -lt $st.Length) -and ($st[$q] -lt $hi0); $q++) {
                        # SRE-R10-R1: every examined record counts against MaxFScan (whole F, both modes)
                        $scan++; if ($scan -gt $script:MaxFScan) { $fLimitCode = 'F_SCAN_LIMIT_EXCEEDED'; break }
                        $r = $b.SortedSent[$q]
                        if ($r.End -gt $lo0) {
                            if ($fDiag) { $seen.aligned = $true; break }
                            $hits.Add($r.Id)
                            if ($hits.Count -gt $script:MaxFPairIds) { $fLimitCode = 'F_EVIDENCE_LIMIT_EXCEEDED'; break }
                        }
                    }
                }
                if ($null -ne $fLimitCode) { break }
                if ($hits.Count -gt 0) {
                    $keptIds += $hits.Count
                    if ($keptIds -gt $script:MaxFIds) { $fLimitCode = 'F_EVIDENCE_LIMIT_EXCEEDED'; break }
                    $seen.aligned = $true; $matchF.Add($cf); $matchR.AddRange($hits); $matchApps.Add($b.App); $matchAccs.Add($b.Acc)
                    $f.pairs.Add([pscustomobject][ordered]@{ finding_id = $cf.Id; app_ref = $b.App; account_ref = $b.Acc; record_ids = (Get-SreSortedUnique $hits.ToArray()); conditions = @(); collection_strength = 'supported' })
                }
            }
        }
        if ($null -ne $fLimitCode) {
            # never a partial F: everything gathered so far is dropped and F is reported as not evaluated (limited)
            $matchF.Clear(); $matchR.Clear(); $matchApps.Clear(); $matchAccs.Clear(); $f.pairs.Clear()
            $f.missing.Add($fLimitCode); $f.evaluation_state = 'limit_exceeded'; $fLimitHit = $true
        }
        elseif ($matchF.Count -eq 0 -and -not ($fDiag -and $seen.aligned)) {
            $before = $f.missing.Count
            if (-not $seen.acc) { $f.missing.Add('ACCOUNT_NOT_ALIGNED') }
            if (-not $seen.app) { $f.missing.Add('APP_NOT_ALIGNED') }
            if (-not $anyTime) { $f.missing.Add('TIME_NOT_RELIABLE') }
            elseif (-not $anyInFocus) { $f.missing.Add('EVENT_OUTSIDE_FOCUS') }
            elseif ($seen.candidate -and -not $seen.aligned) { $f.missing.Add('TIME_NOT_ALIGNED') }
            if ($f.missing.Count -eq $before) { $f.missing.Add('NO_SINGLE_ALIGNED_PAIR') }
        }
    }
    if (($f.missing.Count -eq 0) -and ($matchF.Count -gt 0)) {
        $f.established = $true; $f.collection_basis = 'supported'
        $f.basis.Add('CASE_LINK_VERIFIED'); $f.basis.Add('ACCOUNT_ALIGNED'); $f.basis.Add('APP_ALIGNED'); $f.basis.Add('EVENT_UTC_IN_FOCUS_WINDOW_RECORD_OVERLAP')
        foreach ($x in $matchF) { $f.finding_ids.Add($x.Id); $used.Add($x.Id) }
        $f.record_ids.AddRange($matchR); foreach ($x in $matchApps) { $f.app_refs.Add($x) }; foreach ($x in $matchAccs) { $f.account_refs.Add($x) }
        # SRE-R10-R1: the record ids are kept once in F.record_ids / pairs[].record_ids; the fact refers to the findings
        $facts.Add((New-SreStatement 'FACT_TIME_ALIGNED' $f.finding_ids.ToArray()))
        $inf.Add((New-SreStatement 'CAT_F' $f.finding_ids.ToArray()))
        $cannot.Add((New-SreStatement 'CANNOT_ORDER' $null))
    } else { $f.pairs.Clear() }

    # ---- conditional wording (each reason kept)
    # SRE-R09: the conditional wording follows the PAIRS, not only the category flag. A category with an unconditional
    # pair (conditional = false) still states the conditions of its other pairs; each COND_* statement refers to the
    # findings of the pairs that carry the condition, so a report can show unconditional and conditional basis apart.
    $condGroups = [ordered]@{
        COND_USER_REPORTED        = @('CASE_LINK_USER_REPORTED')
        COND_LINK_UNCONFIRMED     = @('ACCOUNT_UNCONFIRMED', 'APP_UNCONFIRMED', 'TIME_UNCONFIRMED')
        COND_FINDING_LIMITED      = @('FINDING_STRENGTH_LIMITED', 'FINDING_INTEGRITY_UNVERIFIED', 'AGENT_START_FAILED_NOT_STARTED', 'PERSISTENCE_REMNANT_ONLY')
        COND_COLLECTION_NAME_ONLY = @('COLLECTION_NAME_ONLY', 'COLLECTION_SUPPORT_INSUFFICIENT')
        COND_SRUM_TIME_UNCONFIRMED = @('SRUM_TIME_UNCONFIRMED')
    }
    foreach ($mid in $condGroups.Keys) {
        $refs = [System.Collections.Generic.List[string]]::new()
        foreach ($cid in @('D', 'E')) {
            if (-not $cats[$cid].established) { continue }
            foreach ($p in $cats[$cid].pairs) { foreach ($x in @($p.conditions)) { if ($condGroups[$mid] -ccontains $x) { $refs.Add($p.finding_id); break } } }
        }
        if ($refs.Count -gt 0) { $inf.Add((New-SreStatement $mid $refs.ToArray())) }
    }
    if ($findingsUsable -and ($coll.Count -gt 0) -and ($collStrong.Count -eq 0)) { $cannot.Add((New-SreStatement 'CANNOT_COLLECTION_NAME_ONLY' $null)) }

    # ---- always-present cannot-confirm and limitations
    if ($C['focus_coverage'] -cne 'covered') { $cannot.Add((New-SreStatement 'CANNOT_UNOBSERVED' $null)) }
    $cannot.Add((New-SreStatement 'CANNOT_DEST' $null)); $cannot.Add((New-SreStatement 'CANNOT_TIME' $null)); $cannot.Add((New-SreStatement 'CANNOT_EXFIL' $null))

    $lims.Add((New-SreStatement 'LIM_NOT_SCORE' $null)); $lims.Add((New-SreStatement 'LIM_P404' $null))
    if ($f.established -or ($f.missing -ccontains 'TIME_NOT_ALIGNED')) { $lims.Add((New-SreStatement 'LIM_WINDOW_PROVISIONAL' $null)) }
    if ($anyPartial) { $lims.Add((New-SreStatement 'LIM_PARTIAL_OVERLAP' $null)) }
    if ($anyUnknownBytes) { $lims.Add((New-SreStatement 'LIM_BYTES_UNKNOWN' $null)) }
    if ($C['preservation'] -ceq 'partial') { $lims.Add((New-SreStatement 'LIM_PRESERVATION_PARTIAL' $null)) }
    if ($C['db_read'] -ceq 'partially_parsed') { $lims.Add((New-SreStatement 'LIM_DB_PARTIAL' $null)) }
    if ($C['attribution'] -ceq 'partial') { $lims.Add((New-SreStatement 'LIM_ATTRIBUTION_PARTIAL' $null)) }
    switch -CaseSensitive ($C['focus_coverage']) {
        'gap_in_records'    { $lims.Add((New-SreStatement 'LIM_COVERAGE_GAP' $null)) }
        'outside_retention' { $lims.Add((New-SreStatement 'LIM_COVERAGE_RETENTION' $null)) }
        'not_evaluated'     { $lims.Add((New-SreStatement 'LIM_COVERAGE_NOT_EVALUATED' $null)) }
    }
    if ($C['finding_match'] -ceq 'partial') { $lims.Add((New-SreStatement 'LIM_FINDING_MATCH_PARTIAL' $null)) }
    if ($userReported) { $lims.Add((New-SreStatement 'COND_USER_REPORTED' $null)) }
    if (-not $srumUtcOk) { $lims.Add((New-SreStatement 'LIM_SRUM_UTC_UNCONFIRMED' $null)) }
    $usedSet = Get-SreSortedUnique $used.ToArray()
    $usedHs = [System.Collections.Generic.HashSet[string]]::new([string[]]$usedSet, [StringComparer]::Ordinal)
    # SRE-R08: integrity limitations name their findings; case_only covers findings used OR stated as facts, and every
    # reported unverified finding is named even when it was not used for any inference.
    $uvUsed = @($v.Findings | Where-Object { $usedHs.Contains($_.Id) -and ($_.Integrity -ceq 'unverified') } | ForEach-Object { $_.Id })
    if ($uvUsed.Count -gt 0) { $lims.Add((New-SreStatement 'LIM_FINDING_INTEGRITY_UNVERIFIED' $uvUsed)) }
    if ($unverReported.Count -gt 0) { $lims.Add((New-SreStatement 'LIM_FINDING_UNVERIFIED_REPORTED' @($unverReported | ForEach-Object { $_.Id }))) }
    $coIds = @($v.Findings | Where-Object { ($usedHs.Contains($_.Id) -or $factIds.Contains($_.Id)) -and ($_.Integrity -ceq 'case_only') } | ForEach-Object { $_.Id })
    if ($coIds.Count -gt 0) { $lims.Add((New-SreStatement 'LIM_CASE_ONLY_INTEGRITY' $coIds)) }
    if ($notUsed.Count -gt 0) { $lims.Add((New-SreStatement 'LIM_FINDINGS_NOT_USED' $null)) }
    if ($pairLimitHit) { $lims.Add((New-SreStatement 'LIM_PAIR_LIMIT' $null)) }
    if ($fLimitHit) { $lims.Add((New-SreStatement 'LIM_F_LIMIT' $null)) }

    # ---- headline: the most specific established description (NOT a score; every category keeps its own basis)
    $headline = $null
    foreach ($id in @('F', 'E', 'D', 'C', 'B')) { if ($cats[$id].established) { $headline = $id; break } }
    if ($null -eq $headline) { $inf.Add((New-SreStatement 'CAT_NONE' $null)) }

    $co = @(); foreach ($k in $cats.Keys) { $co += (ConvertTo-SreCategoryOut $cats[$k]) }
    $traffic = [pscustomobject][ordered]@{
        focus_interval = 'start_inclusive_end_exclusive'; partial_overlap_prorated = $false
        buckets = @($trafficOut.ToArray())
    }
    return (New-SreOutput $true @() $C $v.CaseLink $traffic $co $headline $facts.ToArray() $inf.ToArray() $cannot.ToArray() $lims.ToArray() $usedSet $observed.ToArray() -CondObs $condObs.ToArray() -SrumTimeBasis $v.SrumTimeBasis)
}

# SRE-3: read-only copy of the fixed Japanese catalog (msg_id -> text, ordinal keys). The SRE Report checks every
# statement of an evaluation against it, so no text outside the catalog can reach a report. A new copy on every call.
function Get-SreMessageCatalog {
    $d = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    foreach ($k in $script:Msg.Keys) { $d[[string]$k] = [string]$script:Msg[$k] }
    return , $d
}

# SRE2-R12 (SRE-2c): read-only view of the ledger finding codes, so the adapter checks codes against THIS table (one
# IOC list, no second copy). Ordinal order; a new array on every call (the table itself is never handed out).
function Get-SreLedgerCodes {
    $a = [string[]]@($script:Ledger.Keys)
    [Array]::Sort($a, [StringComparer]::Ordinal)
    return $a
}

Export-ModuleMember -Function Invoke-SrumEvaluation, Get-SreLedgerCodes, Get-SreMessageCatalog
