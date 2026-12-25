#Requires -Version 5.1
<#
  NIKKE DFIR - SRE-3 (R1): Japanese report of the SRE evaluation (PURE; synthetic tests only; not connected to the
  Launcher, not the Core Report).

  Input : the in-memory result of Invoke-SreSrumIo (contract 'nikke-sre-io-result/sre4-0.5', with -Evaluate; SRE-4: CR-1 state / binding / coverage decision), which
          holds the adapter result ('nikke-sre-adapter-result/sre3-0.4', with its evaluator input) and the evaluation
          ('nikke-srum-eval-output/sre3-0.6'). An I/O failure (ok = false) gives a short "not evaluated" report.
  Output: 'nikke-sre-report/sre4-0.4' { ok; errors; report_kind; synthetic_test; run_mode; text (CRLF); source
          contracts } in memory. Nothing is saved here (private save: design only, docs/SRE3_Report_Design_v0.2.md).
  SRE-3-R2 (docs/SRE3_Report_Design_v0.3.md): traffic windows / focus-sent ids are rebuilt from the input records with
  the evaluator's own interval and byte rules (R15); B / C / D-F and the traffic statements follow the input, ordinary
  results never hold C-F or a complete preservation (R16); findings_observed roles / fact_status, external record,
  notes and SRUM A state follow the producer rules (R17); coverage limitations are conditional on unconfirmed UTC (R18).
  run_mode / synthetic_test only separate synthetic results from ordinary ones; they prove no authenticity.
  PM-UX-TEXT-001-SRE: the text opens with a plain-Japanese user part (result, main findings, next steps, scope and limits;
  sizes in KB / MB / GB) built from the validated values; the former sections 1-4 follow unchanged as the technical appendix
  (exact bytes, codes, A-F). Validation, values, report_kind and the result object are unchanged.
  PM-UX-TEXT-001-SRE-R1: traffic list = records fully inside the focus period (boundary records apart, not prorated),
  component names out of the user part, one confidentiality note (experts may be consulted; no public posting / AI upload).

  SRE-3-R1 input contract (one validation pass, before any text is built):
    * strict types: contract / version / privacy are exact strings; booleans are [bool]; lists are lists (a missing
      list is not an empty list, a scalar is not a one-element list); required fields must exist (R11).
    * fixed codes are matched against the closed sets of their producer (evaluator reason codes, adapter preservation
      reasons, I/O + adapter error codes, I/O notes, report error codes); a well-formed but unknown code is refused,
      never printed (R06). The sets are checked against the producer sources by Test-SrumReport.ps1 (R17).
    * internal consistency of the I/O result, the adapter result (diagnostics + evaluator input) and the evaluation:
      time basis, case link, completeness, apps / relations / name classes, findings, records / traffic, categories /
      headline, statements per section (R02, R07, R08, R10, R11). It is consistency, not authenticity: a crafted object
      that is consistent is not detected (no re-evaluation here).
    * a result marked synthetic (I/O run_mode 'synthetic_test_hooks', or any synthetic_test source in the adapter
      diagnostics) is printed with a fixed "synthetic test" banner and synthetic_test = true; an ordinary result must not
      carry values the production I/O path cannot produce (confirmed UTC, path_verified, case_link verified, finding
      match available, focus covered) (R01, R11).
  PURITY / ALLOWLIST: no file, registry, network, process or environment access. Every printed value is a fixed Japanese
  text of this module, a statement text equal to the evaluator catalog (Get-SreMessageCatalog), a value of a closed set,
  an alias (APP_nn / ACC_nn / FD_nnnn / SR_nnnnnn), a ledger finding code (Get-SreLedgerCodes), a code of a closed set
  or an integer. Anything else rejects the whole report with a fixed error code (no partial report). No SID, path, user
  name, input text or exception message can reach the result. The report is PRIVATE (it holds byte counts). It is not
  a risk score; A-F are not ranked; P4-04 / X3 / X4 stay off.
#>
Set-StrictMode -Version 2.0

$script:ReportVersion    = '0.6.0-sre6'                  # SRE-6 (PM-SRE-RECOVERY-002): accepts I/O sre6-0.7 (recovery / recovery_gate; 0.5.0-sre5 before). SRE-5: accepts I/O sre5-0.6 (Removable NTFS, volume / L-07 stop codes). SRE-4: CR-1 connection (I/O sre4-0.5; output fields unchanged, text + acceptance changed)
$script:ReportContract   = 'nikke-sre-report/sre6-0.6'   # (SRE-5: sre5-0.5) (SRE-4-R1: 0.4.0-sre4 / sre4-0.4 with I/O sre4-0.5) (SRE-3-R2a: 0.3.0-sre3r2 / sre3r2-0.3; it accepted only I/O sre3r1-0.4)
$script:IoContract       = 'nikke-sre-io-result/sre6-0.7'
$script:IoVersion        = '0.7.0-sre6'
$script:AdapterContract  = 'nikke-sre-adapter-result/sre3-0.4'
$script:AdapterVersion   = '0.4.0-sre3'
$script:EvalContract     = 'nikke-srum-eval-output/sre3-0.6'
$script:EngineVersion    = '0.6.1-sre3r1'
$script:EvalInputContract = 'nikke-srum-eval-input/sre2-0.5'
$script:NL = "`r`n"

$script:AppPattern = '^APP_(0[1-9]|[1-9][0-9]{1,4})\z'
$script:AccPattern = '^ACC_(0[1-9]|[1-9][0-9]{1,4})\z'
$script:FdPattern  = '^FD_[0-9]{4,6}\z'
$script:SrPattern  = '^SR_[0-9]{4,6}\z'
$script:UtcPattern = '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,7})?Z\z'   # = evaluator UtcPattern
$script:AliasPattern = '^(APP_(0[1-9]|[1-9][0-9]{1,4})|ACC_(0[1-9]|[1-9][0-9]{1,4})|FD_[0-9]{4,6}|SR_[0-9]{4,6})\z'

# SRE-3-R2a (R17-a): SRE class of every ledger finding code and the ranks used by the evaluator's Get-SreFindingRole
# (NIKKE-SrumEvaluation.psm1 $script:Ledger column 3, $script:GradeRank, $script:StatusRank). A limited copy: the tests
# check it against the evaluator's own tables (same codes, same classes, same ranks). Codes not listed: not_used.
$script:SrpFindingClass = @{
    HTTP_CACHE_JS_BODY_HASH_MATCH = 'supplementary'; CODE_CACHE_KNOWN_NAME = 'supplementary'; CODE_CACHE_KEY_VERIFIED = 'supplementary'
    HSTS_INSIGHTJS_COM = 'supplementary'; HSTS_INSIGHTJS_ORG = 'supplementary'; DNS_CACHE_IOC_DOMAIN = 'supplementary'
    HSTS_ANALYTICS_INSIGHTJS_COM = 'supplementary'; WFP_CONNECTION_ALLOWED_IOC_IP = 'supplementary'; TINYGET_BUNDLE_REQUEST_ONLY = 'supplementary'
    LUAJIT_MAGIC_ONLY = 'supplementary'; K2F_AGENT_STATE_RAW_STRING = 'supplementary'; COM_CLSID_DEFAULT_EMPTY = 'supplementary'; DLL_OLD_REMNANT = 'supplementary'
    C2_TRAFFIC_RECORD_DIRECT = 'infection_strong'; TINYGET_BUNDLE_DOWNLOAD_SUCCESS = 'infection_strong'; PAYLOAD_KNOWN_HASH = 'infection_strong'
    K2F_AGENT_STATE_KEY_VALID = 'infection_strong'; K2F_CHAN_REGISTERED = 'infection_strong'; AGENT_STARTED_SAME_SESSION = 'infection_strong'
    HKCU_COM_POINTS_TO_SUSPICIOUS_DLL = 'infection_strong'; PEH_64HEX_DLL_PRESENT = 'infection_strong'; PEH_64HEX_DLL_KNOWN_HASH = 'infection_strong'
    DLL_LOAD_EVENT_RELIABLE = 'infection_strong'
    STARTUP_FAILED_EIO_SAME_SESSION = 'infection_limited'; COM_REMNANTS_CORRELATED = 'infection_limited'
    K2F_BCREDS_NAME_IN_TARGET_TEMP = 'collection_name'; K2F_SCREEN_OR_KEYSCAN_NAME_IN_TARGET_TEMP = 'collection_name'
    K2F_BCREDS_VERIFIED_TEMP = 'collection_support'; K2F_BCREDS_USN_RECORD = 'collection_support'
}
$script:SrpGradeRank  = @{ E1 = 1; E2 = 2; E3 = 3; E4 = 4 }
$script:SrpStatusRank = @{ unknown = 0; none_observed = 1; suspected = 2; probable = 3; observed = 4 }

# ---------------------------------------------------------------- report error codes (closed set, R06)
$script:ReportErrors = @(
    'REPORT_INPUT_NOT_OBJECT', 'REPORT_FIELD_MISSING', 'REPORT_VALUE_INVALID', 'REPORT_IO_CONTRACT_UNSUPPORTED', 'REPORT_VERSION_UNSUPPORTED',
    'REPORT_IO_ERROR_UNKNOWN', 'REPORT_IO_NOTE_UNKNOWN', 'REPORT_ADAPTER_CONTRACT_UNSUPPORTED', 'REPORT_ADAPTER_INVALID', 'REPORT_EVALUATION_MISSING',
    'REPORT_EVALUATION_CONTRACT_UNSUPPORTED', 'REPORT_EVALUATION_INVALID', 'REPORT_CATALOG_UNAVAILABLE', 'REPORT_CROSS_INCONSISTENT',
    'REPORT_NAME_CLASS_INVALID', 'REPORT_TRAFFIC_INVALID', 'REPORT_CATEGORY_INVALID', 'REPORT_STATEMENT_UNKNOWN', 'REPORT_STATEMENT_SECTION_INVALID',
    'REPORT_REF_INVALID', 'REPORT_FINDING_INVALID', 'REPORT_CODE_UNKNOWN', 'REPORT_PRODUCTION_VALUE_UNEXPECTED', 'REPORT_INTERNAL_ERROR')

# ---------------------------------------------------------------- producer code sets (R06; checked against the sources by the tests)
# I/O (NIKKE-SrumIo.psm1) and adapter (NIKKE-SrumAdapter.psm1) error codes that an I/O result may carry.
$script:IoErrorCodes = @(
    'SRE_IO_ASSESS_FINDING_NOT_OBJECT', 'SRE_IO_ASSESS_NOT_OBJECT', 'SRE_IO_ASSESS_TOO_MANY_FINDINGS', 'SRE_IO_ASSESS_VALUE', 'SRE_IO_ASSESS_VERSION',
    'SRE_IO_CR1_OUTPUT_BYTES_MISMATCH', 'SRE_IO_CR1_OUTPUT_HASH_MISMATCH', 'SRE_IO_CR1_PRODUCER_CONFLICT', 'SRE_IO_CR1_RECORD_INCONSISTENT', 'SRE_IO_CR1_RECORD_INVALID',
    'SRE_IO_CR1_RECORD_MISSING', 'SRE_IO_TARGETS_CSV_MISMATCH', 'SRE_IO_TARGETS_SUMMARY_MISMATCH', 'SRE_IO_TARGETS_VALUE',
    'SRE_IO_VOLUME_CHANGED', 'SRE_IO_VOLUME_ALIAS', 'SRE_IO_L07_RECORD_INCONSISTENT', 'SRE_IO_L07_RECORD_INVALID', 'SRE_IO_L07_PARSER_FAILED_RECORDED', 'SRE_IO_L07_RECORD_MISMATCH',
    'SRE_IO_L07_OBSERVATION_MISMATCH', 'SRE_IO_L07_OBSERVATION_UNCONFIRMED', 'SRE_IO_OBSERVATION_INVALID', 'SRE_IO_SRUMB_INVALID', 'SRE_IO_SRUMB_NOT_ACQUIRED',
    'SRE_IO_CSV_BYTES_INVALID', 'SRE_IO_CSV_COLUMN_DUPLICATE', 'SRE_IO_CSV_COLUMN_MISSING', 'SRE_IO_CSV_ENCODING', 'SRE_IO_CSV_FIELD_COUNT', 'SRE_IO_CSV_HEADER',
    'SRE_IO_CSV_ID_INVALID', 'SRE_IO_CSV_INTERVAL_INCONSISTENT', 'SRE_IO_CSV_MISSING', 'SRE_IO_CSV_SID_INVALID', 'SRE_IO_CSV_SYNTAX', 'SRE_IO_CSV_TIME_INVALID',
    'SRE_IO_CSV_TOO_MANY_ROWS', 'SRE_IO_CSV_TRUNCATED', 'SRE_IO_CSV_VALUE_TOO_LONG', 'SRE_IO_DIAG_KEYS', 'SRE_IO_DIAG_SUMMARY_MISMATCH', 'SRE_IO_DIAG_VALUE',
    'SRE_IO_ELEVATED_REFUSED', 'SRE_IO_ESE_STATE_INCONSISTENT', 'SRE_IO_EVALUATOR_REJECTED', 'SRE_IO_FILE_ATTRIBUTES', 'SRE_IO_FILE_CHANGED', 'SRE_IO_FILE_MISSING', 'SRE_IO_FILE_TOO_LARGE',
    'SRE_IO_FILE_UNREADABLE', 'SRE_IO_FOCUS_INVALID', 'SRE_IO_FOLDER_MISSING', 'SRE_IO_INTERNAL_ERROR', 'SRE_IO_JSON_ENCODING', 'SRE_IO_JSON_SYNTAX',
    'SRE_IO_NO_SOURCE', 'SRE_IO_PATH_INVALID', 'SRE_IO_PATH_NOT_LOCAL_FIXED_NTFS', 'SRE_IO_PATH_NOT_LOCAL_VOLUME', 'SRE_IO_PATH_NOT_PLAIN',
    'SRE_IO_ROUTE_UNSUPPORTED', 'SRE_IO_ROWS_READ_MISMATCH', 'SRE_IO_ROWS_WITHOUT_READABLE_DB', 'SRE_IO_SET_KEYS', 'SRE_IO_SET_REASON_UNKNOWN',
    'SRE_IO_SET_SUMMARY_MISMATCH', 'SRE_IO_SET_VALUE', 'SRE_IO_SRUM_B_CONTRACT_PENDING', 'SRE_IO_SUMMARY_CSV_MISMATCH', 'SRE_IO_SUMMARY_KEYS',
    'SRE_IO_SUMMARY_VALUE', 'SRE_IO_SUMMARY_VERSION', 'SRE_IO_TEST_HOOK_ACTIVE', 'SRE_IO_UNATTR_CSV_MISMATCH', 'SRE_IO_UNATTR_KEYS',
    'SRE_IO_UNATTR_SUMMARY_MISMATCH', 'SRE_IO_UNATTR_VALUE', 'SRE_IO_VOLUME_CHECK_FAILED', 'SRE_IO_MODULE_BINDING',
    'ADAPTER_ACCOUNT_LINKS_NOT_LIST', 'ADAPTER_ACCOUNT_LINK_CONFLICT', 'ADAPTER_ACCOUNT_LINK_INVALID', 'ADAPTER_ACCOUNT_LINK_SOURCE_UNSUPPORTED',
    'ADAPTER_ACQUISITION_STATE_INVALID', 'ADAPTER_ASSESS_FACT_INVALID', 'ADAPTER_ASSESS_SOURCE_UNSUPPORTED', 'ADAPTER_ATTRIBUTION_EVENT_INVALID',
    'ADAPTER_ATTRIBUTION_EVIDENCE_INVALID', 'ADAPTER_ATTRIBUTION_INCONSISTENT', 'ADAPTER_ATTRIBUTION_ORIGIN_INVALID', 'ADAPTER_ATTRIBUTION_ROOT_INVALID',
    'ADAPTER_ATTRIBUTION_SOURCE_UNSUPPORTED', 'ADAPTER_BUNDLE_CONTRACT_UNSUPPORTED', 'ADAPTER_BUNDLE_KEY_UNKNOWN', 'ADAPTER_BUNDLE_NOT_OBJECT',
    'ADAPTER_CASE_FACT_INVALID', 'ADAPTER_CASE_LINK_EVIDENCE_UNSUPPORTED', 'ADAPTER_COVERAGE_INVALID', 'ADAPTER_DB_COUNT_INVALID', 'ADAPTER_DB_READ_INCONSISTENT',
    'ADAPTER_FINDINGS_NOT_LIST', 'ADAPTER_FINDING_CODE_UNKNOWN', 'ADAPTER_FINDING_EVENT_TIME_MISSING', 'ADAPTER_FINDING_GRADE_INVALID',
    'ADAPTER_FINDING_INTEGRITY_INVALID', 'ADAPTER_FINDING_NOT_OBJECT', 'ADAPTER_FINDING_PROPOSITION_STATUS_INVALID', 'ADAPTER_FINDING_SOURCE_INVALID',
    'ADAPTER_FINDING_STATUS_INVALID', 'ADAPTER_FINDING_TIME_BASIS_UNKNOWN', 'ADAPTER_FINDING_TIME_INVALID', 'ADAPTER_FOCUS_INVALID', 'ADAPTER_INTERNAL_ERROR',
    'ADAPTER_LAUNCHER_NAMES_INVALID', 'ADAPTER_LAUNCHER_NAMES_SOURCE_UNSUPPORTED', 'ADAPTER_LAUNCHER_NAMES_UNEXPECTED', 'ADAPTER_LAUNCHER_NAME_INVALID',
    'ADAPTER_LEDGER_UNAVAILABLE', 'ADAPTER_PARSE_STATUS_INVALID', 'ADAPTER_PRESERVATION_FACT_INVALID', 'ADAPTER_PRESERVATION_INCONSISTENT',
    'ADAPTER_PRESERVATION_ROUTE_INVALID', 'ADAPTER_ROWS_NOT_LIST', 'ADAPTER_ROWS_WITHOUT_READABLE_DB', 'ADAPTER_ROW_APP_INVALID', 'ADAPTER_ROW_APP_TOO_LONG',
    'ADAPTER_ROW_BYTES_INVALID', 'ADAPTER_ROW_INTERVAL_INVALID', 'ADAPTER_ROW_NOT_OBJECT', 'ADAPTER_ROW_USER_INVALID', 'ADAPTER_SRUM_FACTS_MISSING',
    'ADAPTER_SRUM_TIME_BASIS_INVALID', 'ADAPTER_TOO_MANY_ACCOUNTS', 'ADAPTER_TOO_MANY_ACCOUNT_LINKS', 'ADAPTER_TOO_MANY_APPS', 'ADAPTER_TOO_MANY_FINDINGS',
    'ADAPTER_TOO_MANY_LAUNCHER_NAMES', 'ADAPTER_TOO_MANY_ROWS')
# I/O notes (NIKKE-SrumIo.psm1 $notes.Add)
$script:IoNotes = @('ASSESS_CASE_BINDING_NOT_AVAILABLE', 'ASSESS_RESULT_NOT_GIVEN', 'ASSESS_SOURCE_UNVERIFIED', 'FOCUS_COVERED_NOT_CONFIRMED', 'LAUNCHER_NAME_LIST_FIXED',
    'PRESERVATION_BINDING_NOT_AVAILABLE', 'PRESERVATION_INTEGRITY_FAILED', 'ROW_CONTENT_NOT_HASH_ANCHORED', 'SRUM_ANALYSIS_NOT_GIVEN', 'SRUM_UTC_READING_UNCONFIRMED',
    'CR1_RECORD_ABSENT_PRODUCER_UNKNOWN', 'CR1_RECORD_VALID_OUTPUTS_MATCHED', 'PRESERVATION_BINDING_CONFIRMED', 'PRESERVATION_BINDING_MISMATCH', 'PRESERVATION_BINDING_NOT_CONFIRMED',
    'CR1_INDEX_STATE_DIFFERS', 'CR1_PARSER_MATCH_NOT_CONFIRMED_BY_SRE', 'CR1_EXTERNAL_RECORD_STATE_DIFFERS', 'FOCUS_COVERED_CR1_CONDITIONS_MET', 'CR1_TOLERANCE_MISMATCH',
    'CR1_TOLERANCE_NOT_RECONSTRUCTED', 'CR1_COVERAGE_CONTRADICTS_CSV', 'CR1_FOCUS_DIFFERS', 'PARSER_RUN_STATE_UNCONFIRMED', 'ROW_CONTENT_MATCHES_CR1_RECORD',
    'CR1_COVERAGE_NOT_USED_PRESERVATION_MISMATCH', 'L07_RECORD_ABSENT', 'L07_PARTIAL_RECORD_IGNORED', 'L07_RECORDED_COMPLETED_UNOBSERVED',
    'SRUMB_NOT_PROVIDED', 'SRUMB_PARTIAL_APPLIED', 'SRUMB_COMPLETE_REPORTED', 'SRUMB_RECORD_PROTECTION_LIMITED',
    # SRE-6 (PM-SRE-RECOVERY-002): recovery facts of the I/O result (Invoke-SioCore); each is cross-checked in Test-SrpRecoveryCross
    'SRUM_DB_ORIGINAL_NOT_CLEAN', 'SRUM_DB_RECOVERED_WORKING_COPY', 'SRUM_DB_RECOVERY_FAILED', 'SRUM_DB_RECOVERY_NOT_ATTEMPTED',
    'SRUM_RECOVERY_LOG_SET_MATCHED', 'SRUM_RECOVERY_LOG_SET_NOT_CHECKED', 'SRUM_RECOVERED_ROWS_WITHHELD')
# SRE-4: I/O coverage decisions (NIKKE-SrumIo.psm1 Get-SioCoverageDecision) and the note each one carries
$script:CovDecisionNote = [ordered]@{
    db_not_read = $null; no_analysis = $null; no_record_covered_not_confirmed = 'FOCUS_COVERED_NOT_CONFIRMED'; no_record_derived_passed = $null
    adopted_cr1_covered = 'FOCUS_COVERED_CR1_CONDITIONS_MET'; cr1_and_csv_agree_not_covered = $null; tolerance_mismatch = 'CR1_TOLERANCE_MISMATCH'
    tolerance_not_reconstructed = 'CR1_TOLERANCE_NOT_RECONSTRUCTED'; contradicts_csv = 'CR1_COVERAGE_CONTRADICTS_CSV'
    focus_differs_covered_not_used = 'CR1_FOCUS_DIFFERS'; focus_differs_derived_passed = 'CR1_FOCUS_DIFFERS'
    preservation_mismatch = 'CR1_COVERAGE_NOT_USED_PRESERVATION_MISMATCH'   # SRE-4-R1 (R02)
}
$script:CovNotes = @('FOCUS_COVERED_NOT_CONFIRMED', 'FOCUS_COVERED_CR1_CONDITIONS_MET', 'CR1_TOLERANCE_MISMATCH', 'CR1_TOLERANCE_NOT_RECONSTRUCTED', 'CR1_COVERAGE_CONTRADICTS_CSV', 'CR1_FOCUS_DIFFERS',
    'CR1_COVERAGE_NOT_USED_PRESERVATION_MISMATCH')
# decisions that pass nothing (not_evaluated) / whose SRE-derived state is 'covered' (Get-SioCoverageDecision)
$script:CovNoPass = @('db_not_read', 'no_analysis', 'no_record_covered_not_confirmed', 'tolerance_mismatch', 'tolerance_not_reconstructed', 'contradicts_csv', 'focus_differs_covered_not_used', 'preservation_mismatch')
$script:CovDerivedCovered = @('no_record_covered_not_confirmed', 'adopted_cr1_covered', 'tolerance_not_reconstructed', 'focus_differs_covered_not_used')
# adapter preservation reasons (NIKKE-SrumAdapter.psm1 Resolve-SraPreservation, R21)
$script:PresReasonLabel = [ordered]@{
    INTEGRITY_MISMATCH_CONFIRMED = '整合性の不一致を確認'; ACQUISITION_RECORD_COMPLETE_CONTRADICTED = '取得記録の「完了」と矛盾'; SET_CHECK_COMPLETE_CONTRADICTED = '保全セットの確認の「完了」と矛盾'
}
# evaluator reason codes in categories[].basis / missing / conditions (NIKKE-SrumEvaluation.psm1) -> Japanese
$script:EvalCodeLabel = @{
    SRUM_NOT_EVALUABLE = 'SRUM全体を評価できない'; SRUM_EVALUABLE = 'SRUMは評価できる'; INPUT_INVALID = '入力が不正'
    PRESERVATION_NOT_ACQUIRED = '保全セットが未取得'; PRESERVATION_FAILED = '保全が失敗または整合性の矛盾'; PRESERVATION_NOT_EVALUATED = '保全が未評価'
    DB_READ_PARSE_FAILED = 'データベースの解析失敗'; DB_READ_UNSUPPORTED = '未対応のデータベース'; DB_READ_NOT_ACQUIRED = 'データベースが未取得'; DB_READ_NOT_EVALUATED = 'データベースの読み取りが未評価'
    UNATTRIBUTED_TRAFFIC_IN_FOCUS = '帰属できない通信が重点期間にある'; APP_NAME_ONLY_OR_UNVERIFIED_TRAFFIC_IN_FOCUS = '名称一致だけ、または関連未確認のアプリの通信が重点期間にある'
    NO_UNATTRIBUTED_TRAFFIC_IN_FOCUS = '重点期間に、帰属できない通信・関連未確認のアプリの通信の記録がない（通信がなかったことは示さない）'
    VERIFIED_TARGET_APP_SENT_IN_FOCUS = '確認済みの関連アプリに重点期間の送信量の記録がある'
    ATTRIBUTION_NOT_AVAILABLE = 'アプリの帰属を評価できない'; NO_VERIFIED_TARGET_SENT_IN_FOCUS = '確認済みの関連アプリの、重点期間の送信量の記録がない（名称一致だけのアプリはここに数えない）'
    APP_NAME_ONLY_OR_UNVERIFIED = '重点期間の通信は、名称一致だけ、または関連未確認のアプリのもの'
    CASE_LINK_MISMATCH = 'SRUMとB0ケースの端末が一致しない'; CASE_LINK_UNCONFIRMED = 'SRUMとB0ケースが同じ端末か未確認'; CASE_LINK_NOT_VERIFIED = '同じ端末であることが確認されていない（申告だけ）'
    FINDING_MATCH_NOT_AVAILABLE = '感染痕跡との照合ができない'; C_NOT_ESTABLISHED = 'Cが成立していない'
    ONLY_SUPPLEMENTARY_FINDINGS = '補助的な所見しかない'; NO_ATTACK_FINDING = '攻撃に関連する所見がない'; NO_COLLECTION_FINDING = '情報収集に関連する所見がない'
    NO_SUPPORTED_COLLECTION_FINDING = '情報収集を裏付ける所見がない'
    PAIR_LIMIT_EXCEEDED = '組み合わせ数が処理上限を超えた（未評価）'; F_SCAN_LIMIT_EXCEEDED = 'Fの走査数が処理上限を超えた（未評価）'; F_EVIDENCE_LIMIT_EXCEEDED = 'Fの根拠IDの数が処理上限を超えた（未評価）'
    NO_USABLE_FINDING_TRAFFIC_PAIR = '使える所見と通信の組み合わせがない'; ACCOUNT_MISMATCH = 'アカウントが一致しない'; APP_MISMATCH = 'アプリが一致しない'
    EVENT_OUTSIDE_FOCUS = '所見の時刻が重点期間の外'; SRUM_UTC_UNCONFIRMED = 'SRUMの時刻がUTCとして未確認のため、厳格な時刻整合は評価しない'
    ACCOUNT_NOT_ALIGNED = 'アカウントが整合しない'; APP_NOT_ALIGNED = 'アプリが整合しない'; TIME_NOT_RELIABLE = '信頼できる時刻の所見がない'; TIME_NOT_ALIGNED = '時刻が整合しない'; NO_SINGLE_ALIGNED_PAIR = '整合する組み合わせがない'
    ATTACK_FINDING_AND_TARGET_SENT_PAIR = '攻撃関連の所見と関連アプリの送信量の組み合わせ'; COLLECTION_FINDING_AND_TARGET_SENT_PAIR = '情報収集関連の所見と関連アプリの送信量の組み合わせ'
    CASE_LINK_VERIFIED = '同じ端末であることを確認済み'; ACCOUNT_ALIGNED = 'アカウントが整合'; APP_ALIGNED = 'アプリが整合'; EVENT_UTC_IN_FOCUS_WINDOW_RECORD_OVERLAP = '信頼できるUTC時刻・評価窓・記録区間が重なる'
    SRUM_TIME_UNCONFIRMED = 'SRUMの時刻がUTCとして未確認'; ACCOUNT_UNCONFIRMED = 'アカウントの対応が未確認'; APP_UNCONFIRMED = 'アプリの対応が未確認'; TIME_UNCONFIRMED = '所見の時刻が信頼できるUTCではない'
    CASE_LINK_USER_REPORTED = '同じ端末であるという申告が前提'; FINDING_STRENGTH_LIMITED = '所見の等級・状態が限定的'; FINDING_INTEGRITY_UNVERIFIED = '所見の完全性が未検証'
    AGENT_START_FAILED_NOT_STARTED = '起動の失敗（起動していない）'; PERSISTENCE_REMNANT_ONLY = '永続化の残骸だけ'; COLLECTION_NAME_ONLY = '情報収集はファイル名の一致だけ'; COLLECTION_SUPPORT_INSUFFICIENT = '情報収集の裏付けが不十分'
}
$script:EvalCodeSet = [System.Collections.Generic.HashSet[string]]::new([string[]]@($script:EvalCodeLabel.Keys), [StringComparer]::Ordinal)
# R03: codes whose meaning rests on SRUM record intervals vs the focus window (conditional when the UTC reading is unconfirmed)
$script:TimeDependentCodes = @('UNATTRIBUTED_TRAFFIC_IN_FOCUS', 'APP_NAME_ONLY_OR_UNVERIFIED_TRAFFIC_IN_FOCUS', 'NO_UNATTRIBUTED_TRAFFIC_IN_FOCUS', 'VERIFIED_TARGET_APP_SENT_IN_FOCUS',
    'NO_VERIFIED_TARGET_SENT_IN_FOCUS', 'APP_NAME_ONLY_OR_UNVERIFIED', 'C_NOT_ESTABLISHED', 'NO_USABLE_FINDING_TRAFFIC_PAIR', 'ATTACK_FINDING_AND_TARGET_SENT_PAIR',
    'COLLECTION_FINDING_AND_TARGET_SENT_PAIR')
$script:TimeSfx = '［SRUMの時刻をUTCと仮定した判定］'
$script:TimeDependentStatements = @('LIM_COVERAGE_GAP', 'LIM_COVERAGE_RETENTION')   # R18
# R10: basis codes per category (evaluator Invoke-SreCore / New-SreFailureOutput)
$script:BasisOf = @{
    A = @('PRESERVATION_NOT_ACQUIRED', 'PRESERVATION_FAILED', 'PRESERVATION_NOT_EVALUATED', 'DB_READ_PARSE_FAILED', 'DB_READ_UNSUPPORTED', 'DB_READ_NOT_ACQUIRED', 'DB_READ_NOT_EVALUATED')
    B = @('UNATTRIBUTED_TRAFFIC_IN_FOCUS', 'APP_NAME_ONLY_OR_UNVERIFIED_TRAFFIC_IN_FOCUS'); C = @('VERIFIED_TARGET_APP_SENT_IN_FOCUS')
    D = @('ATTACK_FINDING_AND_TARGET_SENT_PAIR'); E = @('COLLECTION_FINDING_AND_TARGET_SENT_PAIR')
    F = @('CASE_LINK_VERIFIED', 'ACCOUNT_ALIGNED', 'APP_ALIGNED', 'EVENT_UTC_IN_FOCUS_WINDOW_RECORD_OVERLAP')
}
$script:LimitCodes = @('PAIR_LIMIT_EXCEEDED', 'F_SCAN_LIMIT_EXCEEDED', 'F_EVIDENCE_LIMIT_EXCEEDED')

# R08: the section(s) in which the evaluator emits each statement (Invoke-SreCore $facts / $condObs / $inf / $cannot / $lims)
$script:TimeFacts = @('FACT_UNATTRIBUTED', 'FACT_NAME_ONLY', 'FACT_TARGET_SENT', 'FACT_NO_TARGET_RECORDS', 'FACT_TARGET_SENT_ZERO')
$script:FindingFacts = @('FACT_INFECTION_FINDING', 'FACT_SUPPLEMENTARY_FINDING', 'FACT_COLLECTION_SUPPORTED', 'FACT_COLLECTION_NAME_ONLY', 'FACT_COLLECTION_LIMITED')
$script:SectionOf = @{
    confirmed_facts = @('FACT_EVALUATED', 'FACT_UNATTRIBUTED', 'FACT_NAME_ONLY', 'FACT_TARGET_SENT', 'FACT_NO_TARGET_RECORDS', 'FACT_TARGET_SENT_ZERO', 'FACT_INFECTION_FINDING',
        'FACT_SUPPLEMENTARY_FINDING', 'FACT_COLLECTION_SUPPORTED', 'FACT_COLLECTION_NAME_ONLY', 'FACT_COLLECTION_LIMITED', 'FACT_TIME_ALIGNED')
    conditional_observations = @('OBS_UNATTRIBUTED_TIME_UNCONFIRMED', 'OBS_NAME_ONLY_TIME_UNCONFIRMED', 'OBS_TARGET_SENT_TIME_UNCONFIRMED', 'OBS_NO_TARGET_RECORDS_TIME_UNCONFIRMED',
        'OBS_TARGET_SENT_ZERO_TIME_UNCONFIRMED')
    inferences = @('CAT_B', 'CAT_C', 'CAT_D', 'CAT_E', 'CAT_F', 'CAT_NONE', 'COND_USER_REPORTED', 'COND_LINK_UNCONFIRMED', 'COND_FINDING_LIMITED', 'COND_COLLECTION_NAME_ONLY',
        'COND_SRUM_TIME_UNCONFIRMED')
    cannot_confirm = @('CAT_A', 'CANNOT_CASE_MISMATCH', 'CANNOT_CASE_UNCONFIRMED', 'CANNOT_COLLECTION_NAME_ONLY', 'CANNOT_DEST', 'CANNOT_EXFIL', 'CANNOT_FINDING_MATCH',
        'CANNOT_MISMATCH_UNRELATED', 'CANNOT_NOT_EVALUABLE', 'CANNOT_ORDER', 'CANNOT_TARGET_SENT_UNKNOWN', 'CANNOT_TIME', 'CANNOT_TIME_UNCONFIRMED', 'CANNOT_UNATTRIBUTED',
        'CANNOT_UNOBSERVED')
    limitations = @('COND_USER_REPORTED', 'LIM_ATTRIBUTION_PARTIAL', 'LIM_BYTES_UNKNOWN', 'LIM_CASE_ONLY_INTEGRITY', 'LIM_COVERAGE_GAP', 'LIM_COVERAGE_NOT_EVALUATED',
        'LIM_COVERAGE_RETENTION', 'LIM_DB_PARTIAL', 'LIM_FINDINGS_NOT_USED', 'LIM_FINDING_INTEGRITY_UNVERIFIED', 'LIM_FINDING_MATCH_PARTIAL', 'LIM_FINDING_UNVERIFIED_REPORTED',
        'LIM_F_LIMIT', 'LIM_NOT_SCORE', 'LIM_P404', 'LIM_PAIR_LIMIT', 'LIM_PARTIAL_OVERLAP', 'LIM_PRESERVATION_PARTIAL', 'LIM_SRUM_UTC_UNCONFIRMED', 'LIM_WINDOW_PROVISIONAL')
}
$script:Sections = @('confirmed_facts', 'conditional_observations', 'inferences', 'cannot_confirm', 'limitations')

# ---------------------------------------------------------------- closed sets -> Japanese labels
$script:L = @{
    preservation = [ordered]@{ complete = '完了（保全セットの確認がすべて成立）'; partial = '一部（保全セットの確認が完全ではない）'; not_acquired = '未取得'; failed = '失敗（整合性の矛盾、ハッシュ不一致、取得の失敗など）'; not_evaluated = '未評価' }
    parse_status = [ordered]@{ parsed = '解析済み'; partially_parsed = '一部解析'; parse_failed = '解析失敗'; unsupported_format = '未対応の形式'; unsupported_environment = '未対応の環境'; not_run = '解析結果なし（SRUM Aの出力が渡されていない）' }
    usage_read   = [ordered]@{ all_readable_rows = '読み取れた行はすべて読み取った（SRUM全体の記録が完全であることは示さない）'; some_rows_unreadable_or_unknown = '読み取れない行、または読み取れたか不明な行がある'; not_read = '通信行を読み取っていない'; withheld_recovered_unconfirmed = '回復したデータの受け入れ条件を確認できないため、通信行を評価に使っていない' }
    attribution  = [ordered]@{ complete = '読み取った行ではすべてアプリ・アカウントを識別できた'; partial = '一部の行でアプリまたはアカウントを識別できない'; failed = 'アプリ・アカウントを識別できない'; not_evaluated = '未評価' }
    focus_coverage = [ordered]@{ covered = '重点期間の記録区間に欠落は見当たらない（記録区間の判定であり、全通信行の完全性を示すものではない）'; gap_in_records = '重点期間に記録の欠落がある'; outside_retention = '重点期間の一部が記録の保持期間外'; not_evaluated = '未評価（カバレッジを確認できない）' }
    srum_time_basis = [ordered]@{ utc_confirmed = 'SRUMの時刻はUTCとして確認済み'; utc_unconfirmed = 'SRUMの時刻をUTCとして読むことは未確認（U-5）。重点期間との対応はすべて、UTCと仮定した条件付きの判定' }
    assess_source = [ordered]@{ none = 'Assessの結果は渡されていない'; unverified_in_memory = '出所未確認（メモリ上で渡された結果。正式な実行の結果であることを確認できない）'; synthetic_test = '合成試験用の入力' }
    finding_match = [ordered]@{ available = '照合可能'; partial = '一部照合可能'; unavailable = '照合不可'; not_evaluated = '未評価' }
    case_link    = [ordered]@{ verified = '同じ端末であることを確認済み'; user_reported = '同じ端末であるという利用者の申告だけ（確認していない）'; unconfirmed = '同じ端末かどうか未確認'; mismatch = '端末が一致しない' }
    external_record = [ordered]@{ not_checked = '外部の記録は確認していない'; present = '外部の記録あり'; absent = '外部の記録なし'; malformed = '外部の記録の形式が不正' }
    binding = [ordered]@{
        not_available = '解析結果の出力と保全セットの結び付けはない（CR-1の解析記録がない）'
        not_checked = '保全セットとの結び付けは確認していない（ケースのフォルダが渡されていない）'
        confirmed = 'SREが確認した：外部の記録・今の一覧ファイル・解析記録の一覧ハッシュが一致し、一覧の形式も正しい（作業用コピーの識別は次の行）'
        not_confirmed = '確認できない（外部の記録がない・形式が不正、一覧がない・形式が不正、またはParserとSREの確認結果が一致しない）'
        mismatch = '一致しない（解析に使った一覧・外部の記録・作業用コピーのどれかが矛盾する。保全は失敗として扱う）'
    }
    working_copy = [ordered]@{   # SRE-4-R1 (R01): kept apart from the list binding
        matched = '解析記録の作業用コピーのハッシュが、解析に使った一覧のSRUDB.datの行と一致（SREはSRUDB.dat本体を再計算していない）'
        not_recorded = '解析記録に作業用コピーのハッシュがない（照合していない。保全セットにSRUDB.datが確認されなかった場合）'
        mismatch = '解析記録の作業用コピーのハッシュが、一覧のSRUDB.datの行と一致しない'
        not_checked = '確認できない（ケースのフォルダがない、一覧がない・形式が不正、または一覧が解析時と違う）'
        not_available = '対象外（CR-1の解析記録がない）'
    }
    # SRE-6 (PM-SRE-RECOVERY-002): recovery facts (closed values of the I/O result; never a hash or a path)
    recovery_status = [ordered]@{ not_required = '不要（元のデータベースは正常に閉じられた状態）'; recovered = '解析用のコピーを回復した'; failed = '回復に失敗した'; not_attempted = '回復を行えなかった'
        not_applicable = '対象外（データベースがない、または状態を読み取れない）'; not_recorded = '記録なし（回復の記録を持たない版の解析結果。元のデータベースは正常に閉じられた状態ではなかった）' }
    recovery_method = [ordered]@{ none = 'なし'; ese_soft_recovery_v1 = 'ESEの通常の回復（ログの再適用。ese_soft_recovery_v1）' }
    ese_state = [ordered]@{ clean = '正常に閉じられた状態'; dirty = '正常に閉じられていない状態（書き込みの途中）'; unknown = '不明'; unreadable_header = 'ヘッダーを読み取れない' }
    log_set_check = [ordered]@{ matched = 'SREが今の一覧ファイルから計算し直した値と一致'; mismatch = '一致しない（保全は失敗として扱う）'; not_checked = '照合していない（ケースのフォルダがない、一覧がない・形式が不正、または一覧が解析時と違う）'; not_applicable = '対象外' }
    source_recheck = [ordered]@{ match = '一致'; mismatch = '一致しない（保全は失敗として扱う）'; not_performed = '行っていない' }
    recovery_gate = [ordered]@{ accepted = '使用した（受け入れ条件がすべて成立）'; withheld = '使用していない（受け入れ条件を確認できない）'; not_applicable = '対象外' }
    gate_reason = [ordered]@{ L07_RECORD_ABSENT = 'L4の完了記録がない'; OBSERVATION_NOT_MATCHED = '今回のL4の終了をLauncherが観測していない（観測なし、または後日の調査）'; BINDING_NOT_CONFIRMED = '保全セットとの結び付けを確認できない'
        BINDING_MISMATCH = '保全セットと一致しない'; PRESERVATION_NOT_COMPLETE = '保全の状態が「完了」ではない' }
    gate_reason_user = [ordered]@{ L07_RECORD_ABSENT = '解析ツールの完了の記録がない'; OBSERVATION_NOT_MATCHED = '今回の解析の実行をランチャーが確認していない'; BINDING_NOT_CONFIRMED = '保全した記録との対応を確認できない'
        BINDING_MISMATCH = '保全した記録と一致しない'; PRESERVATION_NOT_COMPLETE = '記録の保全（コピー）の確認が完全ではない' }
    producer = [ordered]@{
        cr1_record_valid = 'CR-1の解析記録あり（形式は正しく、6つの出力ファイルが記録とすべて一致）'
        producer_unknown_no_record = 'CR-1の解析記録なし（生成元の版は不明。旧版とは確認していない。制約付きの評価）'
        no_analysis_output = '解析結果の出力が渡されていない'
    }
    cov_decision = [ordered]@{
        db_not_read = '採用しない（データベースを読み取れていない）'; no_analysis = '採用しない（解析結果がない）'
        no_record_covered_not_confirmed = '「欠落なし」は採用しない（CR-1の解析記録がなく、解析条件を確認できない）'
        no_record_derived_passed = 'SREがCSVの区間から判定した値（CR-1の解析記録なし）'
        adopted_cr1_covered = '採用（CR-1の5条件：記録の検証、記録の判定、許容幅、重点期間、解析状態がすべて成立）'
        cr1_and_csv_agree_not_covered = 'CR-1の記録とCSVの区間の判定が一致'
        tolerance_mismatch = '採用しない（記録の許容幅とCSVから再構成した許容幅が一致しない）'
        tolerance_not_reconstructed = '採用しない（CSVから許容幅を再構成できない）'
        contradicts_csv = '採用しない（CR-1の記録の判定とCSVの区間の判定が矛盾する）'
        focus_differs_covered_not_used = '「欠落なし」は採用しない（評価の重点期間がCR-1の記録の重点期間と違う）'
        focus_differs_derived_passed = 'SREがCSVの区間から判定した値（評価の重点期間がCR-1の記録と違うため、記録の判定は使っていない）'
        preservation_mismatch = '採用しない（保全セットとの不一致が確認されたため、この解析記録の判定は使わない）'
    }
}
$script:Enum = @{
    case_link = @('verified', 'user_reported', 'unconfirmed', 'mismatch'); srum_time_basis = @('utc_confirmed', 'utc_unconfirmed')
    preservation = @('complete', 'partial', 'not_acquired', 'failed', 'not_evaluated')
    db_read = @('parsed', 'partially_parsed', 'parse_failed', 'unsupported', 'not_acquired', 'not_evaluated')
    attribution = @('complete', 'partial', 'failed', 'not_evaluated'); focus_coverage = @('covered', 'gap_in_records', 'outside_retention', 'not_evaluated')
    finding_match = @('available', 'partial', 'unavailable', 'not_evaluated')
    relation = @('path_verified', 'name_only', 'unverified_candidate', 'unrelated', 'unknown'); attr_state = @('resolved', 'unresolved')
    finding_status = @('detected', 'not_detected', 'indeterminate'); grade = @('E1', 'E2', 'E3', 'E4')
    pstatus = @('unknown', 'none_observed', 'suspected', 'probable', 'observed'); integrity = @('verified', 'case_only', 'unverified')
    fact_status = @('confirmed_fact', 'unverified_report', 'not_reported'); eval_state = @('evaluated', 'limit_exceeded', 'not_evaluable')
    dir_state = @('no_records', 'all_known', 'all_unknown', 'mixed'); name_class = @('launcher_main', 'related_component', 'synthetic_test_name')
    names_source = @('fixed_list', 'synthetic_test'); assess_source = @('none', 'unverified_in_memory', 'synthetic_test'); attr_source = @('none', 'synthetic_test')
    run_mode = @('normal', 'synthetic_test_hooks'); route = @('existing_copy', 'none', 'unknown')
    parse_status = @('parsed', 'partially_parsed', 'parse_failed', 'unsupported_format', 'unsupported_environment', 'not_run')
    usage_read = @('all_readable_rows', 'some_rows_unreadable_or_unknown', 'not_read', 'withheld_recovered_unconfirmed'); external_record = @('not_checked', 'present', 'absent', 'malformed')
}

$script:MandatoryBase = @(
    'SRUMの記録だけでは、次のことは確認できません。'
    '・通信先（どこに送ったか）'
    '・送信内容（何を送ったか）'
    '・不正な送信の量（記録された送信量は、正常な通信と区別できない合計値です）'
    '・実際に情報が流出したかどうか'
    '・まだ取得していない証拠に痕跡が存在しないこと'
    '名称が一致した候補アプリの送信量を、不正な送信量と判断することはできません。0、不明、記録なし、取得不能、未評価は、それぞれ違う意味です。'
)
$script:MandatoryEvaluated = 'このレポートは感染度のスコアではありません。A〜Fは序列ではなく、成立した区分はすべて示しています。既存のAssessの判定（所見・等級・流出レベル・推奨対応）は変更していません。'
$script:MandatoryIoFailed = 'A〜Fの評価は実施していません。このレポートは感染度のスコアではありません。既存のAssessの判定（所見・等級・流出レベル・推奨対応）は変更していません。'
$script:SyntheticBanner = '【合成試験の結果】この結果は合成試験用の入力（または試験用の差し替え機能）から作られたもので、実際の調査結果ではありません。'

# ---------------------------------------------------------------- strict field access (R11)
function Stop-Srp([string]$Code) { throw ('SRP:' + $Code) }
function Test-SrpObj($o) { return (($o -is [System.Collections.IDictionary]) -or ($o -is [System.Management.Automation.PSCustomObject])) }
function Test-SrpListV($v) { return (($null -ne $v) -and ($v -is [System.Collections.IList]) -and -not ($v -is [string])) }
function Test-SrpIntV($v) { return ((($v -is [int]) -or ($v -is [long])) -and ($v -ge 0)) }
function Test-SrpHas($o, [string]$Name) {
    if ($o -is [System.Collections.IDictionary]) { return $o.Contains($Name) }
    if ($o -is [System.Management.Automation.PSCustomObject]) { return ($null -ne $o.PSObject.Properties[$Name]) }
    return $false
}
function Get-SrpReq($o, [string]$Name) {
    # the raw value of a REQUIRED field (a list is returned as one object); a missing field is refused
    if (-not (Test-SrpObj $o)) { Stop-Srp 'REPORT_VALUE_INVALID' }
    if ($o -is [System.Collections.IDictionary]) { if (-not $o.Contains($Name)) { Stop-Srp 'REPORT_FIELD_MISSING' }; return , $o[$Name] }
    $p = $o.PSObject.Properties[$Name]; if ($null -eq $p) { Stop-Srp 'REPORT_FIELD_MISSING' }
    return , $p.Value
}
function Get-SrpStr($o, [string]$Name, $Set, [string]$Code = 'REPORT_VALUE_INVALID') {
    $v = Get-SrpReq $o $Name
    if (-not (($v -is [string]) -and (@($Set) -ccontains $v))) { Stop-Srp $Code }
    return $v
}
function Get-SrpStrOrNull($o, [string]$Name, $Set) {
    $v = Get-SrpReq $o $Name
    if ($null -eq $v) { return $null }
    if (-not (($v -is [string]) -and (@($Set) -ccontains $v))) { Stop-Srp 'REPORT_VALUE_INVALID' }
    return $v
}
function Get-SrpBool($o, [string]$Name) { $v = Get-SrpReq $o $Name; if (-not ($v -is [bool])) { Stop-Srp 'REPORT_VALUE_INVALID' }; return $v }
function Get-SrpInt($o, [string]$Name) { $v = Get-SrpReq $o $Name; if (-not (Test-SrpIntV $v)) { Stop-Srp 'REPORT_VALUE_INVALID' }; return $v }
function Get-SrpList($o, [string]$Name, [string]$Code = 'REPORT_VALUE_INVALID') {
    # the ELEMENTS of a REQUIRED list field; a missing field, $null or a scalar is refused (not turned into a list)
    $v = Get-SrpReq $o $Name
    if (-not (Test-SrpListV $v)) { Stop-Srp $Code }
    return , ([object[]]@($v))
}
function Get-SrpObjF($o, [string]$Name, [string]$Code = 'REPORT_VALUE_INVALID') { $v = Get-SrpReq $o $Name; if (-not (Test-SrpObj $v)) { Stop-Srp $Code }; return $v }
function Test-SrpAlias($v, [string]$Pattern) { return (($v -is [string]) -and ($v -cmatch $Pattern)) }
function Get-SrpMany($o, [string[]]$Names) {
    # several REQUIRED fields of one object in one call (same rules as Get-SrpReq)
    $out = [object[]]::new($Names.Length)
    if ($o -is [System.Collections.IDictionary]) { for ($i = 0; $i -lt $Names.Length; $i++) { if (-not $o.Contains($Names[$i])) { Stop-Srp 'REPORT_FIELD_MISSING' }; $out[$i] = $o[$Names[$i]] } }
    elseif ($o -is [System.Management.Automation.PSCustomObject]) { $ps = $o.PSObject.Properties; for ($i = 0; $i -lt $Names.Length; $i++) { $p = $ps[$Names[$i]]; if ($null -eq $p) { Stop-Srp 'REPORT_FIELD_MISSING' }; $out[$i] = $p.Value } }
    else { Stop-Srp 'REPORT_VALUE_INVALID' }
    return , $out
}
function Get-SrpAliasList($o, [string]$Name, [string]$Pattern, $Known, [string]$Code) {
    # a list of unique aliases of one kind, each known ($Known: HashSet or $null = pattern only)
    $out = [System.Collections.Generic.List[string]]::new(); $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $isSet = ($null -ne $Known) -and ($Known -is [System.Collections.Generic.HashSet[string]])   # HashSet or ordinal Dictionary
    foreach ($x in (Get-SrpList $o $Name $Code)) {
        if (-not (($x -is [string]) -and ($x -cmatch $Pattern))) { Stop-Srp 'REPORT_REF_INVALID' }   # (Test-SrpAlias, inline)
        if (-not $seen.Add($x)) { Stop-Srp $Code }
        if ($null -ne $Known) {
            if ($isSet) { $kn = $Known.Contains($x) } else { $kn = $Known.ContainsKey($x) }
            if (-not $kn) { Stop-Srp 'REPORT_REF_INVALID' }
        }
        $out.Add($x)
    }
    return , $out
}
function Get-SrpCodes($o, [string]$Name, $Set) {
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($x in (Get-SrpList $o $Name 'REPORT_CATEGORY_INVALID')) {
        if (-not ($x -is [string])) { Stop-Srp 'REPORT_CODE_UNKNOWN' }
        if (-not $Set.Contains($x)) { Stop-Srp 'REPORT_CODE_UNKNOWN' }   # ordinal set (a hashtable key match would ignore case)
        if ($out -ccontains $x) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
        $out.Add($x)
    }
    return , $out
}
function New-SrpSet($Items) { $h = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal); foreach ($x in @($Items)) { [void]$h.Add([string]$x) }; return , $h }
function Get-SrpLabel([string]$Set, [string]$v) { return $script:L[$Set][$v] }
function Format-SrpN($v) { return ([decimal]$v).ToString('#,0', [System.Globalization.CultureInfo]::InvariantCulture) }

# SRE5-R3 (R06): the evaluator catalog and ledger come only from the evaluator module file NEXT TO THIS FILE (this pure module
# imports nothing itself). The function must exist exactly ONCE in the session and belong to that file (path checked);
# none, several candidates (a same-named module from another path) or another file -> $null, and the report is refused
# (REPORT_CATALOG_UNAVAILABLE). Never a bare name or a module name.
$script:EvalPath = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'NIKKE-SrumEvaluation.psm1'))
function Get-SrpEvalCommand([string]$Name) {
    $c = @(Get-Command -Name $Name -CommandType Function -All -ErrorAction SilentlyContinue)
    if (($c.Count -ne 1) -or ($null -eq $c[0].Module) -or (-not [string]::Equals([System.IO.Path]::GetFullPath([string]$c[0].Module.Path), $script:EvalPath, [StringComparison]::OrdinalIgnoreCase))) { return $null }
    return $c[0]
}
function Get-SrpCatalog {
    $c = Get-SrpEvalCommand 'Get-SreMessageCatalog'
    if ($null -eq $c) { return $null }
    $d = & $c
    if (-not ($d -is [System.Collections.Generic.Dictionary[string, string]]) -or ($d.Count -eq 0)) { return $null }
    return , $d
}
function Get-SrpLedger {
    $c = Get-SrpEvalCommand 'Get-SreLedgerCodes'
    if ($null -eq $c) { return $null }
    $h = New-SrpSet @(& $c)
    if ($h.Count -eq 0) { return $null }
    return , $h
}

# ---------------------------------------------------------------- entry
function New-SreReport {
    <#
      .SYNOPSIS  Pure Japanese report from an Invoke-SreSrumIo result (I/O contract $script:IoContract, with -Evaluate). Never reads or writes files.
      .OUTPUTS   the report result (contract $script:ReportContract; private, local only). On any contract violation: ok = false, text = $null,
                 errors = one code of the closed report error set (an unknown exception is REPORT_INTERNAL_ERROR; its
                 message is never copied).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowNull()]$IoResult)
    try { return (New-SrpCore $IoResult) }
    catch {
        $m = [string]$_.Exception.Message; $code = 'REPORT_INTERNAL_ERROR'
        if ($m.StartsWith('SRP:') -and ($script:ReportErrors -ccontains $m.Substring(4))) { $code = $m.Substring(4) }
        return (New-SrpResult $false @($code) $null $null $null $false $null)
    }
}
function New-SrpResult([bool]$Ok, $Errors, $Kind, $Text, $Src, [bool]$Synthetic, $RunMode) {
    return [pscustomobject][ordered]@{
        contract = $script:ReportContract; report_version = $script:ReportVersion; privacy = 'private_local_only'
        ok = $Ok; errors = @($Errors); report_kind = $Kind; synthetic_test = $Synthetic; run_mode = $RunMode
        format = 'text/plain; charset=utf-8; newline=CRLF'; source_contracts = $Src; text = $Text
    }
}

# ---------------------------------------------------------------- validation: I/O envelope
function Test-SrpEnvelope($R) {
    $c = Get-SrpReq $R 'contract'; if (-not (($c -is [string]) -and ($c -ceq $script:IoContract))) { Stop-Srp 'REPORT_IO_CONTRACT_UNSUPPORTED' }
    $null = Get-SrpStr $R 'io_version' @($script:IoVersion) 'REPORT_VERSION_UNSUPPORTED'
    $null = Get-SrpStr $R 'privacy' @('private_local_only')
    $ok = Get-SrpBool $R 'ok'
    $rm = Get-SrpStr $R 'run_mode' $script:Enum.run_mode
    $errs = Get-SrpList $R 'errors'; $tot = Get-SrpInt $R 'errors_total'; $tr = Get-SrpBool $R 'errors_truncated'
    if ($errs.Count -gt $tot) { Stop-Srp 'REPORT_VALUE_INVALID' }
    if ($tr -ne ($tot -gt $errs.Count)) { Stop-Srp 'REPORT_VALUE_INVALID' }
    $codes = [System.Collections.Generic.List[string]]::new()
    foreach ($e in $errs) {
        $cd = Get-SrpReq $e 'code'
        if (-not (($cd -is [string]) -and ($script:IoErrorCodes -ccontains $cd))) { Stop-Srp 'REPORT_IO_ERROR_UNKNOWN' }
        if (-not ($codes -ccontains $cd)) { $codes.Add($cd) }
    }
    if ($ok) { if (($tot -ne 0) -or $tr) { Stop-Srp 'REPORT_VALUE_INVALID' } }
    else {
        if (($tot -lt 1) -or ($errs.Count -lt 1)) { Stop-Srp 'REPORT_VALUE_INVALID' }
        foreach ($k in @('route', 'source_state', 'integrity', 'coverage', 'cr1', 'l07', 'srumb', 'recovery', 'recovery_gate', 'inputs', 'notes', 'adapter', 'evaluation')) { if ($null -ne (Get-SrpReq $R $k)) { Stop-Srp 'REPORT_VALUE_INVALID' } }
    }
    return @{ Ok = $ok; RunMode = $rm; Codes = $codes; Total = $tot }
}

# ---------------------------------------------------------------- validation: adapter result + evaluator input (R02, R11)
function Read-SrpAdapter($Ad, $Ledger) {
    if (-not (Test-SrpObj $Ad)) { Stop-Srp 'REPORT_ADAPTER_CONTRACT_UNSUPPORTED' }
    $c = Get-SrpReq $Ad 'contract'; if (-not (($c -is [string]) -and ($c -ceq $script:AdapterContract))) { Stop-Srp 'REPORT_ADAPTER_CONTRACT_UNSUPPORTED' }
    $null = Get-SrpStr $Ad 'adapter_version' @($script:AdapterVersion) 'REPORT_VERSION_UNSUPPORTED'
    if (-not (Get-SrpBool $Ad 'ok')) { Stop-Srp 'REPORT_ADAPTER_INVALID' }
    if (((Get-SrpList $Ad 'errors').Count -ne 0) -or ((Get-SrpInt $Ad 'errors_total') -ne 0) -or (Get-SrpBool $Ad 'errors_truncated')) { Stop-Srp 'REPORT_ADAPTER_INVALID' }
    $in = Get-SrpObjF $Ad 'input' 'REPORT_ADAPTER_INVALID'; $dg = Get-SrpObjF $Ad 'diagnostics' 'REPORT_ADAPTER_INVALID'
    $null = Get-SrpStr $in 'contract' @($script:EvalInputContract) 'REPORT_ADAPTER_INVALID'
    $tb = Get-SrpStr $in 'srum_time_basis' $script:Enum.srum_time_basis
    $cl = Get-SrpStr $in 'case_link' $script:Enum.case_link
    $cp = Get-SrpObjF $in 'completeness'; $comp = @{}
    foreach ($k in @('preservation', 'db_read', 'attribution', 'focus_coverage', 'finding_match')) { $comp[$k] = Get-SrpStr $cp $k $script:Enum[$k] }
    $apps = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    foreach ($a in (Get-SrpList $in 'apps')) {
        $ar = Get-SrpReq $a 'app_ref'; if (-not (Test-SrpAlias $ar $script:AppPattern)) { Stop-Srp 'REPORT_REF_INVALID' }
        if ($apps.ContainsKey($ar)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
        $apps[$ar] = Get-SrpStr $a 'nikke_relation' $script:Enum.relation
    }
    # R15: the focus window of the evaluator input (same parse as the evaluator ConvertFrom-SreUtc)
    $fo = Get-SrpObjF $in 'focus'
    $fs = ConvertFrom-SrpUtc (Get-SrpReq $fo 'start_utc'); $fe = ConvertFrom-SrpUtc (Get-SrpReq $fo 'end_utc')
    if (($null -eq $fs) -or ($null -eq $fe) -or ($fs -ge $fe)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    $recKey = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $recWin = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)   # id -> full | partial | outside (+ 'S' = focus sent)
    $exp = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)      # (app|account) -> expected windows
    $accSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    # per record: the SAME rules as Get-SrpReq / Test-SrpAlias / Get-SrpKeyPart, written inline (a PowerShell 5.1
    # function call per field dominated the cost on 10,000+ records); nothing is skipped.
    # R15: the expected window sums are rebuilt from the input records with the evaluator's own rules: interval
    # [start, end) vs focus [s, e): full when start >= s and end <= e; partial when start < e and end > s; else outside
    # (no proration); bytes $null = unknown (never 0); a focus record with a known sent value > 0 is a focus-sent record.
    $srP = $script:SrPattern; $appP = $script:AppPattern; $accP = $script:AccPattern; $utcP = $script:UtcPattern
    $inv = [System.Globalization.CultureInfo]::InvariantCulture
    $sty = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
    $dt = [DateTime]::MinValue
    $recNames = [string[]]@('record_id', 'app_attribution', 'app_ref', 'account_attribution', 'account_ref', 'interval_start_utc', 'interval_end_utc', 'bytes_sent', 'bytes_recvd')
    foreach ($r in (Get-SrpList $in 'records')) {
        $v = Get-SrpMany $r $recNames
        $id = $v[0]; if (-not (($id -is [string]) -and ($id -cmatch $srP))) { Stop-Srp 'REPORT_REF_INVALID' }
        if ($recKey.ContainsKey($id)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
        $k = ''
        foreach ($part in @(@($v[1], $v[2], $appP, $true), @($v[3], $v[4], $accP, $false))) {
            $at = $part[0]; $ref = $part[1]
            if (-not (($at -is [string]) -and (($at -ceq 'resolved') -or ($at -ceq 'unresolved')))) { Stop-Srp 'REPORT_VALUE_INVALID' }
            if ($at -ceq 'unresolved') { if ($null -ne $ref) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }; $kp = '~' }
            else {
                if (-not (($ref -is [string]) -and ($ref -cmatch $part[2]))) { Stop-Srp 'REPORT_REF_INVALID' }
                if ($part[3] -and -not $apps.ContainsKey($ref)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
                if (-not $part[3]) { [void]$accSet.Add($ref) }
                $kp = $ref
            }
            if ($k.Length -eq 0) { $k = $kp + '|' } else { $k += $kp }
        }
        $rs = $null; $re = $null
        if (($v[5] -is [string]) -and ($v[5] -cmatch $utcP) -and [DateTime]::TryParse($v[5], $inv, $sty, [ref]$dt)) { $rs = $dt.Ticks }
        if (($v[6] -is [string]) -and ($v[6] -cmatch $utcP) -and [DateTime]::TryParse($v[6], $inv, $sty, [ref]$dt)) { $re = $dt.Ticks }
        if (($null -eq $rs) -or ($null -eq $re) -or ($rs -ge $re)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
        $bs = ConvertTo-SrpBytes $v[7]; $br = ConvertTo-SrpBytes $v[8]
        if (($rs -ge $fs) -and ($re -le $fe)) { $win = 'full' } elseif (($rs -lt $fe) -and ($re -gt $fs)) { $win = 'partial' } else { $win = 'outside' }
        $e = $null; if (-not $exp.TryGetValue($k, [ref]$e)) { $e = New-SrpExpBucket; $exp[$k] = $e }
        $w = $e[$win]; $w.n++
        if ($bs[0]) { $w.sk++; $w.st += $bs[1]; if ($bs[1] -eq 0) { $w.sz++ } } else { $w.su++ }
        if ($br[0]) { $w.rk++; $w.rt += $br[1]; if ($br[1] -eq 0) { $w.rz++ } } else { $w.ru++ }
        $sent = ($win -cne 'outside') -and $bs[0] -and ($bs[1] -gt 0)
        if ($sent) { [void]$e.Sent.Add($id); $recWin[$id] = $win + 'S' } else { $recWin[$id] = $win }
        $recKey[$id] = $k
    }
    # B / C basis facts from the input (evaluator Invoke-SreCore): focus records of unattributed / name-only-like apps,
    # and focus-sent records of path_verified apps
    $unattrFocus = $false; $nameFocus = $false; $targetSent = $false
    foreach ($k in $exp.Keys) {
        $e = $exp[$k]; $app = $k.Substring(0, $k.IndexOf('|')); $inFocus = (($e.full.n + $e.partial.n) -gt 0)
        if ($app -ceq '~') { if ($inFocus) { $unattrFocus = $true } }
        elseif (@('name_only', 'unverified_candidate', 'unknown') -ccontains $apps[$app]) { if ($inFocus) { $nameFocus = $true } }
        elseif (($apps[$app] -ceq 'path_verified') -and ($e.Sent.Count -gt 0)) { $targetSent = $true }
    }
    $fnd = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal); $linkedIn = 0
    foreach ($f in (Get-SrpList $in 'findings')) {
        $id = Get-SrpReq $f 'finding_id'; if (-not (Test-SrpAlias $id $script:FdPattern)) { Stop-Srp 'REPORT_REF_INVALID' }
        if ($fnd.ContainsKey($id)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
        $code = Get-SrpReq $f 'finding_code'; if (-not (($code -is [string]) -and $Ledger.Contains($code))) { Stop-Srp 'REPORT_FINDING_INVALID' }
        $acc = Get-SrpKeyPart $f 'account_ref' 'account_attribution' $script:AccPattern $null; if ($acc -cne '~') { $linkedIn++; [void]$accSet.Add($acc) }
        $fapp = Get-SrpKeyPart $f 'app_ref' 'app_attribution' $script:AppPattern $apps
        $fnd[$id] = @{ Code = $code; Status = (Get-SrpStr $f 'finding_status' $script:Enum.finding_status); Grade = (Get-SrpStrOrNull $f 'evidence_grade' $script:Enum.grade)
            PStatus = (Get-SrpStr $f 'proposition_status' $script:Enum.pstatus); Integrity = (Get-SrpStr $f 'evidence_integrity' $script:Enum.integrity); Acc = $acc; App = $fapp }
    }

    # diagnostics (the fields the report relies on; all must agree with the evaluator input)
    $ns = Get-SrpStr $dg 'launcher_names_source' $script:Enum.names_source
    $as = Get-SrpStr $dg 'assess_source' $script:Enum.assess_source
    $ats = Get-SrpStr $dg 'attribution_evidence_source' $script:Enum.attr_source
    if ((Get-SrpStr $dg 'srum_time_basis' $script:Enum.srum_time_basis) -cne $tb) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if (((Get-SrpInt $dg 'rows') -ne $recKey.Count) -or ((Get-SrpInt $dg 'apps') -ne $apps.Count) -or ((Get-SrpInt $dg 'findings') -ne $fnd.Count)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    $rc = Get-SrpObjF $dg 'app_relations'
    foreach ($rel in $script:Enum.relation) { $n = 0; foreach ($v in $apps.Values) { if ($v -ceq $rel) { $n++ } }; if ((Get-SrpInt $rc $rel) -ne $n) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' } }
    $linked = Get-SrpInt $dg 'findings_account_linked'; if ($linked -ne $linkedIn) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    $readUnver = Get-SrpInt $dg 'findings_integrity_read_as_unverified'
    $pres = [System.Collections.Generic.List[string]]::new()
    foreach ($x in (Get-SrpList $dg 'preservation_reasons')) {
        if (-not (($x -is [string]) -and $script:PresReasonLabel.Contains($x) -and (@($script:PresReasonLabel.Keys) -ccontains $x))) { Stop-Srp 'REPORT_CODE_UNKNOWN' }
        if ($pres -ccontains $x) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
        $pres.Add($x)
    }
    # R21: reasons exist only for a confirmed integrity mismatch (preservation failed), and then name it
    if (($pres.Count -gt 0) -and (($comp['preservation'] -cne 'failed') -or -not ($pres -ccontains 'INTEGRITY_MISMATCH_CONFIRMED'))) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }

    # R02: name classes. Every name_only app has exactly one class; nothing else has one; class matches the name source.
    $classOf = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    foreach ($nc in (Get-SrpList $dg 'name_only_classes' 'REPORT_NAME_CLASS_INVALID')) {
        if (-not (Test-SrpObj $nc)) { Stop-Srp 'REPORT_NAME_CLASS_INVALID' }
        $ar = Get-SrpReq $nc 'app_ref'; $cv = Get-SrpReq $nc 'name_class'
        if (-not ((Test-SrpAlias $ar $script:AppPattern) -and ($cv -is [string]) -and ($script:Enum.name_class -ccontains $cv))) { Stop-Srp 'REPORT_NAME_CLASS_INVALID' }
        if ($classOf.ContainsKey($ar)) { Stop-Srp 'REPORT_NAME_CLASS_INVALID' }                                   # duplicate
        if (-not ($apps.ContainsKey($ar) -and ($apps[$ar] -ceq 'name_only'))) { Stop-Srp 'REPORT_NAME_CLASS_INVALID' }   # unknown app / not name_only
        if (($ns -ceq 'fixed_list') -and ($cv -ceq 'synthetic_test_name')) { Stop-Srp 'REPORT_NAME_CLASS_INVALID' }
        if (($ns -ceq 'synthetic_test') -and ($cv -cne 'synthetic_test_name')) { Stop-Srp 'REPORT_NAME_CLASS_INVALID' }
        $classOf[$ar] = $cv
    }
    foreach ($k in $apps.Keys) { if (($apps[$k] -ceq 'name_only') -and -not $classOf.ContainsKey($k)) { Stop-Srp 'REPORT_NAME_CLASS_INVALID' } }   # missing class
    $cc = Get-SrpObjF $dg 'name_class_counts' 'REPORT_NAME_CLASS_INVALID'
    foreach ($cls in $script:Enum.name_class) { $n = 0; foreach ($v in $classOf.Values) { if ($v -ceq $cls) { $n++ } }; $got = Get-SrpReq $cc $cls; if (-not ((Test-SrpIntV $got) -and ($got -eq $n))) { Stop-Srp 'REPORT_NAME_CLASS_INVALID' } }
    $used = Get-SrpInt $dg 'launcher_names_used'; if (($ns -ceq 'fixed_list') -and ($used -ne 5)) { Stop-Srp 'REPORT_NAME_CLASS_INVALID' }

    # Assess source vs finding match and integrity (R19); attribution evidence vs path_verified (SRE-2d)
    if (($as -ceq 'none') -and ($comp['finding_match'] -cne 'unavailable')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if (($as -ceq 'none') -and ($fnd.Count -gt 0)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }   # R17: no Assess result -> no finding (I/O passes findings only with it)
    if ($as -ceq 'unverified_in_memory') {
        if (@('partial', 'unavailable') -cnotcontains $comp['finding_match']) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
        foreach ($v in $fnd.Values) { if ($v.Integrity -cne 'unverified') { Stop-Srp 'REPORT_CROSS_INCONSISTENT' } }
        if ($readUnver -ne $fnd.Count) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    } elseif ($readUnver -ne 0) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if (($comp['finding_match'] -ceq 'available') -and ($as -cne 'synthetic_test')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    $anyPv = $false; foreach ($v in $apps.Values) { if ($v -ceq 'path_verified') { $anyPv = $true } }
    if ($anyPv -and ($ats -cne 'synthetic_test')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }

    $synth = ($as -ceq 'synthetic_test') -or ($ns -ceq 'synthetic_test') -or ($ats -ceq 'synthetic_test') -or ($linked -gt 0)
    return @{ TimeBasis = $tb; CaseLink = $cl; Comp = $comp; Apps = $apps; RecKey = $recKey; RecWin = $recWin; Exp = $exp; Accounts = $accSet; Findings = $fnd; ClassOf = $classOf
        NamesSource = $ns; AssessSource = $as; PresReasons = $pres; AnyPathVerified = $anyPv; Synthetic = $synth
        UnattrFocus = $unattrFocus; NameFocus = $nameFocus; TargetSent = $targetSent }
}
function ConvertFrom-SrpUtc($v) {
    # same rule as the evaluator ConvertFrom-SreUtc: strict UTC text that parses to a real instant -> ticks, else $null
    if (-not (($v -is [string]) -and ($v -cmatch $script:UtcPattern))) { return $null }
    $d = [DateTime]::MinValue
    $sty = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
    if (-not [DateTime]::TryParse($v, [System.Globalization.CultureInfo]::InvariantCulture, $sty, [ref]$d)) { return $null }
    return $d.Ticks
}
function ConvertTo-SrpBytes($v) {
    # same rule as the evaluator ConvertTo-SreBytes: $null = unknown (kept apart from 0); integer types only, >= 0
    # (the evaluator accepted the input, so anything else here is a contradiction). Returns @(known, value).
    if ($null -eq $v) { return , @($false, [long]0) }
    foreach ($t in @([byte], [int16], [uint16], [int32], [uint32], [int64])) { if ($v -is $t) { if ($v -lt 0) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }; return , @($true, [long]$v) } }
    if (($v -is [uint64]) -and ($v -le [uint64][long]::MaxValue)) { return , @($true, [long]$v) }
    Stop-Srp 'REPORT_CROSS_INCONSISTENT'
}
function New-SrpExpBucket {
    $mk = { @{ n = 0; sk = 0; su = 0; sz = 0; st = [decimal]0; rk = 0; ru = 0; rz = 0; rt = [decimal]0 } }
    return @{ full = (& $mk); partial = (& $mk); outside = (& $mk); Sent = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal) }
}
function Get-SrpKeyPart($o, [string]$RefName, [string]$AttrName, [string]$Pattern, $Apps) {
    # resolved -> the alias (known app when $Apps is given), unresolved -> '~' (the ref must be $null)
    $at = Get-SrpStr $o $AttrName $script:Enum.attr_state; $ref = Get-SrpReq $o $RefName
    if ($at -ceq 'unresolved') { if ($null -ne $ref) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }; return '~' }
    if (-not (Test-SrpAlias $ref $Pattern)) { Stop-Srp 'REPORT_REF_INVALID' }
    if (($null -ne $Apps) -and -not $Apps.ContainsKey($ref)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    return $ref
}

# ---------------------------------------------------------------- validation: traffic (R07; evaluator ConvertTo-SreAccOut / DirOut)
function Read-SrpDir($W, [string]$Name, [int]$Records) {
    $d = Get-SrpObjF $W $Name 'REPORT_TRAFFIC_INVALID'
    $st = Get-SrpReq $d 'state'; $kr = Get-SrpReq $d 'known_records'; $ur = Get-SrpReq $d 'unknown_records'; $kz = Get-SrpReq $d 'known_zero_records'; $kt = Get-SrpReq $d 'known_total'
    if (-not (($st -is [string]) -and ($script:Enum.dir_state -ccontains $st) -and (Test-SrpIntV $kr) -and (Test-SrpIntV $ur) -and (Test-SrpIntV $kz))) { Stop-Srp 'REPORT_TRAFFIC_INVALID' }
    if (($kr + $ur) -ne $Records) { Stop-Srp 'REPORT_TRAFFIC_INVALID' }
    if ($kz -gt $kr) { Stop-Srp 'REPORT_TRAFFIC_INVALID' }
    if ($kr -eq 0) { if ($null -ne $kt) { Stop-Srp 'REPORT_TRAFFIC_INVALID' } }   # all unknown / no record: never 0 bytes
    else {
        if (-not (Test-SrpIntV $kt)) { Stop-Srp 'REPORT_TRAFFIC_INVALID' }
        if (($kt -eq 0) -ne ($kz -eq $kr)) { Stop-Srp 'REPORT_TRAFFIC_INVALID' }    # total 0 <=> every known value is 0
    }
    $want = 'mixed'; if ($Records -eq 0) { $want = 'no_records' } elseif ($ur -eq 0) { $want = 'all_known' } elseif ($kr -eq 0) { $want = 'all_unknown' }
    if ($st -cne $want) { Stop-Srp 'REPORT_TRAFFIC_INVALID' }
    $tot = [decimal]0; if ($kr -gt 0) { $tot = [decimal]$kt }
    return @{ Known = [decimal]$kr; Unknown = [decimal]$ur; Zero = [decimal]$kz; Total = $tot }
}
function Read-SrpWindow($B, [string]$Name) {
    $w = Get-SrpObjF $B $Name 'REPORT_TRAFFIC_INVALID'
    $rc = Get-SrpReq $w 'records'; if (-not (Test-SrpIntV $rc)) { Stop-Srp 'REPORT_TRAFFIC_INVALID' }
    return @{ Records = [decimal]$rc; Sent = (Read-SrpDir $w 'sent' $rc); Recvd = (Read-SrpDir $w 'recvd' $rc) }
}
function Test-SrpWindowEq($W, $E) {
    # R15: a window of the evaluation vs the expectation from the input; a total beyond [long] cannot be a valid output
    if (($E.st -gt [decimal][long]::MaxValue) -or ($E.rt -gt [decimal][long]::MaxValue)) { Stop-Srp 'REPORT_TRAFFIC_INVALID' }
    if ($W.Records -ne [decimal]$E.n) { Stop-Srp 'REPORT_TRAFFIC_INVALID' }
    if (($W.Sent.Known -ne [decimal]$E.sk) -or ($W.Sent.Unknown -ne [decimal]$E.su) -or ($W.Sent.Zero -ne [decimal]$E.sz) -or ($W.Sent.Total -ne $E.st)) { Stop-Srp 'REPORT_TRAFFIC_INVALID' }
    if (($W.Recvd.Known -ne [decimal]$E.rk) -or ($W.Recvd.Unknown -ne [decimal]$E.ru) -or ($W.Recvd.Zero -ne [decimal]$E.rz) -or ($W.Recvd.Total -ne $E.rt)) { Stop-Srp 'REPORT_TRAFFIC_INVALID' }
}
function Read-SrpTraffic($Tr, $A) {
    if (-not (Test-SrpObj $Tr)) { Stop-Srp 'REPORT_TRAFFIC_INVALID' }
    if ((Get-SrpReq $Tr 'focus_interval') -isnot [string] -or (Get-SrpReq $Tr 'focus_interval') -cne 'start_inclusive_end_exclusive') { Stop-Srp 'REPORT_TRAFFIC_INVALID' }
    $pp = Get-SrpReq $Tr 'partial_overlap_prorated'; if (-not (($pp -is [bool]) -and ($pp -eq $false))) { Stop-Srp 'REPORT_TRAFFIC_INVALID' }
    $out = [System.Collections.Generic.List[object]]::new(); $seenKey = New-SrpSet @(); $seenSent = New-SrpSet @(); $allRecs = [decimal]0
    foreach ($b in (Get-SrpList $Tr 'buckets' 'REPORT_TRAFFIC_INVALID')) {
        if (-not (Test-SrpObj $b)) { Stop-Srp 'REPORT_TRAFFIC_INVALID' }
        $app = Get-SrpKeyPart $b 'app_ref' 'app_attribution' $script:AppPattern $A.Apps
        $acc = Get-SrpKeyPart $b 'account_ref' 'account_attribution' $script:AccPattern $null
        $rel = Get-SrpReq $b 'app_relation'
        if ($app -ceq '~') { if ($null -ne $rel) { Stop-Srp 'REPORT_TRAFFIC_INVALID' } }
        elseif (-not (($rel -is [string]) -and ($rel -ceq $A.Apps[$app]))) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }        # same relation as the adapter app list
        $key = $app + '|' + $acc
        if (-not $seenKey.Add($key)) { Stop-Srp 'REPORT_TRAFFIC_INVALID' }                                           # duplicate (app, account) bucket
        $wf = Read-SrpWindow $b 'in_focus_full'; $wp = Read-SrpWindow $b 'in_focus_partial'; $wo = Read-SrpWindow $b 'outside_focus'
        $n = $wf.Records + $wp.Records + $wo.Records
        if ($n -lt 1) { Stop-Srp 'REPORT_TRAFFIC_INVALID' }
        if (-not $A.Exp.ContainsKey($key)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }                                    # no input record of this bucket
        $ex = $A.Exp[$key]
        # R15: each window equals the sums rebuilt from the input records (records, known / unknown / zero counts, totals)
        foreach ($pair in @(@($wf, $ex.full), @($wp, $ex.partial), @($wo, $ex.outside))) { Test-SrpWindowEq $pair[0] $pair[1] }
        $allRecs += $n
        $ids = Get-SrpAliasList $b 'focus_sent_record_ids' $script:SrPattern $null 'REPORT_TRAFFIC_INVALID'
        foreach ($id in $ids) { if (-not ($A.RecKey.ContainsKey($id) -and ($A.RecKey[$id] -ceq $key))) { Stop-Srp 'REPORT_TRAFFIC_INVALID' }; if (-not $seenSent.Add($id)) { Stop-Srp 'REPORT_TRAFFIC_INVALID' } }
        # every focus record with a known sent value > 0 is listed, nothing else (evaluator FocusSent): exactly the rebuilt set
        if ($ids.Count -ne $ex.Sent.Count) { Stop-Srp 'REPORT_TRAFFIC_INVALID' }
        foreach ($id in $ids) { if (-not $ex.Sent.Contains($id)) { Stop-Srp 'REPORT_TRAFFIC_INVALID' } }
        $out.Add(@{ App = $app; Acc = $acc; Rel = $rel; Full = $wf; Partial = $wp; Outside = $wo; SentIds = $ids })
    }
    if ($allRecs -ne [decimal]$A.RecKey.Count) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    return , $out
}

# ---------------------------------------------------------------- validation: categories and headline (R10)
function Read-SrpCategories($Ev, $A, [bool]$TrafficNull) {
    $by = @{}
    foreach ($c in (Get-SrpList $Ev 'categories' 'REPORT_CATEGORY_INVALID')) {
        if (-not (Test-SrpObj $c)) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
        $id = Get-SrpReq $c 'id'
        if (-not (($id -is [string]) -and (@('A', 'B', 'C', 'D', 'E', 'F') -ccontains $id)) -or $by.ContainsKey($id)) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
        $o = @{ Id = $id; Est = (Get-SrpBool $c 'established'); Cond = (Get-SrpBool $c 'conditional'); State = (Get-SrpStr $c 'evaluation_state' $script:Enum.eval_state 'REPORT_CATEGORY_INVALID')
            Basis = (Get-SrpCodes $c 'basis' $script:EvalCodeSet); Missing = (Get-SrpCodes $c 'missing' $script:EvalCodeSet); Conditions = (Get-SrpCodes $c 'conditions' $script:EvalCodeSet)
            Fds = (Get-SrpAliasList $c 'finding_ids' $script:FdPattern $A.Findings 'REPORT_CATEGORY_INVALID') }
        $null = Get-SrpAliasList $c 'app_refs' $script:AppPattern $A.Apps 'REPORT_CATEGORY_INVALID'
        $null = Get-SrpAliasList $c 'account_refs' $script:AccPattern $A.Accounts 'REPORT_CATEGORY_INVALID'   # R17: accounts of the input records / findings
        $rids = Get-SrpAliasList $c 'record_ids' $script:SrPattern $A.RecKey 'REPORT_CATEGORY_INVALID'
        # R16: B refers to focus records of unattributed / name-only-like apps; C-F to focus-sent records of path_verified apps
        foreach ($rid in $rids) {
            $kk = $A.RecKey[$rid]; $ap = $kk.Substring(0, $kk.IndexOf('|')); $wn = $A.RecWin[$rid]
            if ($wn.StartsWith('outside')) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
            if ($id -ceq 'B') { if (-not (($ap -ceq '~') -or (@('name_only', 'unverified_candidate', 'unknown') -ccontains $A.Apps[$ap]))) { Stop-Srp 'REPORT_CATEGORY_INVALID' } }
            elseif (-not (($ap -cne '~') -and ($A.Apps[$ap] -ceq 'path_verified') -and $wn.EndsWith('S'))) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
        }
        # generic combination rules
        if ($o.Cond -and -not $o.Est) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
        if ($o.Est -ne ($o.Missing.Count -eq 0)) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
        if ($o.Est -ne ($o.Basis.Count -gt 0)) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
        if ($o.Cond -ne ($o.Conditions.Count -gt 0)) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
        if (($o.State -cne 'evaluated') -and $o.Est) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
        if ($o.State -ceq 'limit_exceeded') {
            if (@('D', 'E', 'F') -cnotcontains $id) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
            $hit = $false; foreach ($x in $o.Missing) { if ($script:LimitCodes -ccontains $x) { $hit = $true } }; if (-not $hit) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
        }
        foreach ($x in $o.Basis) { if ($script:BasisOf[$id] -cnotcontains $x) { Stop-Srp 'REPORT_CATEGORY_INVALID' } }
        if (-not $o.Est -and ($o.Fds.Count -gt 0)) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
        $by[$id] = $o
    }
    if ($by.Count -ne 6) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
    $aEst = $by['A'].Est
    # A <=> SRUM not evaluable from the completeness (evaluator: preservation / db_read reasons) <=> no traffic
    $aWant = (@('not_acquired', 'failed', 'not_evaluated') -ccontains $A.Comp['preservation']) -or (@('parse_failed', 'unsupported', 'not_acquired', 'not_evaluated') -ccontains $A.Comp['db_read'])
    if (($aEst -ne $aWant) -or ($aEst -ne $TrafficNull)) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
    if ($by['A'].State -cne 'evaluated') { Stop-Srp 'REPORT_CATEGORY_INVALID' }
    if ($aEst) {
        foreach ($id in @('B', 'C', 'D', 'E', 'F')) { $o = $by[$id]; if ($o.Est -or ($o.State -cne 'not_evaluable') -or ($o.Missing -cnotcontains 'SRUM_NOT_EVALUABLE')) { Stop-Srp 'REPORT_CATEGORY_INVALID' } }
    } else {
        if ((@($by['A'].Missing) -join ',') -cne 'SRUM_EVALUABLE') { Stop-Srp 'REPORT_CATEGORY_INVALID' }
        foreach ($id in @('B', 'C', 'D', 'E', 'F')) { if ($by[$id].Missing -ccontains 'SRUM_NOT_EVALUABLE') { Stop-Srp 'REPORT_CATEGORY_INVALID' } }
        foreach ($id in @('B', 'C', 'D', 'E')) { if ($by[$id].State -ceq 'not_evaluable') { Stop-Srp 'REPORT_CATEGORY_INVALID' } }
        # R16 (evaluator Invoke-SreCore): B <=> focus records of unattributed / name-only-like apps, with the matching basis;
        # C <=> usable attribution and a focus-sent record of a path_verified app; D, E, F only on top of C
        $b = $by['B']
        if ($b.Est -ne ($A.UnattrFocus -or $A.NameFocus)) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
        if (($b.Basis -ccontains 'UNATTRIBUTED_TRAFFIC_IN_FOCUS') -ne $A.UnattrFocus) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
        if (($b.Basis -ccontains 'APP_NAME_ONLY_OR_UNVERIFIED_TRAFFIC_IN_FOCUS') -ne $A.NameFocus) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
        $cWant = (@('complete', 'partial') -ccontains $A.Comp['attribution']) -and $A.TargetSent
        if ($by['C'].Est -ne $cWant) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
        foreach ($id in @('D', 'E', 'F')) { if ($by[$id].Est -and -not $by['C'].Est) { Stop-Srp 'REPORT_CATEGORY_INVALID' } }
        $f = $by['F']
        if ($A.TimeBasis -ceq 'utc_unconfirmed') {
            # R25: F is not evaluated at all; B / C rest on the record intervals and are conditional
            if ($f.Est -or ($f.State -cne 'not_evaluable') -or ($f.Missing -cnotcontains 'SRUM_UTC_UNCONFIRMED')) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
            foreach ($id in @('B', 'C')) { if ($by[$id].Est -and ($by[$id].Conditions -cnotcontains 'SRUM_TIME_UNCONFIRMED')) { Stop-Srp 'REPORT_CATEGORY_INVALID' } }
        } else {
            if (($f.State -ceq 'not_evaluable') -or ($f.Missing -ccontains 'SRUM_UTC_UNCONFIRMED')) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
            foreach ($id in @('B', 'C', 'D', 'E', 'F')) { if ($by[$id].Conditions -ccontains 'SRUM_TIME_UNCONFIRMED') { Stop-Srp 'REPORT_CATEGORY_INVALID' } }
        }
    }
    # headline: evaluator rule (A when A; else the first established of F, E, D, C, B; else null)
    $want = $null
    if ($aEst) { $want = 'A' } else { foreach ($id in @('F', 'E', 'D', 'C', 'B')) { if ($by[$id].Est) { $want = $id; break } } }
    $hl = Get-SrpReq $Ev 'headline_category'
    if ($null -eq $want) { if ($null -ne $hl) { Stop-Srp 'REPORT_CATEGORY_INVALID' } }
    elseif (-not (($hl -is [string]) -and ($hl -ceq $want))) { Stop-Srp 'REPORT_CATEGORY_INVALID' }
    return @{ By = $by; Headline = $want }
}

# ---------------------------------------------------------------- validation: findings observed + statements (R08)
function Get-SrpExpectedRole($Src) {
    # R17-a (mirror of the evaluator's Get-SreFindingRole): qualifying = detected and status >= suspected; full strength =
    # qualifying, grade >= E3, status >= probable, integrity verified / case_only. A null grade (valid only for a finding
    # that is not detected) ranks 0. collection_name is name_only, never supported.
    $class = $script:SrpFindingClass[$Src.Code]; if ($null -eq $class) { $class = 'not_used' }
    $sr = $script:SrpStatusRank[$Src.PStatus]; $gr = 0; if ($null -ne $Src.Grade) { $gr = $script:SrpGradeRank[$Src.Grade] }
    $qual = (($Src.Status -ceq 'detected') -and ($sr -ge 2))
    if (-not $qual) { return @{ Class = $class; Role = 'not_detected'; Coll = $null } }
    $full = ($gr -ge 3) -and ($sr -ge 3) -and (@('verified', 'case_only') -ccontains $Src.Integrity)
    switch -CaseSensitive ($class) {
        'infection_strong'   { return @{ Class = $class; Role = 'd_basis'; Coll = $null } }
        'infection_limited'  { return @{ Class = $class; Role = 'd_basis'; Coll = $null } }
        'collection_name'    { return @{ Class = $class; Role = 'd_basis'; Coll = 'name_only' } }
        'collection_support' { return @{ Class = $class; Role = 'd_basis'; Coll = $(if ($full) { 'supported' } else { 'support_insufficient' }) } }
        'supplementary'      { return @{ Class = $class; Role = 'supplementary'; Coll = $null } }
    }
    return @{ Class = $class; Role = 'not_used'; Coll = $null }
}
function Read-SrpObserved($Ev, $A, $Cats) {
    $obs = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $usable = (@('unavailable', 'not_evaluated') -cnotcontains $A.Comp['finding_match'])
    foreach ($ob in (Get-SrpList $Ev 'findings_observed' 'REPORT_FINDING_INVALID')) {
        if (-not (Test-SrpObj $ob)) { Stop-Srp 'REPORT_FINDING_INVALID' }
        $id = Get-SrpReq $ob 'finding_id'
        if (-not (Test-SrpAlias $id $script:FdPattern)) { Stop-Srp 'REPORT_FINDING_INVALID' }
        if ($obs.ContainsKey($id)) { Stop-Srp 'REPORT_FINDING_INVALID' }                         # duplicate id
        if (-not $A.Findings.ContainsKey($id)) { Stop-Srp 'REPORT_FINDING_INVALID' }             # not in the adapter input
        $src = $A.Findings[$id]
        $code = Get-SrpReq $ob 'finding_code'; $gr = Get-SrpReq $ob 'evidence_grade'; $ps = Get-SrpReq $ob 'proposition_status'
        $ig = Get-SrpReq $ob 'evidence_integrity'; $fst = Get-SrpReq $ob 'finding_status'; $fs = Get-SrpReq $ob 'fact_status'
        if (-not (($code -is [string]) -and ($code -ceq $src.Code))) { Stop-Srp 'REPORT_FINDING_INVALID' }
        if ($null -eq $src.Grade) { if ($null -ne $gr) { Stop-Srp 'REPORT_FINDING_INVALID' } } elseif (-not (($gr -is [string]) -and ($gr -ceq $src.Grade))) { Stop-Srp 'REPORT_FINDING_INVALID' }
        if (-not (($ps -is [string]) -and ($ps -ceq $src.PStatus) -and ($ig -is [string]) -and ($ig -ceq $src.Integrity) -and ($fst -is [string]) -and ($fst -ceq $src.Status))) { Stop-Srp 'REPORT_FINDING_INVALID' }
        if (-not (($fs -is [string]) -and ($script:Enum.fact_status -ccontains $fs))) { Stop-Srp 'REPORT_FINDING_INVALID' }
        if (($fs -ceq 'unverified_report') -and ($ig -cne 'unverified')) { Stop-Srp 'REPORT_FINDING_INVALID' }
        if (($fs -ceq 'confirmed_fact') -and ($ig -ceq 'unverified')) { Stop-Srp 'REPORT_FINDING_INVALID' }
        # R17: references equal the input finding; role / strength / fact_status follow the evaluator
        # (Get-SreFindingRole: not qualifying (not detected) -> not_detected; collection strength only for d_basis;
        #  fact_status: A established -> not_reported; d_basis / supplementary + unverified -> unverified_report;
        #  d_basis / supplementary + not unverified + finding match usable -> confirmed_fact; otherwise not_reported)
        # (evaluator findings_observed: account_ref / app_ref = the alias or $null; '~' below stands for $null)
        foreach ($pr in @(@('account_ref', $src.Acc, $script:AccPattern), @('app_ref', $src.App, $script:AppPattern))) {
            $rv = Get-SrpReq $ob $pr[0]
            if ($null -eq $rv) { if ($pr[1] -cne '~') { Stop-Srp 'REPORT_FINDING_INVALID' } }
            elseif (-not ((Test-SrpAlias $rv $pr[2]) -and ($rv -ceq $pr[1]))) { Stop-Srp 'REPORT_FINDING_INVALID' }
        }
        $role = Get-SrpStr $ob 'role' @('d_basis', 'supplementary', 'not_used', 'not_detected') 'REPORT_FINDING_INVALID'
        $cs = Get-SrpStrOrNull $ob 'collection_strength' @('supported', 'support_insufficient', 'name_only')
        if (($fst -cne 'detected') -ne ($role -ceq 'not_detected')) { Stop-Srp 'REPORT_FINDING_INVALID' }
        if (($null -ne $cs) -and ($role -cne 'd_basis')) { Stop-Srp 'REPORT_FINDING_INVALID' }
        # R17-a: SRE class, role and collection strength exactly as Get-SreFindingRole derives them from THIS input finding
        $want = Get-SrpExpectedRole $src
        $scl = Get-SrpReq $ob 'sre_class'   # SRE-4 (R2a residual): a scalar string only (a list holding the class is refused)
        if (-not (($scl -is [string]) -and ($scl -ceq $want.Class))) { Stop-Srp 'REPORT_FINDING_INVALID' }
        if (($role -cne $want.Role) -or ($cs -cne $want.Coll)) { Stop-Srp 'REPORT_FINDING_INVALID' }
        $usedRole = (@('d_basis', 'supplementary') -ccontains $role)
        $wantFs = 'not_reported'
        if (-not $Cats.By['A'].Est) {
            if ($usedRole -and ($ig -ceq 'unverified')) { $wantFs = 'unverified_report' }
            elseif ($usedRole -and $usable) { $wantFs = 'confirmed_fact' }
        }
        if ($fs -cne $wantFs) { Stop-Srp 'REPORT_FINDING_INVALID' }
        $kind = 'FACT_INFECTION_FINDING'
        if ($role -ceq 'supplementary') { $kind = 'FACT_SUPPLEMENTARY_FINDING' }
        elseif ($cs -ceq 'supported') { $kind = 'FACT_COLLECTION_SUPPORTED' } elseif ($cs -ceq 'name_only') { $kind = 'FACT_COLLECTION_NAME_ONLY' } elseif ($cs -ceq 'support_insufficient') { $kind = 'FACT_COLLECTION_LIMITED' }
        $obs[$id] = @{ Code = $code; Grade = $gr; PStatus = $ps; FactStatus = $fs; FactKind = $kind }
    }
    if ($obs.Count -ne $A.Findings.Count) { Stop-Srp 'REPORT_FINDING_INVALID' }
    return , $obs
}
function Read-SrpStatements($Ev, $A, $Cats, $Obs, $Cat) {
    $sts = Get-SrpObjF $Ev 'statements' 'REPORT_STATEMENT_UNKNOWN'
    $appSet = New-SrpSet @($A.Apps.Keys)
    $out = @{}; $ids = @{}
    foreach ($sec in $script:Sections) {
        $list = [System.Collections.Generic.List[object]]::new(); $seen = New-SrpSet @()
        foreach ($st in (Get-SrpList $sts $sec 'REPORT_STATEMENT_UNKNOWN')) {
            if (-not (Test-SrpObj $st)) { Stop-Srp 'REPORT_STATEMENT_UNKNOWN' }
            $id = Get-SrpReq $st 'msg_id'; $tx = Get-SrpReq $st 'text'; $refs = Get-SrpReq $st 'refs'
            if (-not (($id -is [string]) -and $Cat.ContainsKey($id) -and ($tx -is [string]) -and ($tx -ceq $Cat[$id]))) { Stop-Srp 'REPORT_STATEMENT_UNKNOWN' }
            if ($script:SectionOf[$sec] -cnotcontains $id) { Stop-Srp 'REPORT_STATEMENT_SECTION_INVALID' }   # the evaluator never puts this text here
            if (-not $seen.Add($id)) { Stop-Srp 'REPORT_STATEMENT_SECTION_INVALID' }
            if (-not (Test-SrpListV $refs)) { Stop-Srp 'REPORT_REF_INVALID' }
            $rl = [System.Collections.Generic.List[string]]::new()
            foreach ($x in @($refs)) {
                if (-not (Test-SrpAlias $x $script:AliasPattern)) { Stop-Srp 'REPORT_REF_INVALID' }
                if (($x -cmatch $script:FdPattern) -and -not $Obs.ContainsKey($x)) { Stop-Srp 'REPORT_REF_INVALID' }      # unknown finding
                if (($x -cmatch $script:AppPattern) -and -not $appSet.Contains($x)) { Stop-Srp 'REPORT_REF_INVALID' }   # unknown app
                if (($x -cmatch $script:AccPattern) -and -not $A.Accounts.Contains($x)) { Stop-Srp 'REPORT_REF_INVALID' }   # R17-a: unknown account (records or findings)
                if (($x -cmatch $script:SrPattern) -and -not $A.RecKey.ContainsKey($x)) { Stop-Srp 'REPORT_REF_INVALID' }   # R17-a: unknown record
                $rl.Add($x)
            }
            $list.Add(@{ Id = $id; Text = $tx; Refs = $rl })
        }
        $out[$sec] = $list; $ids[$sec] = $seen
    }
    $by = $Cats.By; $utcOk = ($A.TimeBasis -ceq 'utc_confirmed')
    # R25 / R08: time-dependent facts only with confirmed UTC; conditional observations only without it
    if ($utcOk -and ($out['conditional_observations'].Count -gt 0)) { Stop-Srp 'REPORT_STATEMENT_SECTION_INVALID' }
    if (-not $utcOk) { foreach ($x in $script:TimeFacts) { if ($ids['confirmed_facts'].Contains($x)) { Stop-Srp 'REPORT_STATEMENT_SECTION_INVALID' } } }
    # statements that follow a category exactly (evaluator)
    if ($ids['confirmed_facts'].Contains('FACT_TIME_ALIGNED') -ne $by['F'].Est) { Stop-Srp 'REPORT_STATEMENT_SECTION_INVALID' }
    foreach ($id in @('B', 'C', 'D', 'E', 'F')) { if ($ids['inferences'].Contains('CAT_' + $id) -ne $by[$id].Est) { Stop-Srp 'REPORT_STATEMENT_SECTION_INVALID' } }
    if ($ids['cannot_confirm'].Contains('CAT_A') -ne $by['A'].Est) { Stop-Srp 'REPORT_STATEMENT_SECTION_INVALID' }
    if ($ids['confirmed_facts'].Contains('FACT_EVALUATED') -eq $by['A'].Est) { Stop-Srp 'REPORT_STATEMENT_SECTION_INVALID' }
    if ($ids['inferences'].Contains('CAT_NONE') -ne ($null -eq $Cats.Headline)) { Stop-Srp 'REPORT_STATEMENT_SECTION_INVALID' }
    # a confirmed fact about findings refers only to findings marked confirmed_fact (never an unverified report), and
    # every confirmed_fact finding is referred to by such a fact
    $factFd = New-SrpSet @()
    foreach ($s in $out['confirmed_facts']) {
        if (($script:FindingFacts -ccontains $s.Id) -or ($s.Id -ceq 'FACT_TIME_ALIGNED')) {
            if ($s.Refs.Count -eq 0) { Stop-Srp 'REPORT_STATEMENT_SECTION_INVALID' }
            foreach ($x in $s.Refs) { if (-not (($x -cmatch $script:FdPattern) -and ($Obs[$x].FactStatus -ceq 'confirmed_fact'))) { Stop-Srp 'REPORT_STATEMENT_SECTION_INVALID' } }
            if ($script:FindingFacts -ccontains $s.Id) { foreach ($x in $s.Refs) { [void]$factFd.Add($x) } }
        } else { foreach ($x in $s.Refs) { if ($x -cmatch $script:FdPattern) { Stop-Srp 'REPORT_STATEMENT_SECTION_INVALID' } } }
    }
    foreach ($k in $Obs.Keys) { if (($Obs[$k].FactStatus -ceq 'confirmed_fact') -ne $factFd.Contains($k)) { Stop-Srp 'REPORT_STATEMENT_SECTION_INVALID' } }
    # R17: each finding fact names only findings of its kind (evaluator groups: infection / supplementary / collection strength)
    foreach ($s in $out['confirmed_facts']) { if ($script:FindingFacts -ccontains $s.Id) { foreach ($x in $s.Refs) { if ($Obs[$x].FactKind -cne $s.Id) { Stop-Srp 'REPORT_STATEMENT_SECTION_INVALID' } } } }
    # R16 / R17: the traffic statements follow the input records and the categories (FACT_* with confirmed UTC, OBS_* without)
    $aEst = $by['A'].Est
    if ($aEst -and ($out['confirmed_facts'].Count -gt 0)) { Stop-Srp 'REPORT_STATEMENT_SECTION_INVALID' }   # A: no confirmed fact at all
    $has = { param([string]$F, [string]$O) $ids['confirmed_facts'].Contains($F) -or $ids['conditional_observations'].Contains($O) }
    if ((& $has 'FACT_TARGET_SENT' 'OBS_TARGET_SENT_TIME_UNCONFIRMED') -ne $by['C'].Est) { Stop-Srp 'REPORT_STATEMENT_SECTION_INVALID' }
    if ((& $has 'FACT_UNATTRIBUTED' 'OBS_UNATTRIBUTED_TIME_UNCONFIRMED') -ne ($A.UnattrFocus -and -not $aEst)) { Stop-Srp 'REPORT_STATEMENT_SECTION_INVALID' }
    if ((& $has 'FACT_NAME_ONLY' 'OBS_NAME_ONLY_TIME_UNCONFIRMED') -ne ($A.NameFocus -and -not $aEst)) { Stop-Srp 'REPORT_STATEMENT_SECTION_INVALID' }
    $noTarget = (& $has 'FACT_NO_TARGET_RECORDS' 'OBS_NO_TARGET_RECORDS_TIME_UNCONFIRMED') -or (& $has 'FACT_TARGET_SENT_ZERO' 'OBS_TARGET_SENT_ZERO_TIME_UNCONFIRMED')
    if ($noTarget -and ($aEst -or $by['C'].Est -or -not $A.AnyPathVerified)) { Stop-Srp 'REPORT_STATEMENT_SECTION_INVALID' }   # needs a verified target app and no C
    return , $out
}

# ---------------------------------------------------------------- text helpers
function Format-SrpCode([string]$c, [bool]$TimeCond) {
    $s = $script:EvalCodeLabel[$c] + '（' + $c + '）'
    if ($TimeCond -and ($script:TimeDependentCodes -ccontains $c)) { $s += $script:TimeSfx }
    return $s
}
function Format-SrpCodes($List, [bool]$TimeCond) {
    $a = @(); foreach ($c in @($List)) { $a += (Format-SrpCode $c $TimeCond) }
    if ($a.Count -eq 0) { return 'なし' }
    return ($a -join '、')
}
function Format-SrpStatementLines($List, [bool]$TimeCond = $false) {
    # R18: coverage limitations rest on the SRUM record times -> conditional note when the UTC reading is unconfirmed
    # (the catalog text itself is kept unchanged; the note is a fixed text of this module)
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($s in $List) {
        $line = '・' + $s.Text
        if ($TimeCond -and ($script:TimeDependentStatements -ccontains $s.Id)) { $line += $script:TimeSfx }
        if ($s.Refs.Count -gt 0) { $line += '（参照：' + ($s.Refs -join '、') + '）' }; $out.Add($line)
    }
    if ($out.Count -eq 0) { $out.Add('・なし') }
    return , $out
}
function New-SrpSum { return @{ records = [decimal]0; sent = @{ known = [decimal]0; total = [decimal]0; unknown = [decimal]0 }; recvd = @{ known = [decimal]0; total = [decimal]0; unknown = [decimal]0 } } }
function Add-SrpWindow($Sum, $W) {
    $Sum.records += $W.Records
    $Sum.sent.known += $W.Sent.Known; $Sum.sent.unknown += $W.Sent.Unknown; $Sum.sent.total += $W.Sent.Total
    $Sum.recvd.known += $W.Recvd.Known; $Sum.recvd.unknown += $W.Recvd.Unknown; $Sum.recvd.total += $W.Recvd.Total
}
function Format-SrpDir($D, [string]$Label) {
    if (($D.known -eq 0) -and ($D.unknown -eq 0)) { return ($Label + '：記録なし') }
    if ($D.known -eq 0) { return ($Label + '：不明（' + (Format-SrpN $D.unknown) + '件の記録の値が不明。0とは扱わない）') }
    $s = $Label + '：' + (Format-SrpN $D.total) + 'バイト（記録された値の合計'
    if ($D.total -eq 0) { $s += '。記録上の0であり、通信がなかったことは示さない' }
    if ($D.unknown -gt 0) { $s += '。ほかに値が不明な記録が' + (Format-SrpN $D.unknown) + '件あり、この合計には含まない' }
    return ($s + '）')
}
function Format-SrpGroup([string]$Title, $Group, [bool]$Evaluated, [bool]$TimeCond, [string]$EmptyText = '') {
    $o = [System.Collections.Generic.List[string]]::new()
    $o.Add('■ ' + $Title)
    if (-not $Evaluated) { $o.Add('  未評価（SRUM全体を評価できないため、通信量は示さない。0バイトではない）'); return , $o }
    if ($Group.Apps.Count -gt 0) { $o.Add('  対象：' + ((@($Group.Apps) | Sort-Object -Unique) -join '、')) }
    if ($Group.Buckets -eq 0) {
        if ($EmptyText.Length -gt 0) { $o.Add('  ' + $EmptyText) } else { $o.Add('  記録なし（評価した範囲に、この区分のアプリの記録がない。通信がなかったことは示さない）') }
        return , $o
    }
    $sfx = ''; if ($TimeCond) { $sfx = '（SRUMの時刻をUTCと仮定した場合）' }
    $lab = @{ full = '重点期間に完全に含まれる記録'; partial = '重点期間の境界にまたがる記録' }
    foreach ($w in @('full', 'partial')) {
        $s = $Group[$w]
        $o.Add('  ' + $lab[$w] + $sfx + '：' + (Format-SrpN $s.records) + '件')
        if ($s.records -gt 0) { $o.Add('    ' + (Format-SrpDir $s.sent '送信')); $o.Add('    ' + (Format-SrpDir $s.recvd '受信')) }
    }
    $o.Add('  重点期間の外だけの記録' + $sfx + '：' + (Format-SrpN $Group.outside.records) + '件（通信量はここでは示さない）')
    return , $o
}

# ---------------------------------------------------------------- validation: CR-1 state, binding, coverage decision (SRE-4)
function Read-SrpCr1($R, $A, $Notes, [string]$ExtRec, $Im, [bool]$Recheck, [bool]$HasAnalysis, [string]$Parse = 'not_run', [bool]$Withheld = $false) {
    # Follows the I/O rules (Invoke-SioCore / Get-SioBinding / Get-SioCoverageDecision): closed values, producer state vs
    # record fields, binding vs integrity and notes, coverage decision vs the adapter value and notes. Consistency only.
    $c = Get-SrpObjF $R 'cr1'
    $prod = Get-SrpStr $c 'producer_state' @('cr1_record_valid', 'producer_unknown_no_record', 'no_analysis_output')   # legacy_confirmed_no_record: not producible in SRE-4
    # SRE-5 (L-07 v1 sec. 9 / 14.4): record-only states; 'launcher_observed_*' never comes from the I/O layer
    $prs = Get-SrpStr $c 'parser_run_state' @('unconfirmed', 'recorded_completed_unobserved', 'recorded_completed_work_area_left_unobserved')
    $u = Get-SrpReq $c 'utc_reading_confirmed'; if (-not (($u -is [bool]) -and ($u -eq $false))) { Stop-Srp 'REPORT_VALUE_INVALID' }
    $bind = Get-SrpStr $c 'binding' @('not_available', 'not_checked', 'confirmed', 'not_confirmed', 'mismatch')
    $f = Get-SrpMany $c @('record_contract', 'outputs_check', 'record_focus_matches_request', 'record_tolerance_minutes', 'record_focus_coverage', 'record_external_record_status', 'record_preserved_set_complete')
    $valid = ($prod -ceq 'cr1_record_valid')
    if ($HasAnalysis -eq ($prod -ceq 'no_analysis_output')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if ($valid) {
        if (-not (($f[0] -is [string]) -and (@('nikke_srum_analysis_record_v1', 'nikke_srum_analysis_record_v2') -ccontains $f[0]) -and ($f[1] -is [string]) -and ($f[1] -ceq 'all_six_matched'))) { Stop-Srp 'REPORT_VALUE_INVALID' }
        if (($null -ne $f[2]) -and -not ($f[2] -is [bool])) { Stop-Srp 'REPORT_VALUE_INVALID' }
        if (-not ((($f[3] -is [int]) -or ($f[3] -is [long])) -and ($f[3] -ge 1) -and ($f[3] -le 1440))) { Stop-Srp 'REPORT_VALUE_INVALID' }
        if (-not (($f[4] -is [string]) -and (@('covered', 'gap_in_records', 'outside_retention', 'not_evaluated') -ccontains $f[4]))) { Stop-Srp 'REPORT_VALUE_INVALID' }
        if (-not (($f[5] -is [string]) -and (@('match', 'mismatch', 'no_external_record', 'not_comparable') -ccontains $f[5]))) { Stop-Srp 'REPORT_VALUE_INVALID' }
        if (-not ($f[6] -is [bool])) { Stop-Srp 'REPORT_VALUE_INVALID' }
        if ($bind -ceq 'not_available') { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
        if (($bind -ceq 'not_checked') -ne (-not $Recheck)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    } else {
        if (($null -ne $f[0]) -or ($null -ne $f[2]) -or ($null -ne $f[3]) -or ($null -ne $f[4]) -or ($null -ne $f[5]) -or ($null -ne $f[6])) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
        if (-not (($f[1] -is [string]) -and ($f[1] -ceq 'not_available'))) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
        if ($bind -cne 'not_available') { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    }
    # binding vs integrity (Get-SioBinding): confirmed needs the strict external record matching the list now; a mismatch
    # is a failed preservation with its reason
    if (($bind -ceq 'confirmed') -and (($ExtRec -cne 'present') -or ($true -ne $Im))) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if (($bind -ceq 'mismatch') -and (($A.Comp['preservation'] -cne 'failed') -or ($A.PresReasons -cnotcontains 'INTEGRITY_MISMATCH_CONFIRMED'))) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    # SRE-4-R1 (R01): confirmed needs the Parser's own 'match'; a complete preservation needs the Parser's set check complete;
    # the working-copy identification follows Get-SioBinding (matched / not_recorded for confirmed; mismatch -> binding
    # mismatch; no case folder -> not_checked or not_recorded)
    if (($bind -ceq 'confirmed') -and ($f[5] -cne 'match')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if ($valid -and ($A.Comp['preservation'] -ceq 'complete') -and ($true -ne $f[6])) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    $wcs = Get-SrpStr $c 'working_copy_check' @('not_available', 'not_recorded', 'matched', 'mismatch', 'not_checked')
    if ($valid -eq ($wcs -ceq 'not_available')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if (($bind -ceq 'confirmed') -and (@('matched', 'not_recorded') -cnotcontains $wcs)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if (($wcs -ceq 'mismatch') -and ($bind -cne 'mismatch')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if (($bind -ceq 'not_checked') -and (@('not_checked', 'not_recorded') -cnotcontains $wcs)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if ((@('matched', 'mismatch') -ccontains $wcs) -and -not $Recheck) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }   # compared only with the case folder's list
    # fixed Parser: a readable DB was read from the verified working copy -> its hash is recorded
    $readable = (@('parsed', 'partially_parsed') -ccontains $Parse)
    if ($valid -and $readable -and ($wcs -ceq 'not_recorded')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    # SRE-6: rows of a recovered copy that were withheld (I/O gate) count as "not read for the evaluation"
    $evalReadable = $readable -and (-not $Withheld)
    # notes (Invoke-SioCore)
    $unk = ($prod -ceq 'producer_unknown_no_record')
    $want = @{
        CR1_RECORD_VALID_OUTPUTS_MATCHED = $valid; ROW_CONTENT_MATCHES_CR1_RECORD = $valid; CR1_RECORD_ABSENT_PRODUCER_UNKNOWN = $unk; ROW_CONTENT_NOT_HASH_ANCHORED = $unk
        PRESERVATION_BINDING_NOT_AVAILABLE = $unk; PRESERVATION_BINDING_CONFIRMED = ($bind -ceq 'confirmed'); PRESERVATION_BINDING_MISMATCH = ($bind -ceq 'mismatch')
        PRESERVATION_BINDING_NOT_CONFIRMED = (@('not_checked', 'not_confirmed') -ccontains $bind); PARSER_RUN_STATE_UNCONFIRMED = ($HasAnalysis -and ($prs -ceq 'unconfirmed'))
    }
    foreach ($k in @($want.Keys)) { if (($Notes -ccontains $k) -ne $want[$k]) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' } }
    if ((-not $valid) -and (($Notes -ccontains 'CR1_INDEX_STATE_DIFFERS') -or ($Notes -ccontains 'CR1_PARSER_MATCH_NOT_CONFIRMED_BY_SRE') -or ($Notes -ccontains 'CR1_EXTERNAL_RECORD_STATE_DIFFERS'))) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if (($Notes -ccontains 'CR1_PARSER_MATCH_NOT_CONFIRMED_BY_SRE') -and (($f[5] -cne 'match') -or ($ExtRec -ceq 'present'))) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    # coverage decision (Get-SioCoverageDecision)
    $cv = Get-SrpObjF $R 'coverage'
    $dec = Get-SrpStr $cv 'cr1_decision' @($script:CovDecisionNote.Keys)
    $pass = Get-SrpStr $cv 'passed_to_adapter' @('covered', 'gap_in_records', 'outside_retention', 'not_evaluated')
    $dtol = Get-SrpReq $cv 'derived_tolerance_minutes'; if (($null -ne $dtol) -and -not ((($dtol -is [int]) -or ($dtol -is [long])) -and ($dtol -ge 1) -and ($dtol -le 1440))) { Stop-Srp 'REPORT_VALUE_INVALID' }
    if ($pass -cne $A.Comp['focus_coverage']) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    $byState = @{ no_analysis = (-not $HasAnalysis); no_record_covered_not_confirmed = $unk; no_record_derived_passed = $unk }
    foreach ($k in @($byState.Keys)) { if (($dec -ceq $k) -and -not $byState[$k]) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' } }
    if ((-not $HasAnalysis) -and ($dec -cne 'no_analysis')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if ($unk -and (@('no_record_covered_not_confirmed', 'no_record_derived_passed', 'db_not_read') -cnotcontains $dec)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if (($script:CovNoPass -ccontains $dec) -ne ($pass -ceq 'not_evaluated')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    # SRE-4-R1 (R02): the SRE-derived state, the DB state and the binding behind each decision
    $der = Get-SrpStr $cv 'derived_status' @('covered', 'gap_in_records', 'outside_retention', 'not_evaluated')
    if (($der -ceq 'not_evaluated') -ne (@('db_not_read', 'no_analysis') -ccontains $dec)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if ($HasAnalysis -and (($dec -ceq 'db_not_read') -eq $evalReadable)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if ($valid -and ($dec -ceq 'db_not_read') -and (-not $Withheld) -and ($f[4] -cne 'not_evaluated')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if (($script:CovDerivedCovered -ccontains $dec) -and ($der -cne 'covered')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if ((@('cr1_and_csv_agree_not_covered', 'focus_differs_derived_passed') -ccontains $dec) -and ($der -ceq 'covered')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if (($pass -cne 'not_evaluated') -and ($pass -cne $der)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if (($dec -ceq 'cr1_and_csv_agree_not_covered') -and -not ($valid -and ($f[4] -ceq $der))) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if (($dec -ceq 'contradicts_csv') -and -not ($valid -and ($true -eq $f[2]) -and ($f[4] -cne $der))) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    # a confirmed contradiction with the preserved set: the record's coverage is never used (and always marked)
    if (($dec -ceq 'preservation_mismatch') -ne ($valid -and $evalReadable -and ($bind -ceq 'mismatch'))) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    # an adoption is always 'covered' with the CR-1 facts behind it; an ordinary 'covered' WITHOUT the adoption is refused by
    # the production check (REPORT_PRODUCTION_VALUE_UNEXPECTED); a synthetic result may carry covered without it
    $adopted = ($dec -ceq 'adopted_cr1_covered')
    if ($adopted -and ($pass -cne 'covered')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if ($adopted -and -not ($valid -and ($true -eq $f[2]) -and ($f[4] -ceq 'covered') -and ($null -ne $dtol) -and ($dtol -eq $f[3]))) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if ($adopted -and -not ($evalReadable -and ($der -ceq 'covered') -and ($bind -cne 'mismatch'))) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }   # R1 (R02)
    if ((@('focus_differs_covered_not_used', 'focus_differs_derived_passed') -ccontains $dec) -and -not ($valid -and ($false -eq $f[2]))) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if (($dec -ceq 'tolerance_mismatch') -and -not ($valid -and ($null -ne $dtol) -and ($dtol -ne $f[3]))) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    $wn = $script:CovDecisionNote[$dec]
    foreach ($n in $script:CovNotes) { if (($Notes -ccontains $n) -ne ($n -ceq $wn)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' } }
    # SRE-5: the L4 completion record facts (I/O New-SioL07Out / Read-SioSrumA)
    $l7 = Get-SrpObjF $R 'l07'
    $l7s = Get-SrpStr $l7 'record_state' @('no_analysis', 'absent', 'partial_only', 'present')
    $lf = Get-SrpMany $l7 @('planned_exit_code', 'import_status', 'import_exit_code', 'import_external_record', 'parser_status', 'parse_status', 'preserved_set_complete', 'work_area', 'result_text_state')
    if (($l7s -ceq 'no_analysis') -eq $HasAnalysis) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if ($l7s -ceq 'present') {
        if (-not ((@(0, 13, 14) -contains $lf[0]) -and ($lf[0] -is [int]) -and ($lf[2] -is [int]) -and ($lf[0] -eq $lf[2]))) { Stop-Srp 'REPORT_VALUE_INVALID' }
        if (-not ((@('completed', 'completed_incomplete') -ccontains $lf[1]) -and (@('created', 'not_created', 'index_hash_mismatch', 'partial_left', 'unverified', 'not_attempted') -ccontains $lf[3]))) { Stop-Srp 'REPORT_VALUE_INVALID' }
        if (-not ((@('parser_completed', 'parser_completed_work_area_left') -ccontains $lf[4]) -and (@('cleaned', 'not_needed', 'pending', 'residue', 'not_reported') -ccontains $lf[7]) -and ($lf[6] -is [bool]))) { Stop-Srp 'REPORT_VALUE_INVALID' }
        if (-not (($lf[5] -ceq $Parse) -and (@('created', 'not_created', 'partial_left', 'unverified', 'wording_refused') -ccontains $lf[8]))) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
        $wantRs = $(if ($lf[4] -ceq 'parser_completed') { 'recorded_completed_unobserved' } else { 'recorded_completed_work_area_left_unobserved' })
        if (($prs -cne $wantRs) -or (-not $valid)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    } else {
        foreach ($x in $lf) { if ($null -ne $x) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' } }
        if ($prs -cne 'unconfirmed') { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    }
    # the Launcher observation was compared by the I/O layer before any evaluation: 'matched' only with a valid record
    $obs = Get-SrpStr $l7 'observation' @('none', 'matched')
    if (($obs -ceq 'matched') -and ($l7s -cne 'present')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    # SRE-5 (F05): SRUM B acquisition outcome (Launcher observation); PARTIAL is never a complete preservation
    $sbo = Get-SrpObjF $R 'srumb'
    $sbp = Get-SrpBool $sbo 'provided'; $sbe = Get-SrpStr $sbo 'effect' @('not_provided', 'partial_applied', 'no_change')
    $sbf = Get-SrpMany $sbo @('state', 'acquisition_status', 'record_protection')
    if ($sbp) {
        $okSb = (($sbf[0] -ceq 'complete') -and ($sbf[1] -ceq 'COMPLETE') -and ($sbe -ceq 'no_change')) -or (($sbf[0] -ceq 'partial') -and ($sbf[1] -ceq 'PARTIAL') -and ($sbe -ceq 'partial_applied'))
        if (-not ($okSb -and ($sbf[2] -is [string]) -and (@('admin_only', 'user_modifiable', 'unknown', 'not_checked') -ccontains $sbf[2]))) { Stop-Srp 'REPORT_VALUE_INVALID' }
        if (($sbe -ceq 'partial_applied') -and ($A.Comp['preservation'] -ceq 'complete')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    } elseif (($sbe -cne 'not_provided') -or ($null -ne $sbf[0]) -or ($null -ne $sbf[1]) -or ($null -ne $sbf[2])) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    $wantN = @{ L07_RECORD_ABSENT = ($l7s -ceq 'absent'); L07_PARTIAL_RECORD_IGNORED = ($l7s -ceq 'partial_only'); L07_RECORDED_COMPLETED_UNOBSERVED = ($l7s -ceq 'present')
        SRUMB_NOT_PROVIDED = (-not $sbp); SRUMB_PARTIAL_APPLIED = ($sbe -ceq 'partial_applied'); SRUMB_COMPLETE_REPORTED = ($sbe -ceq 'no_change'); SRUMB_RECORD_PROTECTION_LIMITED = ($sbp -and ($sbf[2] -cne 'admin_only')) }
    foreach ($k in @($wantN.Keys)) { if (($Notes -ccontains $k) -ne $wantN[$k]) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' } }
    return @{ Prod = $prod; Bind = $bind; Valid = $valid; RecContract = $f[0]; FocusSame = $f[2]; RecTol = $f[3]; RecCov = $f[4]; RecExt = $f[5]; DerivedTol = $dtol; Decision = $dec; Wc = $wcs; RunState = $prs; L07 = $l7s; LF = $lf; Obs = $obs; SrumB = $sbp; SbF = $sbf }
}

# ---------------------------------------------------------------- SRE-6 (PM-SRE-RECOVERY-002): recovery facts of the I/O result
function Read-SrpRecoveryShape($R, [bool]$HasAnalysis) {
    # Closed values and the state table of 'recovery' / 'recovery_gate' (I/O Invoke-SioCore; the table mirrors Test-SioRecovery).
    # Without an analysis output both are $null. Shape V2 = a v2 analysis record was read (method is a string); otherwise the
    # old contract (Summary v0): status not_required | not_recorded and every other field $null.
    $rv = Get-SrpReq $R 'recovery'; $g = Get-SrpReq $R 'recovery_gate'
    if (-not $HasAnalysis) {
        if (($null -ne $rv) -or ($null -ne $g)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
        return @{ Present = $false; V2 = $false; Status = $null; Method = $null; Orig = $null; After = $null; Ls = $null; Src = $null; Gate = 'not_applicable'; Why = @(); Withheld = $false }
    }
    if (-not ((Test-SrpObj $rv) -and (Test-SrpObj $g))) { Stop-Srp 'REPORT_VALUE_INVALID' }
    $st = Get-SrpStr $rv 'status' @('not_required', 'recovered', 'failed', 'not_attempted', 'not_applicable', 'not_recorded')
    $f = Get-SrpMany $rv @('method', 'original_db_state', 'recovered_db_state', 'log_set_check', 'preserved_source_recheck')
    $ese = @('clean', 'dirty', 'unknown', 'unreadable_header')
    $v2 = ($null -ne $f[0])
    if ($v2) {
        if (-not (($f[0] -is [string]) -and (@('none', 'ese_soft_recovery_v1') -ccontains $f[0]) -and ($f[1] -is [string]) -and ($ese -ccontains $f[1]))) { Stop-Srp 'REPORT_VALUE_INVALID' }
        if (($null -ne $f[2]) -and -not (($f[2] -is [string]) -and ($ese -ccontains $f[2]))) { Stop-Srp 'REPORT_VALUE_INVALID' }
        if (-not (($f[3] -is [string]) -and (@('matched', 'mismatch', 'not_checked', 'not_applicable') -ccontains $f[3]) -and ($f[4] -is [string]) -and (@('match', 'mismatch', 'not_performed') -ccontains $f[4]))) { Stop-Srp 'REPORT_VALUE_INVALID' }
        $allowed = $(switch -CaseSensitive ($f[1]) { 'clean' { @('not_required') } 'dirty' { @('recovered', 'failed', 'not_attempted') } default { @('not_applicable') } })
        if ($allowed -cnotcontains $st) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
        if (@('not_required', 'not_attempted', 'not_applicable') -ccontains $st) { if (($f[0] -cne 'none') -or ($null -ne $f[2]) -or ($f[3] -cne 'not_applicable') -or ($f[4] -cne 'not_performed')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' } }
        else {
            if ($f[0] -cne 'ese_soft_recovery_v1') { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
            # final contract H-6: the input set of a recovered AND of a failed record is compared (matched / mismatch) or not
            # comparable (not_checked) - never not_applicable
            if ($f[3] -ceq 'not_applicable') { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
            if ($st -ceq 'recovered') { if (($f[2] -cne 'clean') -or ($f[4] -cne 'match')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' } }
        }
    } else {
        if ((@('not_required', 'not_recorded') -cnotcontains $st) -or ($null -ne $f[1]) -or ($null -ne $f[2]) -or ($null -ne $f[3]) -or ($null -ne $f[4])) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    }
    $gd = Get-SrpStr $g 'decision' @('accepted', 'withheld', 'not_applicable')
    $why = [System.Collections.Generic.List[string]]::new()
    foreach ($x in (Get-SrpList $g 'reasons')) { if (-not (($x -is [string]) -and (@($script:L.gate_reason.Keys) -ccontains $x)) -or ($why -ccontains $x)) { Stop-Srp 'REPORT_VALUE_INVALID' }; $why.Add($x) }
    if (($gd -ceq 'withheld') -ne ($why.Count -gt 0)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if (($gd -cne 'not_applicable') -and ($st -cne 'recovered')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    return @{ Present = $true; V2 = $v2; Status = $st; Method = $f[0]; Orig = $f[1]; After = $f[2]; Ls = $f[3]; Src = $f[4]; Gate = $gd; Why = $why; Withheld = ($gd -ceq 'withheld') }
}
function Test-SrpRecoveryCross($V, $K, $A, $Notes, [string]$Parse, $Ese, [bool]$Recheck) {
    # Follows Invoke-SioCore (SRE-6): the recovery facts against SRUM A's state, the CR-1 record contract, the binding, the
    # completion record / Launcher observation, the adapter's preservation and the notes. Consistency only (no new fact).
    if (-not $V.Present) {
        foreach ($n in @('SRUM_DB_ORIGINAL_NOT_CLEAN', 'SRUM_DB_RECOVERED_WORKING_COPY', 'SRUM_DB_RECOVERY_FAILED', 'SRUM_DB_RECOVERY_NOT_ATTEMPTED', 'SRUM_RECOVERY_LOG_SET_MATCHED', 'SRUM_RECOVERY_LOG_SET_NOT_CHECKED', 'SRUM_RECOVERED_ROWS_WITHHELD')) { if ($Notes -ccontains $n) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' } }
        return
    }
    $readable = (@('parsed', 'partially_parsed') -ccontains $Parse)
    # a v2 record <-> the recovery shape of the new contract; the original state is SRUM A's ese_state
    if (($K.RecContract -ceq 'nikke_srum_analysis_record_v2') -ne $V.V2) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if ($V.V2) { if ($V.Orig -cne $Ese) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' } }
    elseif ($V.Status -cne $(if ($Ese -ceq 'clean') { 'not_required' } else { 'not_recorded' })) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    # a readable parse only from a clean original or a recovered copy (I/O Test-SioSummary)
    if ($readable -and (@('not_required', 'recovered') -cnotcontains $V.Status)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    # the recovery input set (Get-SioBinding): compared only with the case folder's list; a mismatch is a binding mismatch;
    # a confirmed binding of recovered data needs the match
    if ((@('matched', 'mismatch') -ccontains $V.Ls) -and -not $Recheck) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if (($V.Ls -ceq 'mismatch') -and ($K.Bind -cne 'mismatch')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    $setRecorded = (@('recovered', 'failed') -ccontains $V.Status)   # H-6
    if ($setRecorded -and ($K.Bind -ceq 'confirmed') -and ($V.Ls -cne 'matched')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if ($setRecorded -and ($K.Bind -ceq 'not_checked') -and ($V.Ls -cne 'not_checked')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    # the Parser's re-check of the preserved original found a difference -> a failed preservation with its reason
    if (($V.Src -ceq 'mismatch') -and (($A.Comp['preservation'] -cne 'failed') -or ($A.PresReasons -cnotcontains 'INTEGRITY_MISMATCH_CONFIRMED'))) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    # the gate: decided exactly for readable rows of a recovered copy; every reason follows its own condition
    $applies = (($V.Status -ceq 'recovered') -and $readable)
    if (($V.Gate -cne 'not_applicable') -ne $applies) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if ($applies) {
        $want = [ordered]@{ L07_RECORD_ABSENT = ($K.L07 -cne 'present'); OBSERVATION_NOT_MATCHED = ($K.Obs -cne 'matched'); BINDING_MISMATCH = ($K.Bind -ceq 'mismatch')
            BINDING_NOT_CONFIRMED = (@('confirmed', 'mismatch') -cnotcontains $K.Bind); PRESERVATION_NOT_COMPLETE = ($A.Comp['preservation'] -cne 'complete') }
        foreach ($wk in @($want.Keys)) { if (($V.Why -ccontains $wk) -ne $want[$wk]) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' } }
        if (($V.Gate -ceq 'accepted') -and (@('parsed', 'partially_parsed') -cnotcontains $A.Comp['db_read'])) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    }
    $wn = @{ SRUM_DB_ORIGINAL_NOT_CLEAN = ($Ese -cne 'clean'); SRUM_DB_RECOVERED_WORKING_COPY = ($V.Status -ceq 'recovered'); SRUM_DB_RECOVERY_FAILED = ($V.Status -ceq 'failed')
        SRUM_DB_RECOVERY_NOT_ATTEMPTED = ($V.Status -ceq 'not_attempted'); SRUM_RECOVERY_LOG_SET_MATCHED = ($V.Ls -ceq 'matched'); SRUM_RECOVERY_LOG_SET_NOT_CHECKED = ($V.Ls -ceq 'not_checked')
        SRUM_RECOVERED_ROWS_WITHHELD = $V.Withheld }
    foreach ($wk in @($wn.Keys)) { if (($Notes -ccontains $wk) -ne $wn[$wk]) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' } }
}

# ---------------------------------------------------------------- main
function New-SrpCore($R) {
    if (-not (Test-SrpObj $R)) { Stop-Srp 'REPORT_INPUT_NOT_OBJECT' }
    $env0 = Test-SrpEnvelope $R
    $cat = Get-SrpCatalog; if ($null -eq $cat) { Stop-Srp 'REPORT_CATALOG_UNAVAILABLE' }
    $led = Get-SrpLedger; if ($null -eq $led) { Stop-Srp 'REPORT_CATALOG_UNAVAILABLE' }
    # PM-UX-TEXT-001-SRE: the text = title (+ synthetic banner) + the user part (New-SrpUserPart: result, main findings,
    # next steps, scope and limits) + the technical appendix ($t: the former sections 1-4 unchanged, then the evaluation
    # premises). Validation, values and the result object are unchanged; only the text layout and the user part are new.
    $t = [System.Collections.Generic.List[string]]::new()

    if (-not $env0.Ok) {
        # I/O failure: no traffic, no category; only codes of the closed I/O / adapter set (checked above) and the limits
        $synth = ($env0.RunMode -ceq 'synthetic_test_hooks')
        $t.Add('・レポートの生成：成功（ただしSRUMの評価は実施していない）')
        $t.Add(''); $t.Add('【1. 調査の状態】')
        $t.Add('入力の読み取りまたは検証に失敗したため、SRUMの通信量とA〜Fは評価していません（0バイトでも「該当なし」でもありません）。')
        $t.Add('エラーの件数：' + (Format-SrpN $env0.Total) + '件'); $t.Add('エラーコード：' + ($env0.Codes -join '、'))
        $t.Add(''); $t.Add('【5. 評価の前提（技術的な補足）】'); $t.Add($script:MandatoryIoFailed)
        $u = New-SrpUserPart @{ Mode = 'io_failed'; ParserFailed = ($env0.Codes -ccontains 'SRE_IO_L07_PARSER_FAILED_RECORDED') }
        $src = [pscustomobject][ordered]@{ io = $script:IoContract; adapter = $null; evaluation = $null; engine_version = $null }
        return (New-SrpResult $true @() 'io_failed' (Join-SrpText $synth $u $t) $src $synth $env0.RunMode)
    }

    # ---- validation of the whole successful result (nothing is printed before it passes)
    $null = Get-SrpStr $R 'route' $script:Enum.route
    $notes = [System.Collections.Generic.List[string]]::new()
    foreach ($n in (Get-SrpList $R 'notes')) { if (-not (($n -is [string]) -and ($script:IoNotes -ccontains $n))) { Stop-Srp 'REPORT_IO_NOTE_UNKNOWN' }; if ($notes -ccontains $n) { Stop-Srp 'REPORT_VALUE_INVALID' }; $notes.Add($n) }
    $A = Read-SrpAdapter (Get-SrpReq $R 'adapter') $led
    $ev = Get-SrpReq $R 'evaluation'
    if ($null -eq $ev) { Stop-Srp 'REPORT_EVALUATION_MISSING' }
    if (-not (Test-SrpObj $ev)) { Stop-Srp 'REPORT_EVALUATION_CONTRACT_UNSUPPORTED' }
    $ec = Get-SrpReq $ev 'contract'; if (-not (($ec -is [string]) -and ($ec -ceq $script:EvalContract))) { Stop-Srp 'REPORT_EVALUATION_CONTRACT_UNSUPPORTED' }
    $null = Get-SrpStr $ev 'engine_version' @($script:EngineVersion) 'REPORT_VERSION_UNSUPPORTED'
    $null = Get-SrpStr $ev 'privacy' @('private_local_only')
    $vd = Get-SrpObjF $ev 'validation' 'REPORT_EVALUATION_INVALID'
    $vok = Get-SrpReq $vd 'ok'; if (-not (($vok -is [bool]) -and $vok)) { Stop-Srp 'REPORT_EVALUATION_INVALID' }
    if (((Get-SrpList $vd 'errors').Count -ne 0) -or ((Get-SrpInt $vd 'errors_total') -ne 0) -or (Get-SrpBool $vd 'errors_truncated')) { Stop-Srp 'REPORT_EVALUATION_INVALID' }
    # R11: the evaluation must be the one of THIS adapter input
    if ((Get-SrpStr $ev 'srum_time_basis' $script:Enum.srum_time_basis) -cne $A.TimeBasis) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if ((Get-SrpStr $ev 'case_link' $script:Enum.case_link) -cne $A.CaseLink) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    $comp = Get-SrpObjF $ev 'completeness'
    foreach ($k in @('preservation', 'db_read', 'attribution', 'focus_coverage', 'finding_match')) { if ((Get-SrpStr $comp $k $script:Enum[$k]) -cne $A.Comp[$k]) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' } }
    $integ = Get-SrpObjF $R 'integrity'
    $rch = Get-SrpBool $integ 'recheck_performed'
    $extRec = Get-SrpStr $integ 'external_record' $script:Enum.external_record
    $im = Get-SrpReq $integ 'index_matches_record'; if (($null -ne $im) -and -not ($im -is [bool])) { Stop-Srp 'REPORT_VALUE_INVALID' }
    # R17 (I/O Read-SioCaseRecord / Invoke-SioCore): the external record is checked only with a case folder; a match
    # value exists only for a present record; a confirmed mismatch is a failed preservation with its reason
    if ($rch -eq ($extRec -ceq 'not_checked')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if (($extRec -ceq 'present') -ne ($null -ne $im)) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if (($false -eq $im) -and (($A.Comp['preservation'] -cne 'failed') -or ($A.PresReasons -cnotcontains 'INTEGRITY_MISMATCH_CONFIRMED'))) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    # R17: notes follow the state they describe (I/O Invoke-SioCore)
    if (($notes -ccontains 'PRESERVATION_INTEGRITY_FAILED') -ne ($A.PresReasons -ccontains 'INTEGRITY_MISMATCH_CONFIRMED')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if (($notes -ccontains 'ASSESS_SOURCE_UNVERIFIED') -ne ($A.AssessSource -ceq 'unverified_in_memory')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if (($notes -ccontains 'ASSESS_RESULT_NOT_GIVEN') -ne ($A.AssessSource -ceq 'none')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    $bind = Get-SrpStr $integ 'binding_to_analysis' @('not_available', 'not_checked', 'confirmed', 'not_confirmed', 'mismatch')
    if ((Get-SrpStr $integ 'preservation' $script:Enum.preservation) -cne $A.Comp['preservation']) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    $ipr = Get-SrpList $integ 'preservation_reasons'   # (not @(...): that would nest the returned list)
    foreach ($x in $ipr) { if (-not ($x -is [string])) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' } }
    if (($ipr -join ',') -cne ($A.PresReasons -join ',')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    $ss = Get-SrpReq $R 'source_state'; $parse = 'not_run'; $usage = 'not_read'; $ese = $null
    if ($null -ne $ss) { $parse = Get-SrpStr (Get-SrpObjF $ss 'srum_a') 'parse_status' $script:Enum.parse_status; $usage = Get-SrpStr (Get-SrpObjF $ss 'sre_scope') 'usage_read' $script:Enum.usage_read
        $ese = Get-SrpStr (Get-SrpObjF $ss 'srum_a') 'ese_state' @('clean', 'dirty', 'unknown', 'unreadable_header') }
    # SRE-6: the recovery facts and the gate of the I/O result (closed values first; cross-checked after the CR-1 state)
    $RV = Read-SrpRecoveryShape $R ($null -ne $ss)
    # R17: SRUM A state, SRE read scope and db_read follow the adapter Resolve-SraDbRead / I/O New-SioSourceState rules
    # (SRUM A partially_parsed with every row readable = SRE db_read parsed: unresolved ids only affect attribution)
    if (($null -eq $ss) -ne ($notes -ccontains 'SRUM_ANALYSIS_NOT_GIVEN')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    if (($null -ne $ss) -ne ($notes -ccontains 'SRUM_UTC_READING_UNCONFIRMED')) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    $dbWant = @{ not_run = @('not_evaluated', 'not_read'); parse_failed = @('parse_failed', 'not_read'); unsupported_format = @('unsupported', 'not_read'); unsupported_environment = @('unsupported', 'not_read'); parsed = @('parsed', 'all_readable_rows') }
    if ($null -eq $ss) { $pair = @('not_evaluated', 'not_read') }
    elseif ($RV.Withheld) { $pair = @('not_evaluated', 'withheld_recovered_unconfirmed') }   # SRE-6: withheld rows of a recovered copy (never another usage value)
    elseif ($parse -ceq 'partially_parsed') { if ($usage -ceq 'all_readable_rows') { $pair = @('parsed', 'all_readable_rows') } else { $pair = @('partially_parsed', 'some_rows_unreadable_or_unknown') } }
    else { $pair = $dbWant[$parse] }
    if (($A.Comp['db_read'] -cne $pair[0]) -or ($usage -cne $pair[1])) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    # SRE-4: CR-1 state, binding and coverage decision (Read-SrpCr1); the integrity binding equals the CR-1 binding
    $K = Read-SrpCr1 $R $A $notes $extRec $im $rch ($null -ne $ss) $parse $RV.Withheld
    if ($bind -cne $K.Bind) { Stop-Srp 'REPORT_CROSS_INCONSISTENT' }
    Test-SrpRecoveryCross $RV $K $A $notes $parse $ese $rch
    $cr1State = $K   # PM-UX-TEXT-001-SRE: kept for the user part ($K is reused as the loop variable $k in section 4: names are case-insensitive)

    $trRaw = Get-SrpReq $ev 'traffic'
    $buckets = $null; if ($null -ne $trRaw) { $buckets = Read-SrpTraffic $trRaw $A }
    $cats = Read-SrpCategories $ev $A ($null -eq $trRaw)
    $obs = Read-SrpObserved $ev $A $cats
    $sts = Read-SrpStatements $ev $A $cats $obs $cat

    # ordinary (non-synthetic) result: only values the production I/O path can produce (R01 / R11)
    $synth = $A.Synthetic -or ($env0.RunMode -ceq 'synthetic_test_hooks')
    if (-not $synth) {
        if (($A.TimeBasis -cne 'utc_unconfirmed') -or $A.AnyPathVerified -or ($A.CaseLink -ceq 'verified') -or ($A.Comp['finding_match'] -ceq 'available')) { Stop-Srp 'REPORT_PRODUCTION_VALUE_UNEXPECTED' }
        # SRE-4 (CR-1 sec. 10a): covered only when the I/O adopted it under the five CR-1 conditions (checked in Read-SrpCr1)
        if (($A.Comp['focus_coverage'] -ceq 'covered') -and ($K.Decision -cne 'adopted_cr1_covered')) { Stop-Srp 'REPORT_PRODUCTION_VALUE_UNEXPECTED' }
        # R16 / SRE-4 (CR-1 sec. 7a / 10.6): 'complete' only when SRE itself bound the analysed outputs to the preserved
        # set (binding confirmed); without path_verified C cannot hold, so C-F never hold in an ordinary result
        if (($A.Comp['preservation'] -ceq 'complete') -and ($K.Bind -cne 'confirmed')) { Stop-Srp 'REPORT_PRODUCTION_VALUE_UNEXPECTED' }
        foreach ($cid in @('C', 'D', 'E', 'F')) { if ($cats.By[$cid].Est) { Stop-Srp 'REPORT_PRODUCTION_VALUE_UNEXPECTED' } }
    }
    $tc = ($A.TimeBasis -ceq 'utc_unconfirmed')
    $by = $cats.By

    # ---- text (technical appendix; the user part is built at the end from the same validated values)
    $t.Add('評価器の版：' + $script:EngineVersion)
    $t.Add('・レポートの生成：成功（レポートを生成できたことは、SRUMを評価できたことを意味しません。評価の状態は【1】と【3】を参照）')

    # 1. state
    $t.Add(''); $t.Add('【1. 調査の状態】')
    $t.Add('・保全の状態（SRUM Aの保全セットの記録と、SREが今回確認した外部の記録を合わせた判定）：' + (Get-SrpLabel 'preservation' $A.Comp['preservation']))
    if ($A.PresReasons.Count -gt 0) { $pl = @(); foreach ($x in $A.PresReasons) { $pl += ($script:PresReasonLabel[$x] + '（' + $x + '）') }; $t.Add('  理由：' + ($pl -join '、')) }
    $t.Add('・SRUM A全体の解析状態：' + (Get-SrpLabel 'parse_status' $parse) + '（SRUM A自身の状態。SREが読んだ範囲とは別）')
    $t.Add('・SREの通信行の読み取り：' + (Get-SrpLabel 'usage_read' $usage))
    if ($RV.Present) {
        # SRE-6: recovery facts as closed values (no hash, no path). The facts are SRUM A's analysis record; SRE recovers nothing
        $t.Add('・データベースの回復（SRUM Aの解析記録による。SREは回復を行わず、データベース本体を再計算していない）：' + $script:L.recovery_status[$RV.Status])
        if ($RV.V2) {
            $aft = '記録なし'; if ($null -ne $RV.After) { $aft = $script:L.ese_state[$RV.After] }
            $t.Add('  元の保全データベースの状態：' + $script:L.ese_state[$RV.Orig] + ' ／ 方式：' + $script:L.recovery_method[$RV.Method] + ' ／ 回復後の解析用コピーの状態：' + $aft)
            $t.Add('  回復に使ったファイルの集合の照合：' + $script:L.log_set_check[$RV.Ls] + ' ／ 回復の処理の後の保全原本の再確認（SRUM Aによる）：' + $script:L.source_recheck[$RV.Src])
        }
        if ($RV.Gate -cne 'not_applicable') {
            $gl = '  回復したデータの評価への使用：' + $script:L.recovery_gate[$RV.Gate]
            if ($RV.Why.Count -gt 0) { $gw = @(); foreach ($x in $RV.Why) { $gw += ($script:L.gate_reason[$x] + '（' + $x + '）') }; $gl += ' 理由：' + ($gw -join '、') }
            $t.Add($gl)
        }
    }
    $t.Add('・ID帰属の状態：' + (Get-SrpLabel 'attribution' $A.Comp['attribution']))
    $cv = '・カバレッジ：' + (Get-SrpLabel 'focus_coverage' $A.Comp['focus_coverage'])
    if ($tc -and ($A.Comp['focus_coverage'] -cne 'not_evaluated')) { $cv += $script:TimeSfx }
    $t.Add($cv)
    if ($notes -ccontains 'FOCUS_COVERED_NOT_CONFIRMED') { $t.Add('  （通信記録の区間からは欠落が見当たらないが、CR-1の解析記録がなくSRUM Aの解析条件を確認できないため「欠落なし」とは扱っていない）') }
    $t.Add('  カバレッジの採用：' + $script:L.cov_decision[$K.Decision])
    if ($A.Comp['focus_coverage'] -ceq 'covered') { $t.Add('  （「欠落なし」は、読み取れた記録から推定した区間についての判定。読み取れなかった行、未解決のID、部分解析、時刻の解釈は、それぞれ別に示す）') }
    $t.Add('・SRUMの時刻の信頼状態：' + (Get-SrpLabel 'srum_time_basis' $A.TimeBasis))
    $t.Add('・Assessの結果の出所：' + (Get-SrpLabel 'assess_source' $A.AssessSource) + ' ／ 照合：' + (Get-SrpLabel 'finding_match' $A.Comp['finding_match']))
    $t.Add('・ケースとの関連：' + (Get-SrpLabel 'case_link' $A.CaseLink))
    $t.Add('・CR-1の解析記録：' + $script:L.producer[$K.Prod])
    if ($K.Valid) {
        $fsT = '一致'; if ($false -eq $K.FocusSame) { $fsT = '一致しない' } elseif ($null -eq $K.FocusSame) { $fsT = '確認していない（データベースを読み取れていない）' }
        $tolT = 'CSVから再構成できない'; if ($null -ne $K.DerivedTol) { $tolT = 'CSVからの再構成 ' + $K.DerivedTol + '分' }
        $t.Add('  解析条件：評価の重点期間と記録の重点期間 ' + $fsT + ' ／ 許容幅 記録 ' + $K.RecTol + '分・' + $tolT)
        $extJa = @{ match = '一致'; mismatch = '不一致'; no_external_record = '利用できる外部の記録を取得できなかった'; not_comparable = '照合できない（一覧ファイルを取得できなかった）' }
        $t.Add('  Parserの外部の記録の判定（参考。SREはこれだけでは確認済みと扱わない）：' + $extJa[$K.RecExt])
        if ($notes -ccontains 'CR1_PARSER_MATCH_NOT_CONFIRMED_BY_SRE') { $t.Add('  （Parserは外部の記録と一致としたが、SREの厳密な形式の確認では外部の記録を確認できなかった）') }
        if ($notes -ccontains 'CR1_EXTERNAL_RECORD_STATE_DIFFERS') { $t.Add('  （SREの確認では一致するが、Parserの判定は一致ではなかった。確認済みとは扱わない）') }
        if ($notes -ccontains 'CR1_INDEX_STATE_DIFFERS') { $t.Add('  （解析時と今で、一覧ファイルの有無が違う）') }
    }
    # SRE-5 (L-07 v1 sec. 9 / 14.6): run state, Import completeness, work area and analysis state on separate lines
    if ($K.RunState -ceq 'unconfirmed') {
        $why = $(if ($K.L07 -ceq 'partial_only') { '作りかけのL4の完了記録だけがあり、読んでいない' } else { 'L4の完了記録がない' })
        $t.Add('・Parserの実行の成否：未確認（' + $why + '。解析記録の存在、ハッシュの一致、L4の終了コードは、正常終了の証明ではない）')
    } else {
        # SRE5-R3 (R05): no observation (record only) vs a matched Launcher observation; a mismatch / unconfirmed observation
        # never reaches a report (stopped by the I/O layer and the product). SRE itself never observes the L4 end.
        if ($K.Obs -ceq 'matched') { $t.Add('・Parserの実行の状態：L4がParserの完了を報告している（L4の完了記録による。L4の終了はLauncherが観測した（下の【L4の観測】。SRE自身による観測ではない））') }
        else { $t.Add('・Parserの実行の状態：L4がParserの完了を報告している（L4の完了記録による。今回のL4の終了の観測はない（記録だけの後日の調査）ため「確認済み」ではない）') }
        $wa = @{ cleaned = '作業領域の後処理：済み'; not_needed = '作業領域の後処理：不要'; pending = '作業領域の後処理：未完了'; residue = '作業領域の後処理：作業領域が残った'; not_reported = '作業領域の後処理：報告なし' }
        $imp = @{ 0 = '完了（外部の検証記録を作成）'; 13 = '完了しているが不完全'; 14 = '完了したが外部の検証記録なし・不一致・未確認' }
        $t.Add('  ' + $wa[[string]$K.LF[7]] + ' ／ Importの結果（L4の終了コードの予定値 ' + $K.LF[0] + '）：' + $imp[[int]$K.LF[0]] + '（Importの完全性は解析の完了とは別）')
        if ($K.Obs -ceq 'matched') { $t.Add('  【L4の観測】Launcherが今回のL4の終了と終了コード（完了記録の予定値と一致）を観測し、SREが評価の前に読んだ完了記録のハッシュとも一致した（Launcherによる観測であり、SRE自身の観測ではない）') }
    }
    # SRE-5 (F05): SRUM B acquisition (Launcher observation; not part of the SRUM A analysis or the Import result)
    if ($K.SrumB) {
        $sbs = @{ complete = '完了（COMPLETE）'; partial = '一部（PARTIAL。後のImportが成功しても完全な取得とは扱わない）' }; $sbr = @{ admin_only = '管理者だけが変更できる（変更への耐性の情報。真正性の証明ではない）'; user_modifiable = '利用者が変更できる（内部の整合性だけ）'; unknown = '不明（内部の整合性だけ）'; not_checked = '確認していない（内部の整合性だけ）' }
        $t.Add('・SRUM Bによる取得：' + $sbs[[string]$K.SbF[0]] + ' ／ 取得記録の保護：' + $sbr[[string]$K.SbF[2]])
    } else { $t.Add('・SRUM Bによる取得：情報なし（Importだけの経路、または後日の調査）') }
    $t.Add('・出力の整合性と保全セットとの結び付け：' + (Get-SrpLabel 'binding' $bind))
    if ($bind -ceq 'confirmed') { $t.Add('  （同じ権限による書き換えは検出できない。取得元の端末の真正性、B0のケースとの関連は確認していない。SREはSRUDB.dat本体を再計算していない）') }
    if ($K.Valid) { $t.Add('  作業用コピー（SRUDB.dat）の識別：' + $script:L.working_copy[$K.Wc]) }   # R1 (R01): apart from the list binding
    $t.Add('  SREが今回確認した外部の記録：' + (Get-SrpLabel 'external_record' $extRec))
    if (($true -eq $im) -and ($bind -ceq 'confirmed')) { $t.Add('  一覧ファイルと外部の記録：今の時点で一致（取得元の端末の真正性の証明ではない）') }
    elseif ($true -eq $im) { $t.Add('  一覧ファイルと外部の記録：今の時点で一致（解析に使った一覧との結び付けは確認していない。取得元の端末の真正性の証明でもない）') }
    elseif ($false -eq $im) { $t.Add('  一覧ファイルと外部の記録：一致しない（保全は失敗として扱う）') }
    else { $t.Add('  一覧ファイルと外部の記録：照合していない（外部の記録がない、形式が不正、または確認していない）') }

    # 2. traffic
    $evaluated = ($null -ne $buckets)
    $groups = [ordered]@{}
    foreach ($g in @('confirmed', 'launcher_main', 'related_component', 'candidate', 'unattributed', 'other')) { $groups[$g] = @{ Apps = [System.Collections.Generic.List[string]]::new(); Buckets = 0; full = (New-SrpSum); partial = (New-SrpSum); outside = (New-SrpSum) } }
    if ($evaluated) {
        foreach ($b in $buckets) {
            if ($b.App -ceq '~') { $g = 'unattributed' }
            else {
                switch -CaseSensitive ($b.Rel) {
                    'path_verified' { $g = 'confirmed' }
                    'name_only' { $g = $A.ClassOf[$b.App]; if ($g -ceq 'synthetic_test_name') { $g = 'launcher_main' } }   # synthetic names: shown with the main group (synthetic result only)
                    'unverified_candidate' { $g = 'candidate' }
                    default { $g = 'other' }
                }
            }
            $grp = $groups[$g]; $grp.Buckets++   # (not $G: PowerShell names are case-insensitive)
            if (@('confirmed', 'launcher_main', 'related_component', 'candidate') -ccontains $g) { $grp.Apps.Add($b.App) }
            Add-SrpWindow $grp.full $b.Full; Add-SrpWindow $grp.partial $b.Partial; Add-SrpWindow $grp.outside $b.Outside
        }
    }
    $t.Add(''); $t.Add('【2. 通信量】')
    if (-not $evaluated) { $t.Add('SRUM全体を評価できないため、すべての区分の通信量を未評価としています（0バイトでも「記録なし」でもありません）。') }
    else {
        $t.Add('重点期間の境界にまたがる記録の通信量は、按分せずに別に示しています。記録された値はSRUMの推定記録区間ごとの合計であり、実際の通信時刻を示すものでも、不正な送信量を示すものでもありません。')
        if ($tc) { $t.Add('SRUMの時刻をUTCとして読むことは未確認のため、以下の「重点期間」に関する区分はすべて、SRUMの時刻をUTCと仮定した場合の条件付きの区分です。') }
    }
    $t.Add('')
    foreach ($x in (Format-SrpGroup 'ランチャー本体の名称と一致したアプリ（名称一致の候補。NIKKE関連とは確認していない）' $groups['launcher_main'] $evaluated $tc)) { $t.Add($x) }
    foreach ($x in (Format-SrpGroup '関連部品の名称と一致したアプリ（名称一致の候補。NIKKE関連とは確認していない）' $groups['related_component'] $evaluated $tc)) { $t.Add($x) }
    foreach ($x in (Format-SrpGroup 'その他の未確認候補（取得済みのSRUM記録で、最初の記録の終了時刻が重点期間の判定条件に当たったアプリ）' $groups['candidate'] $evaluated $tc)) { $t.Add($x) }
    if ($evaluated -and ($groups['candidate'].Buckets -gt 0)) {
        $t.Add('  ※実際の初回実行・初回通信・感染の時刻ではありません。過去の記録の欠落、保持期間、部分解析により、それ以前から実行・通信していた可能性は否定できません。名称一致の候補ではなく、一般のアプリも含まれ得ます。' + $(if ($tc) { '時刻はUTCと仮定した判定です。' } else { '' }))
    }
    foreach ($x in (Format-SrpGroup '未帰属の通信（アプリを識別できない記録）' $groups['unattributed'] $evaluated $tc)) { $t.Add($x) }
    $cfEmpty = 'なし（経路の確認による厳格な帰属を実施していない。名称一致は確認済みの帰属ではない）'
    if ($A.AnyPathVerified) { $cfEmpty = '記録なし（確認済みの帰属があるアプリはあるが、評価した範囲にその記録がない。通信がなかったことは示さない）' }
    foreach ($x in (Format-SrpGroup '確認済みの帰属があるアプリ' $groups['confirmed'] $evaluated $tc $cfEmpty)) { $t.Add($x) }
    foreach ($x in (Format-SrpGroup 'その他のアプリ（関連が未確認。合計だけを示し、個別には示さない）' $groups['other'] $evaluated $tc)) { $t.Add($x) }

    # 3. A-F
    $t.Add(''); $t.Add('【3. A〜Fの評価（序列ではありません）】')
    $t.Add('◇ 区分の定義（判定結果ではありません）')
    foreach ($id in @('A', 'B', 'C', 'D', 'E', 'F')) { $t.Add('  ' + $cat[('CAT_' + $id)]) }
    $t.Add('  DとEは条件付きでも成立し得る推察です。Fは、確認済みの端末・アカウント・アプリと信頼できる時刻の整合を必要とする厳格な区分です。')
    $t.Add('◆ 判定結果')
    foreach ($id in @('A', 'B', 'C', 'D', 'E', 'F')) {
        $c = $by[$id]
        if ($c.State -ceq 'limit_exceeded') { $state = '処理上限を超えたため未評価（limit_exceeded。該当しないという意味ではない）' }
        elseif (($c.State -ceq 'not_evaluable') -and $by['A'].Est) { $state = '評価不能（SRUM全体を評価できないため。not_evaluable）' }
        elseif (($c.State -ceq 'not_evaluable') -and ($id -ceq 'F')) { $state = '厳格な時刻整合評価は未実施（SRUMの時刻の解釈が未確認のため。not_evaluable）' }
        elseif ($c.Est -and $c.Cond) { $state = '条件付きで成立' }
        elseif ($c.Est) { $state = '成立' }
        else { $state = '不成立（評価した範囲で条件を満たさない。安全を示さない）' }
        $t.Add('判定 ' + $id + '：' + $state)
        if ($c.Est) {
            $t.Add('  根拠：' + (Format-SrpCodes $c.Basis $tc))
            if ($c.Cond) { $t.Add('  条件：' + (Format-SrpCodes $c.Conditions $tc)) }
            if ($c.Fds.Count -gt 0) { $t.Add('  所見：' + ($c.Fds -join '、')) }
        } else { $t.Add('  理由：' + (Format-SrpCodes $c.Missing $tc)) }
    }
    if ($null -eq $cats.Headline) { $t.Add('見出しの区分：なし（' + $cat['CAT_NONE'] + '）') }
    else { $t.Add('見出しの区分：' + $cats.Headline + '（最も具体的に説明できた区分。ほかに成立した区分も上にすべて示している）') }

    # 4. findings
    $nf = 0; $nu = 0; $nn = 0; foreach ($o in $obs.Values) { switch -CaseSensitive ($o.FactStatus) { 'confirmed_fact' { $nf++ } 'unverified_report' { $nu++ } default { $nn++ } } }
    $t.Add(''); $t.Add('【4. 感染・収集に関連する所見と、確認できる範囲】')
    $t.Add('所見の扱い：確認済みの事実 ' + $nf + '件 ／ 出所未確認の報告 ' + $nu + '件 ／ 事実・報告として扱っていないもの ' + $nn + '件')
    $t.Add('◆ 確認済みの事実'); foreach ($x in (Format-SrpStatementLines $sts['confirmed_facts'])) { $t.Add($x) }
    $t.Add('◆ 条件付きの観測（SRUMの時刻の解釈が未確認の場合）'); foreach ($x in (Format-SrpStatementLines $sts['conditional_observations'])) { $t.Add($x) }
    $t.Add('◆ 出所未確認の報告（確認済みの事実としては扱わない）')
    $uvl = [string[]]@($obs.Keys | Where-Object { $obs[$_].FactStatus -ceq 'unverified_report' }); [Array]::Sort($uvl, [StringComparer]::Ordinal)
    foreach ($k in $uvl) { $o = $obs[$k]; $gtxt = '等級なし'; if ($null -ne $o.Grade) { $gtxt = '等級 ' + $o.Grade }; $t.Add('・' + $k + '：' + $o.Code + '（Assessの' + $gtxt + '、状態 ' + $o.PStatus + '。等級・状態は変更していない）') }
    if ($uvl.Count -eq 0) { $t.Add('・なし') }
    $t.Add('◆ 条件付きの推察'); foreach ($x in (Format-SrpStatementLines $sts['inferences'])) { $t.Add($x) }
    $t.Add('◆ 判断できない事項'); foreach ($x in (Format-SrpStatementLines $sts['cannot_confirm'])) { $t.Add($x) }
    $t.Add('◆ 評価の制約'); foreach ($x in (Format-SrpStatementLines $sts['limitations'] $tc)) { $t.Add($x) }

    # 5. premises (the mandatory limits themselves are in the user part)
    $t.Add(''); $t.Add('【5. 評価の前提（技術的な補足）】'); $t.Add($script:MandatoryEvaluated)

    $kind = 'evaluated'; if ($by['A'].Est) { $kind = 'not_evaluable' }
    $u = New-SrpUserPart @{ Mode = $kind; By = $by; A = $A; K = $cr1State; Groups = $groups; Evaluated = $evaluated; TimeCond = $tc; Usage = $usage; Obs = $obs; Rcv = $RV; Parse = $parse }
    $src = [pscustomobject][ordered]@{ io = $script:IoContract; adapter = $script:AdapterContract; evaluation = $script:EvalContract; engine_version = $script:EngineVersion }
    return (New-SrpResult $true @() $kind (Join-SrpText $synth $u $t) $src $synth $env0.RunMode)
}

# ---------------------------------------------------------------- PM-UX-TEXT-001-SRE: user part (plain Japanese)
# Built only from values that passed the validation above. Every printed piece is a fixed text of this module or a size
# derived from validated byte integers. It never changes a value, a category, a state or the technical appendix.
function Format-SrpSize($v) {
    # bytes -> a size for general users (1 KB = 1,024 bytes, one decimal, rounded); the exact bytes stay in the appendix
    $d = [decimal]$v
    if ($d -lt 1024) { return ((Format-SrpN $d) + ' バイト') }
    $units = @('KB', 'MB', 'GB', 'TB'); $i = 0; $x = $d / 1024
    while ($true) {
        $r = [decimal]::Round($x, 1, [MidpointRounding]::AwayFromZero)
        if (($r -lt 1024) -or ($i -ge ($units.Count - 1))) { break }
        $x = $x / 1024; $i++
    }
    return ('約' + $r.ToString('#,0.0', [System.Globalization.CultureInfo]::InvariantCulture) + ' ' + $units[$i])
}
function Format-SrpUserDir($D) {
    if (($D.known -eq 0) -and ($D.unknown -eq 0)) { return '記録なし' }
    if ($D.known -eq 0) { return '不明（0とは扱いません）' }
    if ($D.total -eq 0) { $s = '0 バイト（記録上の値。通信がなかったことは示しません）' } else { $s = Format-SrpSize $D.total }
    if ($D.unknown -gt 0) { $s += '（ほかに値が不明な記録があり、この値には含みません）' }
    return $s
}
function New-SrpUserPart([hashtable]$P) {
    $o = [System.Collections.Generic.List[string]]::new()
    $srum = 'SRUM（Windowsが記録している、アプリごとの通信量の記録）'
    $assessLine = '・感染の有無や推奨される対応は、NIKKE DFIR の調査結果（本体のレポート）で確認してください。このレポートは、その判定を変更しません。'
    # R1 (owner sec. 6): one place only; experts may be consulted, no public posting or AI upload; no shareable file is suggested
    $privacy = '・調査レポートには機密情報が含まれる場合があります。インターネット上への公開やAIサービスへのアップロードは避け、必要な場合は信頼できる専門家に相談してください。専門家に見せる場合も、必要な部分だけを、信頼できる方法で渡してください。'
    $tail = @('・このレポートは、感染の有無や危険度を点数で示すものではありません。', '・通信量が多いことだけを理由に、情報が流出したとは判断できません。')

    if ($P.Mode -ceq 'io_failed') {
        $o.Add('【調査結果】')
        if ($P.ParserFailed) { $o.Add('解析ツールが処理の失敗を記録しているため、解析結果を正常なものとして扱わず、' + $srum + 'の評価は行っていません。') }
        else { $o.Add($srum + 'を読み取る、または確認する段階で問題が見つかったため、評価は行っていません。') }
        $o.Add('評価していないことは、通信がなかった、または該当がなかったという意味ではありません。')
        $o.Add(''); $o.Add('【主な調査所見】')
        $o.Add('・通信量は評価していません（0 バイトという意味ではありません）。')
        $o.Add('・問題の内容（技術的な理由コード）は、末尾の技術情報に記載しています。')
        $o.Add(''); $o.Add('【今後の対応】')
        $o.Add('・SRUMを評価できなかったため、この結果をもとに「安全」と判断しないでください。'); $o.Add($assessLine); $o.Add($privacy)
        $o.Add(''); $o.Add('【調査範囲と重要な制限事項】')
        $o.Add('・調べる予定だったもの：' + $srum + 'のうち、調査で指定した期間（重点期間）に関係する記録です（今回は評価できていません）。')
        foreach ($x in $script:MandatoryBase) { $o.Add($x) }; foreach ($x in $tail) { $o.Add($x) }
        return , $o
    }

    $by = $P.By; $A = $P.A; $K = $P.K; $tc = $P.TimeCond
    $notEval = ($P.Mode -ceq 'not_evaluable')
    $partial = (($A.Comp['db_read'] -ceq 'partially_parsed') -or ($P.Usage -ceq 'some_rows_unreadable_or_unknown'))   # = Product evaluated_partial
    $cnd = '（条件付きの判定です。前提は下の「調査範囲と重要な制限事項」を参照してください）'
    $fNotDone = ($by['F'].State -ceq 'not_evaluable')

    # ---- result
    $o.Add('【調査結果】')
    if ($notEval) {
        $why = @{ PRESERVATION_NOT_ACQUIRED = '記録の保全（コピー）が行われていない'; PRESERVATION_FAILED = '記録の保全（コピー）に失敗した、または保全した記録に矛盾がある'; PRESERVATION_NOT_EVALUATED = '記録の保全の状態を確認できない'
            DB_READ_PARSE_FAILED = '記録を解析できなかった'; DB_READ_UNSUPPORTED = '記録の形式または環境に対応していない'; DB_READ_NOT_ACQUIRED = '記録を取得できていない'; DB_READ_NOT_EVALUATED = '記録を読み取れていない' }
        # SRE-6: when the cause is the state of the preserved database, the plain "could not parse / read" reason is replaced
        # by what happened to the recovery (one reason; a preservation / integrity reason of the same result stays)
        $V = $P.Rcv; $rcvWhy = $null; $dbReadable = (@('parsed', 'partially_parsed') -ccontains [string]$P.Parse)
        if ($V.Withheld) { $rcvWhy = '保全した記録は書き込みの途中の状態で、解析用のコピーを回復して読み取ったが、回復したデータの由来を確認できなかった' }
        elseif (($V.Status -ceq 'recovered') -and (-not $dbReadable)) { $rcvWhy = '保全した記録は書き込みの途中の状態で、解析用のコピーの回復はできたが、記録を読み取れなかった' }
        elseif ($V.Status -ceq 'failed') { $rcvWhy = '保全した記録は書き込みの途中の状態で、解析用のコピーの回復に失敗した' }
        elseif ($V.Status -ceq 'not_attempted') { $rcvWhy = '保全した記録は書き込みの途中の状態で、回復に必要なファイルがそろっていないなどの理由で回復を行えなかった' }
        $ws = @(); foreach ($c in @($by['A'].Basis)) { if (($null -ne $rcvWhy) -and ($c -clike 'DB_READ_*')) { continue }; if ($why.ContainsKey($c)) { $ws += $why[$c] } }
        if ($null -ne $rcvWhy) { $ws += $rcvWhy }
        $line = $srum + 'を評価できませんでした。'
        if ($ws.Count -gt 0) { $line += '理由：' + ($ws -join '、') + '。' }
        $o.Add($line)
        $o.Add('評価できなかったことは、通信がなかった、または情報流出がなかったという意味ではありません。')
    } else {
        $line = $srum + 'のうち、調査で指定した期間（重点期間）に関係する記録を確認しました。'
        if ($partial) { $line += 'ただし、一部の記録を読み取れなかったため、結果は部分的なものです。' }
        $o.Add($line)
        $est = 0
        foreach ($id in @('B', 'C', 'D', 'E', 'F')) {
            $c = $by[$id]; if (-not $c.Est) { continue }; $est++
            switch -CaseSensitive ($id) {
                'B' {
                    $hasU = (@($c.Basis) -ccontains 'UNATTRIBUTED_TRAFFIC_IN_FOCUS'); $hasN = (@($c.Basis) -ccontains 'APP_NAME_ONLY_OR_UNVERIFIED_TRAFFIC_IN_FOCUS')
                    $what = @(); if ($hasU) { $what += 'どのアプリによるものか特定できない通信' }; if ($hasN) { $what += 'NIKKEとの関連を確認できていないアプリ（NIKKE関連の名前と一致しただけのアプリや、一般のアプリを含みます）の通信' }
                    $s = '・' + ($what -join '、および') + 'が、重点期間に記録されていました。この通信がNIKKEと無関係だとは判断できませんが、これだけで感染や情報流出があったとは言えません。'
                }
                'C' { $s = '・NIKKEとの関連を確認済みのアプリに、重点期間の送信量の記録がありました。正常な通信か不正な通信かは区別できません。' }
                'D' { $s = '・感染に関連する痕跡と、関連アプリの送信量の記録の両方がありました。攻撃に関連した送信の可能性は否定できませんが、送信先や送信内容は分かりません。' }
                'E' { $s = '・情報収集に関連する痕跡と、関連アプリの送信量の記録の両方がありました。ただし、実際に収集した情報を送信したという対応関係は確認されていません。' }
                default { $s = '・情報収集を裏付ける所見と送信量の記録が、端末・アカウント・アプリ・時刻の点で整合しました。外部への送信を疑う補助的な根拠ですが、情報流出を確定するものではありません。' }
            }
            if ($c.Cond) { $s += $cnd }
            $o.Add($s)
        }
        $lim = @(@('B', 'C', 'D', 'E', 'F') | Where-Object { $by[$_].State -ceq 'limit_exceeded' }).Count
        if ($lim -gt 0) { $o.Add('・一部の判定は、処理上限を超えたため行っていません（処理上限超過・未評価。該当しないという意味ではありません）。') }
        if (($est -eq 0) -and ($lim -eq 0)) {
            $s = '・評価できた判定では、このレポートの判定区分のいずれにも当てはまりませんでした。これは、安全である、感染していない、通信がなかったという意味ではありません。'
            if ($fNotDone -and $tc) { $s += '（一部の判定は行っていません。下の「調査範囲と重要な制限事項」を参照してください）' }
            $o.Add($s)
        }
    }

    # ---- main findings
    $o.Add(''); $o.Add('【主な調査所見】')
    if (-not $P.Evaluated) { $o.Add('・通信量は評価していません（0 バイトという意味ではありません）。') }
    else {
        $lab = [ordered]@{
            launcher_main = 'NIKKEランチャーと同じ名前のアプリ（名前が一致しただけで、NIKKEのものとは確認していません）'
            related_component = 'NIKKEの関連部品と同じ名前のアプリ（名前が一致しただけで、NIKKEのものとは確認していません）'
            confirmed = 'NIKKEとの関連を確認済みのアプリ'
            candidate = '記録上、重点期間に初めて現れたアプリ（NIKKEとは無関係の一般のアプリも含まれます。実際に初めて動いた時刻とは限らず、それ以前から動いていた可能性もあります）'
            unattributed = 'どのアプリの通信か特定できない記録'
            other = 'その他のアプリ（NIKKEとの関連を確認していない一般のアプリを含みます。合計だけを示します）'
        }
        $rows = [System.Collections.Generic.List[string]]::new(); $anyEdge = $false
        foreach ($g in $lab.Keys) {
            $grp = $P.Groups[$g]; if (($grp.full.records + $grp.partial.records) -eq 0) { continue }
            if ($grp.full.records -gt 0) { $rows.Add('  ・' + $lab[$g] + '：送信 ' + (Format-SrpUserDir $grp.full.sent) + '／受信 ' + (Format-SrpUserDir $grp.full.recvd)) }
            else { $rows.Add('  ・' + $lab[$g] + '：重点期間内に完全に収まる記録はありません') }
            if ($grp.partial.records -gt 0) { $rows.Add('    重点期間の境界にまたがる記録（' + (Format-SrpN $grp.partial.records) + '件。上の集計には含まず、按分もしていません）：送信 ' + (Format-SrpUserDir $grp.partial.sent) + '／受信 ' + (Format-SrpUserDir $grp.partial.recvd)); $anyEdge = $true }
        }
        if ($rows.Count -eq 0) {
            $s = '・重点期間に関係する通信の記録は、どのアプリについてもありませんでした。記録がないことは、通信がなかったことを意味しません。'
            if ($tc) { $s += '（期間の判定は、SRUMの時刻を世界標準時（UTC）と仮定したものです）' }
            $o.Add($s)
        } else {
            $o.Add('・重点期間内に完全に収まる記録の通信量（Windowsの記録上の合計です。送信先・送信内容・実際の通信時刻は分かりません）：')
            foreach ($x in $rows) { $o.Add($x) }
            $o.Add('  ※1 KB = 1,024 バイト、1 MB = 1,024 KB として、小数第1位に四捨五入しています。正確なバイト数は末尾の技術情報にあります。')
            if ($anyEdge) { $o.Add('  ※重点期間の境界にまたがる記録は、この集計に含まれていません（各アプリの下の行に別に示しています）。') }
            if ($tc) { $o.Add('  ※期間の判定は、SRUMの時刻を世界標準時（UTC）と仮定したものです。') }
        }
    }
    $nf = 0; $nu = 0; foreach ($x in $P.Obs.Values) { switch -CaseSensitive ($x.FactStatus) { 'confirmed_fact' { $nf++ } 'unverified_report' { $nu++ } } }
    if ($A.AssessSource -ceq 'none') { $o.Add('・感染の痕跡の調査結果は渡されていないため、通信の記録との照らし合わせは行っていません。') }
    elseif ($notEval) { $o.Add('・SRUMを評価できなかったため、感染の痕跡の調査結果との照らし合わせは行っていません。') }
    elseif (($nf + $nu) -eq 0) { $o.Add('・感染の痕跡の調査結果の所見のうち、事実または報告として扱えるものはありませんでした。') }
    else {
        $s = '・感染の痕跡の調査結果の所見のうち、事実または報告として扱ったものは ' + ($nf + $nu) + '件です。'
        if ($nu -gt 0) { $s += 'そのうち ' + $nu + '件は出所を確認できないため、確認済みの事実ではなく「報告」として扱っています。' }
        $o.Add($s)
    }

    # ---- next steps
    $o.Add(''); $o.Add('【今後の対応】')
    if ($notEval) { $o.Add('・SRUMを評価できなかったため、この結果をもとに「安全」と判断しないでください。') }
    $o.Add($assessLine)
    if ((-not $notEval) -and (@(@('B', 'C', 'D', 'E', 'F') | Where-Object { $by[$_].Est }).Count -gt 0)) { $o.Add('・通信量の記録だけでは、情報が流出したかどうかは判断できません。心配な場合は、信頼できる調査担当者に相談してください。') }
    $o.Add($privacy)

    # ---- scope and limits
    $o.Add(''); $o.Add('【調査範囲と重要な制限事項】')
    if ($notEval) { $o.Add('・調べる予定だったもの：' + $srum + 'のうち、調査で指定した期間（重点期間）に関係する記録です（今回は評価できていません）。') }
    else { $o.Add('・調べたもの：' + $srum + 'のうち、調査で指定した期間（重点期間）に関係する記録です。') }
    if ($tc) {
        if ($notEval) { $o.Add('・SRUMの時刻が世界標準時（UTC）で記録されているかは確認できていません。') }
        else {
            $o.Add('・SRUMの時刻が世界標準時（UTC）で記録されているかは確認できていません。期間に関する判定は、UTCと仮定した条件付きのものです。')
            if ($fNotDone) { $o.Add('・そのため、所見と通信の時刻を厳密に照らし合わせる判定は行っていません。') }
        }
    }
    if ($A.Comp['preservation'] -ceq 'partial') { $o.Add('・記録の保全（コピー）の確認が完全ではありません。') }
    if ($partial -and (-not $notEval)) { $o.Add('・一部の記録を読み取れませんでした。読み取れた記録だけで判定しています。') }
    # SRE-6 (PM-SRE-RECOVERY-002): one short statement about the recovery. The original being unchanged is stated only as what
    # the analysis recorded (its re-check); SRE itself does not re-read the database.
    $V = $P.Rcv
    if ($V.Present -and $V.V2 -and (@('recovered', 'failed', 'not_attempted') -ccontains $V.Status)) {
        $head = '・保全したSRUMのデータベースは、取得した時点で書き込みの途中の状態でした。'
        # (internal review M1) what is said about the preserved original follows the Parser's re-check: 'match' -> the copy-only
        # statement with its source (the analysis re-check); 'not_performed' -> only that no re-check was made; 'mismatch' or a
        # binding mismatch found by SRE -> no reassuring statement at all (the mismatch sentence / the preservation reason says it)
        $orig = ''
        if (($V.Src -ceq 'match') -and ($K.Bind -cne 'mismatch')) { $orig = '回復の処理は解析用のコピーに対して行うもので、保全した元のファイルは対象にしていません（処理の後に、元のファイルが保全時の記録と一致することを、解析の中で再確認しています）。' }
        elseif ($V.Src -ceq 'not_performed') { $orig = '処理の後に、保全した元のファイルが変わっていないことの再確認は行われていません。' }
        if ($V.Status -ceq 'not_attempted') { $o.Add($head + '回復の処理は行っていません。') }
        elseif ($V.Gate -ceq 'accepted') { $o.Add($head + '解析用のコピーに回復の処理を行い、回復後のデータを使って評価しました。' + $orig) }
        elseif ($V.Withheld) {
            $gw = @(); foreach ($x in $V.Why) { $gw += $script:L.gate_reason_user[$x] }
            $o.Add($head + '解析用のコピーに回復の処理を行いましたが、次の点のため、回復後のデータは評価に使っていません：' + ($gw -join '、') + '。' + $orig)
        }
        else { $o.Add($head + '解析用のコピーに回復の処理を行いました。' + $orig) }
        if ($V.Src -ceq 'mismatch') { $o.Add('・回復の処理の後の再確認で、保全した元のファイルが保全時の記録と一致しませんでした。') }
    }
    if ($A.Comp['attribution'] -ceq 'partial') { $o.Add('・一部の記録では、どのアプリ・アカウントの通信かを特定できませんでした。') }
    elseif ($A.Comp['attribution'] -ceq 'failed') { $o.Add('・記録の通信が、どのアプリ・アカウントのものかを特定できませんでした。') }
    if (-not $notEval) {
        $fc = [string]$A.Comp['focus_coverage']
        $cvU = @{ covered = '・重点期間の記録に欠けている部分は見当たりません'; gap_in_records = '・重点期間の記録に欠けている部分があります'
            outside_retention = '・重点期間の一部は、SRUMが記録を保存している期間の外にあります'; not_evaluated = '・重点期間の記録に欠けている部分がないかは確認できていません' }
        $nt = @(); if ($fc -ceq 'covered') { $nt += '読み取れた記録からの判定です' }; if ($tc -and ($fc -cne 'not_evaluated')) { $nt += 'UTCと仮定した判定です' }
        $s = $cvU[$fc]; if ($nt.Count -gt 0) { $s += '（' + ($nt -join '。') + '）' }
        $o.Add($s + '。')
    }
    $clU = @{ user_reported = '・SRUMの記録と、証拠を集めた調査対象のPCが同じ端末であることは、利用者の申告にもとづくもので、確認はしていません。'; unconfirmed = '・SRUMの記録と、証拠を集めた調査対象のPCが同じ端末かどうかは確認できていません。'; mismatch = '・SRUMの記録と、証拠を集めた調査対象のPCの端末が一致しません。' }
    if ($clU.ContainsKey([string]$A.CaseLink)) { $o.Add($clU[[string]$A.CaseLink]) }
    if ($K.L07 -ceq 'no_analysis') { $o.Add('・解析ツールの解析結果は渡されていません。') }
    elseif (($K.RunState -ceq 'unconfirmed') -and ($K.L07 -ceq 'partial_only')) { $o.Add('・解析ツールの完了の記録が作りかけの状態のため、正常に終了したかどうかは確認できていません（正常に終了したとは扱っていません）。') }
    elseif ($K.RunState -ceq 'unconfirmed') { $o.Add('・解析ツールが正常に終了したかどうかは確認できていません（正常に終了したとは扱っていません）。') }
    else {
        if ($K.Obs -ceq 'matched') { $o.Add('・解析ツールの完了は記録されており、その終了はランチャーが確認しています（このレポートを作った評価機能自身が確認したものではありません）。') }
        else { $o.Add('・解析ツールは完了を記録していますが、記録による報告であり、正常な終了を確かめたものではありません。') }
        if (($K.LF[0] -ne 0) -or (@('pending', 'residue', 'not_reported') -ccontains [string]$K.LF[7])) { $o.Add('・記録の取り込みや作業領域の後処理に、未完了または報告のない点があります。詳しくは末尾の技術情報を参照してください。') }
    }
    if ($K.SrumB) {
        if ([string]$K.SbF[0] -ceq 'partial') { $o.Add('・SRUMの記録の取得は一部だけでした（部分取得。ランチャーからの報告です）。完全な記録としては扱っていません。') } else { $o.Add('・SRUMの記録の取得は完了しています（ランチャーからの報告です）。') }
        if ([string]$K.SbF[2] -ceq 'admin_only') { $o.Add('・取得した記録は管理者だけが変更できる状態ですが、記録が本物であることを証明するものではありません。') }
        else { $o.Add('・取得した記録が書き換えられていないことの保証は限られています。') }
    } else { $o.Add('・SRUMの記録をどのように取得したかの情報はありません（既存のコピーを使った調査、または後日の調査）。') }
    foreach ($x in $script:MandatoryBase) { $o.Add($x) }; foreach ($x in $tail) { $o.Add($x) }
    return , $o
}
function Join-SrpText([bool]$Synth, $User, $Tech) {
    $all = [System.Collections.Generic.List[string]]::new()
    $all.Add('NIKKE DFIR SRUM 通信量の補足評価レポート（機密情報を含む場合があります。取り扱いは「今後の対応」を参照してください）')
    if ($Synth) { $all.Add($script:SyntheticBanner) }
    $all.Add('')
    foreach ($x in $User) { $all.Add($x) }
    $all.Add(''); $all.Add('――――――――――――――――――――――――――――――')
    $all.Add('＜技術情報（調査担当者向け）＞以下は、調査担当者が確認するための詳しい記録です。一般の方は読む必要はありません。')
    $all.Add('レポートの版：' + $script:ReportVersion + ' ／ 契約：' + $script:ReportContract)
    foreach ($x in $Tech) { $all.Add($x) }
    return (($all -join $script:NL) + $script:NL)
}

Export-ModuleMember -Function New-SreReport
