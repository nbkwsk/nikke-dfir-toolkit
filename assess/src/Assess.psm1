#Requires -Version 5.1
<#
  NIKKE DFIR STEP 2 - Sprint A: Assess decision engine (pure function).

  Spec : docs/design/NIKKE_DFIR_STEP1_Design_v1.3.1.md (frozen) sections 0.3, 0.3a, 4.1-4.3b, 5.4
  Plan : docs/plan/NIKKE_DFIR_STEP2_Execution_Plan_v1.1.md section A-2 (Y-01..Y-05 provisional errata)
  Diffs: assess/docs/Implementation_Errata.md
  Input 0.2: parser/docs/Assess_Input_0.2_Spec_v0.2.md (PR #3 84678e4, approved) - case integrity and
         collection preconditions for X0, E3/E4 integrity cap (errata CR-A-13).

  PURITY CONTRACT: this module performs no file, registry, network, process or
  environment access. Input findings, scope and the IOC ledger are passed in as
  objects by the caller. The output is built only from closed enums, ledger codes,
  validated aliases/timestamps and fixed catalog strings (allowlist projection,
  section 5.4); no input string is copied unless it matched one of those.
#>
Set-StrictMode -Version 2.0

$script:EngineVersion       = '0.2.1-p2b'
$script:InputSchemaVersion  = 'nikke-dfir-assess-input/0.2'
# Input 0.1 is still accepted (U-1): evaluated as before, but X0 is never returned (no integrity data).
$script:InputSchemaVersionV01 = 'nikke-dfir-assess-input/0.1'
$script:OutputSchemaVersion = 'nikke-dfir-assess-output/0.2'
# 2026-09-27 15:41 JST reported tamper time = outer evaluation boundary (section 0.1, 4.3a-2)
$script:TamperTimeUtc       = '2026-09-27T06:41:00Z'

# ---------------------------------------------------------------- closed enums (section 0.3)
$script:Enum = [ordered]@{
    finding_status       = @('detected', 'not_detected', 'indeterminate')
    coverage_status      = @('complete', 'partial', 'not_collected', 'permission_denied', 'missing', 'expired', 'unsupported', 'not_enabled', 'not_applicable', 'error')
    coverage_reason      = @('none', 'compressed_unparsed', 'format_unparsed', 'limit_reached', 'source_missing', 'period_not_covered', 'account_not_accessible', 'not_implemented', 'session_boundary_uncertain', 'unsupported_version', 'source_changed_during_scan', 'origin_unverified', 'sid_unresolved', 'sensor_inactive', 'parser_error', 'collection_unavailable')
    evidence_grade       = @('E1', 'E2', 'E3', 'E4')
    proposition          = @('exposure', 'payload_download', 'agent_stage_reached', 'agent_execution', 'persistence_install', 'persistence_load', 'collection', 'c2_contact', 'upload_observed', 'exfiltration_content', 'cleanup')
    proposition_status   = @('unknown', 'none_observed', 'suspected', 'probable', 'observed')
    execution_detail     = @('unknown', 'initialization_observed', 'started_failed_reported', 'agent_started_observed')
    persistence_detail   = @('unknown', 'registered', 'dll_present', 'load_observed', 'cleanup_possible')
    deletion_attribution = @('unknown', 'official_cleanup_possible', 'antivirus_possible', 'user_action_possible', 'malicious_possible')
    exfiltration_level   = @('XU', 'X0', 'X1', 'X2', 'X3', 'X4')
    assessment_reason    = @('evidence_present', 'suspicious_unresolved', 'coverage_insufficient', 'not_detected_within_scope')
    time_basis           = @('event_utc', 'file_metadata_utc', 'record_local_assumed', 'inferred_year_local', 'unavailable')
    source_kind          = @('launcher_log', 'code_cache', 'http_cache', 'leveldb', 'hsts', 'registry', 'filesystem', 'eventlog', 'dns', 'usn', 'external')
    target_scope_status  = @('resolved', 'partially_resolved', 'unresolved')
    coverage_window      = @('covered', 'partially_covered', 'unknown', 'not_applicable')
    period_start_basis   = @('verified_first_launch', 'verified_install', 'user_reported', 'unknown')
}

# Implementation enums for the IOC ledger (not part of section 0.3).
$script:LedgerEnum = @{
    indicator_kind         = @('ioc', 'baseline_non_ioc')
    protective_tier        = @('high', 'review', 'none')
    analysis_scope         = @('core', 'advanced', 'deferred')
    provenance_source_kind = @('official', 'researcher', 'community', 'microsoft')
    validation_status      = @('verified', 'reported', 'unverified')
}

# Input 0.2 closed enums (implementation enums, not section 0.3). Spec v0.2 sections 3.1-3.5.
# The first value of each list is NOT a default; missing / invalid values map to $script:IntegrityWorst.
$script:IntegrityEnum = [ordered]@{
    external_hash            = @('match', 'mismatch', 'not_provided', 'invalid', 'not_verifiable')   # not_verifiable: G1-1 (errata CR-A-14)
    root_hash_status         = @('verified_external', 'consistent_internal_only', 'unavailable', 'mismatch')
    summary_status           = @('ok', 'missing', 'parse_error')
    index_syntax             = @('valid', 'invalid', 'absent', 'not_checked')
    index_content            = @('verified', 'partial', 'mismatch', 'not_checked')
    manifest_status          = @('ok', 'limit', 'missing', 'parse_error', 'integrity_error')
    issues_status            = @('ok', 'missing', 'parse_error', 'integrity_error')
    collector_version_status = @('known', 'unsupported_version', 'missing')
    runtime_status           = @('ok', 'missing', 'parse_error')
    phase_status             = @('completed', 'not_completed', 'absent')
    option_not_run           = @('other_profiles', 'advanced_metadata')
    evidence_integrity       = @('verified', 'case_only', 'unverified')
}
# Value used when a field is missing / mistyped / outside its enum (fail closed, never 'mismatch').
$script:IntegrityWorst = @{ external_hash = 'invalid'; root_hash_status = 'unavailable'; summary_status = 'parse_error'; index_syntax = 'not_checked'
    index_content = 'not_checked'; manifest_status = 'parse_error'; issues_status = 'parse_error'; collector_version_status = 'missing'; runtime_status = 'parse_error'; phase_status = 'absent' }
# Collector rc1 / rc2 phases (Start-Phase order). All ten always run; options are handled inside a phase (U-3).
$script:CollectorPhases = @('capture_live', 'profile_index', 'registry', 'launcher_logs', 'profile_priority', 'event_logs', 'persistence_metadata', 'other_profiles', 'bulk', 'advanced')

# Section 4.3a-4 primary user-profile sources. tinyget is deliberately NOT here (4.3a-3, T37/T55).
$script:CoreSourceKeys = @('code_cache', 'local_storage', 'transport_security', 'temp', 'hkcu_com', 'known_dll_path')

$script:StatusRank = @{ unknown = 0; none_observed = 1; suspected = 2; probable = 3; observed = 4 }
$script:GradeRank  = @{ E1 = 1; E2 = 2; E3 = 3; E4 = 4 }
# Max proposition_status a grade can carry (E1/E2 -> suspected, E3 -> probable, E4 -> observed).
$script:GradeStatusCap = @{ E1 = 'suspected'; E2 = 'suspected'; E3 = 'probable'; E4 = 'observed' }

# Section 4.3b row 5 (+ Y-01 c2_contact/cleanup, + errata E-02 payload_download).
$script:SuspiciousPropositions = @('payload_download', 'agent_stage_reached', 'agent_execution', 'persistence_install', 'persistence_load', 'collection', 'c2_contact', 'upload_observed', 'exfiltration_content', 'cleanup')
# Section 4.3a-5 literal list (kept for the Y-01 reproduction test only).
$script:Section43aCondition5Literal = @('agent_stage_reached', 'agent_execution', 'collection', 'persistence_install', 'upload_observed', 'exfiltration_content')

$script:SourceIdPattern  = '^(SID_ALIAS|SRC)_[0-9]{2,3}$'
$script:CheckIdPattern   = '^P[1-5]-[0-9]{2}$'
$script:CodePattern      = '^[A-Z0-9_]{3,64}$'
$script:UtcPattern       = '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,7})?Z$'

# ---------------------------------------------------------------- fixed user-facing text (Y-02)
# Order of each catalog = output order. No text asserts infection, safety or confirmed exfiltration
# except X4, whose wording follows section 4.3.
$script:MessageCatalog = [ordered]@{
    MSG_X4                     = '確認できた範囲で、信頼できる記録により情報流出が立証されました。送信先と取得された情報の種類は個別の記録で確認してください。'
    MSG_X3                     = '収集の固有痕跡と、送信先・送信動作を特定できる通信記録が相関しています。外部送信が強く疑われますが、送信内容は未確認です。'
    MSG_X2                     = 'ローカルでの情報収集処理を示す有力な痕跡があります。外部送信は未確認です。'
    MSG_X1_AGENT_STARTED       = '感染エージェントの起動を示す痕跡があります。情報の収集・外部送信は未確認です。'
    MSG_X1_AGENT_INITIALIZATION = '感染エージェントの初期化を示す痕跡があります。完全な起動、情報の収集・外部送信は未確認です。'
    MSG_X1_STAGE2              = '攻撃第2段階の状態保存を示す有力な痕跡があります。Luaの実行や完全な起動は確認されていません。情報の収集・外部送信も未確認です。'
    MSG_X1_PERSISTENCE_LOAD    = '攻撃に固有のDLLが読み込まれたことを示す信頼できる記録があります。Luaの実行や感染エージェントの完全な起動は確認されていません。情報の収集・外部送信も未確認です。'
    MSG_X1_PERSISTENCE         = '不正な永続化の有力な痕跡があります。RATの実行は確認されていません。情報の収集・外部送信も未確認です。'
    MSG_XU_SUSPICIOUS          = '疑わしい痕跡があります。追加の検証が必要です。'
    MSG_XU_COVERAGE            = '有効な所見はありません。ただし調査範囲が不足しているため、判定できません。'
    MSG_X0_PHASE1_CONTACT      = '接触痕跡があります。第2段階以降の固有痕跡は、調査できた範囲では見つかりませんでした。'
    MSG_X0_LOW_SPECIFICITY     = '特異性の低い所見のみがあります。第2段階以降の固有痕跡は、調査できた範囲では見つかりませんでした。'
    MSG_X0_NO_KNOWN_IOC        = '調査済み範囲で既知IOC未検出。'
}

$script:NoteCatalog = [ordered]@{
    NOTE_PHASE1_CONTACT_OBSERVED     = 'ランチャーが攻撃に関係する配信元に接触した痕跡（第1段階）があります。'
    NOTE_EXFILTRATION_NOT_CONFIRMED  = '外部送信・情報流出の有無は確認されていません。'
    NOTE_CONTENT_NOT_CONFIRMED       = '送信された内容は確認されていません。'
    NOTE_UPLOAD_TRACE_UNCORRELATED   = '送信に関する痕跡がありますが、収集との相関は検証できていません。外部送信の有無は確定していません。'
    NOTE_WEAK_NETWORK_TRACE          = '通信量の増加、HSTS、接続許可などの弱い通信痕跡があります。これらだけでは外部送信の証拠になりません。'
    NOTE_LUA_EXECUTION_NOT_CONFIRMED = 'Luaペイロードの実行・感染エージェントの完全な起動は確認されていません。'
    NOTE_FULL_START_NOT_CONFIRMED    = '感染エージェントの完全な起動は確認されていません。'
    NOTE_CREDENTIALS_MAY_BE_EXPOSED  = '認証情報が漏洩した可能性を考慮し、アカウントを保護してください。'
    NOTE_NOT_INFECTION_CONFIRMATION  = 'この結果は感染を確定するものではありません。'
    NOTE_NOT_PROOF_OF_SAFETY         = 'この結果は安全の証明ではありません。'
    NOTE_INTEGRITY_NOT_VERIFIED_V01  = '旧形式（0.1）の入力のため、記録の完全性は検証されていません。この結果は、完全性を確認した入力による結果と同等ではありません。'
    NOTE_COVERAGE_WARNING            = '一部の調査対象を確認できていません。結果は確認できた範囲に限られます。'
}

$script:RecommendationCatalog = [ordered]@{
    REC_KEEP_OFFLINE                       = 'この端末をネットワークから切り離したままにしてください。'
    REC_PRESERVE_EVIDENCE                  = '修復や再インストールの前に、保全手順書に従って証拠を保全してください。'
    REC_PROTECT_ACCOUNTS_FROM_CLEAN_DEVICE = '別の安全な端末から、重要なアカウントのパスワード変更と多要素認証の確認を行ってください。'
    REC_REVOKE_SESSIONS_AND_TOKENS         = '別の安全な端末から、各サービスのログインセッションとトークンを失効させてください。'
    REC_CONSIDER_CLEAN_REINSTALL           = '証拠の保全後、クリーンなインストールメディアによるWindowsの再構築を検討してください。'
    REC_VERIFY_SUSPICIOUS_FINDING          = '検出された疑わしい痕跡について、保全済みのコピーで追加の検証を行ってください。'
    REC_CORRELATE_WEAK_NETWORK_TRACE       = '通信関連の痕跡は単独では被害を示しません。他の痕跡と突き合わせて精査してください。'
    REC_REVIEW_PHASE1_CONTACT              = '接触痕跡の時期と、ランチャーの利用状況を確認してください。'
    REC_EXTEND_COVERAGE                    = '確認できなかった調査対象（別アカウント、欠落したログなど）を確認してください。'
    REC_X0_LIMITED_MEANING                 = '既知の痕跡が見つからなかったことは安全の証明ではありません。新しい情報が公開された場合は再確認してください。'
}

$script:EngineNoteCodes = @('GRADE_CAPPED', 'STATUS_CAPPED', 'ORIGIN_UNVERIFIED_CAP', 'TIME_NOT_ASSERTED', 'TIME_DISCARDED_INVALID', 'BASELINE_NON_IOC_IGNORED', 'AGENT_EXECUTION_INFERRED_SUSPECTED', 'X3_CORRELATION_NOT_SUPPORTED', 'PERIOD_START_CLAMPED_TO_TAMPER_TIME', 'PERIOD_START_TIME_MISSING', 'INTEGRITY_UNVERIFIED_CAP')
$script:GapCodes = @('INPUT_REJECTED', 'TARGET_SCOPE_NOT_RESOLVED', 'PERIOD_START_UNKNOWN', 'PERIOD_START_TIME_UNVERIFIED', 'PRIMARY_RECORD_NOT_COVERING_PERIOD', 'CORE_SOURCE_NOT_EVALUATED', 'CORE_SOURCE_PARTIAL_NONFATAL', 'FINDING_SEARCH_NOT_EVALUATED', 'FINDING_SEARCH_PARTIAL_NONFATAL', 'FINDING_SEARCH_PARTIAL_FATAL', 'EXTERNAL_HASH_NOT_VERIFIED', 'CASE_INTEGRITY_UNVERIFIED', 'COLLECTION_INTERRUPTED', 'CASE_INTEGRITY_NOT_PROVIDED')
# A-04: the ONLY coverage_reason values for which coverage_status=partial is a non-fatal limitation
# (design 4.3a-4: "compressed LevelDB not parsed" -> coverage_warning). Everything else blocks X0.
$script:NonFatalPartialReasons = @('compressed_unparsed')
# A-05 (approved by design review): the allowlisted reason is non-fatal only where compressed
# content can occur. Findings: source_kind leveldb / http_cache. Core scope: local_storage only.
$script:NonFatalPartialFindingSourceKinds = @('leveldb', 'http_cache')
$script:NonFatalPartialCoreSources = @('local_storage')
$script:RejectionCodes = @('INPUT_NOT_OBJECT', 'SCHEMA_VERSION_MISSING', 'SCHEMA_VERSION_UNSUPPORTED', 'FINDINGS_MISSING', 'FINDINGS_NULL', 'FINDINGS_NOT_ARRAY', 'SCOPE_MISSING', 'SCOPE_NOT_OBJECT', 'FINDING_NOT_OBJECT', 'UNKNOWN_FINDING_CODE', 'CHECK_ID_MISMATCH', 'PROPOSITION_MISMATCH', 'ENUM_INVALID', 'PARTIAL_WITHOUT_REASON', 'STATUS_INCONSISTENT', 'DETAIL_NOT_ALLOWED', 'SOURCE_KIND_MISMATCH', 'SOURCE_ID_INVALID', 'IMPLIED_BY_INVALID', 'SCOPE_FIELD_INVALID', 'DELETION_ATTRIBUTION_INVALID', 'CASE_INTEGRITY_FIELD_INVALID', 'CASE_INTEGRITY_INCONSISTENT', 'CASE_INTEGRITY_MISMATCH')

# ================================================================= helpers
function Get-AField {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    # ", $value" keeps arrays (incl. empty / single-element) from being unrolled by the pipeline.
    # Field names are matched CASE-SENSITIVELY (adversarial review ADV-01): hashtables and
    # PSCustomObject property lookups are case-insensitive by default, which would accept
    # "Findings" / "FINDING_CODE" although enum values are already case-sensitive. A case-variant
    # key is treated as absent (fail closed).
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name) -and ($Object.Keys -ccontains $Name)) { return , $Object[$Name] }
        return $null
    }
    if ($Object -is [System.Management.Automation.PSCustomObject]) {
        $p = $Object.PSObject.Properties[$Name]
        if (($null -ne $p) -and ($p.Name -ceq $Name)) { return , $p.Value }
    }
    return $null
}

function Test-AHasField {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $false }
    if ($Object -is [System.Collections.IDictionary]) { return ($Object.Contains($Name) -and ($Object.Keys -ccontains $Name)) }
    if ($Object -is [System.Management.Automation.PSCustomObject]) {
        $p = $Object.PSObject.Properties[$Name]
        return (($null -ne $p) -and ($p.Name -ceq $Name))
    }
    return $false
}

function Test-AIsObject {
    param($Value)
    return (($Value -is [System.Collections.IDictionary]) -or ($Value -is [System.Management.Automation.PSCustomObject]))
}

# Returns @{ Ok = bool; Items = object[] } so that arrays are never unrolled by the pipeline.
function Get-AList {
    param($Object, [string]$Name)
    $v = Get-AField $Object $Name
    if ($null -eq $v) { return @{ Ok = $true; Items = @() } }
    if (($v -is [string]) -or (Test-AIsObject $v)) { return @{ Ok = $false; Items = @() } }
    if ($v -is [System.Collections.IEnumerable]) {
        $l = New-Object 'System.Collections.Generic.List[object]'
        foreach ($i in $v) { $l.Add($i) }
        return @{ Ok = $true; Items = $l.ToArray() }
    }
    return @{ Ok = $false; Items = @() }
}

function Test-AEnum {
    param([string]$Name, $Value)
    if (-not ($Value -is [string])) { return $false }
    return ($script:Enum[$Name] -ccontains $Value)
}

function Test-AMatch {
    param($Value, [string]$Pattern)
    if (-not ($Value -is [string])) { return $false }
    return ($Value -cmatch $Pattern)
}

function New-AOrdinalSet {
    return , (New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal))
}

function ConvertTo-ASortedArray {
    param($Items)
    $l = New-Object 'System.Collections.Generic.List[string]'
    foreach ($i in $Items) { $l.Add([string]$i) }
    $a = $l.ToArray()
    [System.Array]::Sort($a, [System.StringComparer]::Ordinal)
    return , $a
}

# Sort a list of enum values by their position in the closed enum.
function ConvertTo-AEnumOrderedArray {
    param([string]$Name, $Items)
    $set = New-AOrdinalSet
    foreach ($i in $Items) { [void]$set.Add([string]$i) }
    $l = New-Object 'System.Collections.Generic.List[string]'
    foreach ($e in $script:Enum[$Name]) { if ($set.Contains($e)) { $l.Add($e) } }
    return , $l.ToArray()
}

function Get-AMaxStatus {
    param([string]$A, [string]$B)
    if ($script:StatusRank[$B] -gt $script:StatusRank[$A]) { return $B }
    return $A
}

function Get-AMinStatus {
    param([string]$A, [string]$B)
    if ($script:StatusRank[$B] -lt $script:StatusRank[$A]) { return $B }
    return $A
}

function ConvertTo-AUtc {
    # Returns [DateTimeOffset] or $null. Accepts strict ISO-8601 UTC ("...Z") strings,
    # or a UTC [DateTime] (PowerShell 7 ConvertFrom-Json converts ISO strings).
    param($Value)
    if ($Value -is [DateTime]) {
        if ($Value.Kind -ne [DateTimeKind]::Utc) { return $null }
        return (New-Object DateTimeOffset ($Value))
    }
    if (-not (Test-AMatch $Value $script:UtcPattern)) { return $null }
    $dto = [DateTimeOffset]::MinValue
    $ok = [DateTimeOffset]::TryParse($Value, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$dto)
    if (-not $ok) { return $null }
    return $dto.ToUniversalTime()
}

function Format-AUtc {
    param([DateTimeOffset]$Value)
    return $Value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
}

# ================================================================= ledger
function ConvertTo-ALedgerIndex {
    param($Ledger)
    $errors = New-Object 'System.Collections.Generic.List[string]'
    $index = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::Ordinal)
    $checkIds = New-AOrdinalSet
    $version = Get-AField $Ledger 'ledger_version'
    if (-not (Test-AMatch $version '^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9]+)?$')) { $errors.Add('LEDGER_VERSION_INVALID'); $version = $null }

    $entries = Get-AList $Ledger 'entries'
    if ((-not $entries.Ok) -or ($entries.Items.Count -eq 0)) { $errors.Add('LEDGER_NO_ENTRIES') }

    foreach ($e in $entries.Items) {
        $code = Get-AField $e 'finding_code'
        if (-not (Test-AMatch $code $script:CodePattern)) { $errors.Add('LEDGER_FINDING_CODE_INVALID'); continue }
        if ($index.ContainsKey($code)) { $errors.Add("LEDGER_DUPLICATE_CODE:$code"); continue }
        $bad = New-Object 'System.Collections.Generic.List[string]'

        $check = Get-AField $e 'check_id'
        if (-not (Test-AMatch $check $script:CheckIdPattern)) { $bad.Add('check_id') }
        $prop = Get-AField $e 'proposition'
        if (-not (Test-AEnum 'proposition' $prop)) { $bad.Add('proposition') }
        $grade = Get-AField $e 'max_grade'
        if (-not (Test-AEnum 'evidence_grade' $grade)) { $bad.Add('max_grade') }
        $mstat = Get-AField $e 'max_status'
        if (-not (($mstat -is [string]) -and (@('suspected', 'probable', 'observed') -ccontains $mstat))) { $bad.Add('max_status') }
        $attack = Get-AField $e 'attack_specific'
        if (-not ($attack -is [bool])) { $bad.Add('attack_specific') }
        foreach ($k in @('indicator_kind', 'protective_tier', 'analysis_scope', 'provenance_source_kind', 'validation_status')) {
            $v = Get-AField $e $k
            if (-not (($v -is [string]) -and ($script:LedgerEnum[$k] -ccontains $v))) { $bad.Add($k) }
        }
        $kinds = Get-AList $e 'source_kinds'
        if ((-not $kinds.Ok) -or ($kinds.Items.Count -eq 0)) { $bad.Add('source_kinds') }
        foreach ($k in $kinds.Items) { if (-not (Test-AEnum 'source_kind' $k)) { $bad.Add('source_kinds') } }
        $execD = Get-AList $e 'allowed_execution_details'
        $persD = Get-AList $e 'allowed_persistence_details'
        if ((-not $execD.Ok) -or (-not ($execD.Items -ccontains 'unknown'))) { $bad.Add('allowed_execution_details') }
        if ((-not $persD.Ok) -or (-not ($persD.Items -ccontains 'unknown'))) { $bad.Add('allowed_persistence_details') }
        foreach ($d in $execD.Items) { if (-not (Test-AEnum 'execution_detail' $d)) { $bad.Add('allowed_execution_details') } }
        foreach ($d in $persD.Items) { if (-not (Test-AEnum 'persistence_detail' $d)) { $bad.Add('allowed_persistence_details') } }

        if ($bad.Count -gt 0) {
            foreach ($b in (ConvertTo-ASortedArray $bad)) { $errors.Add("LEDGER_FIELD_INVALID:${code}:$b") }
            continue
        }
        # Cross-field invariants.
        if ($script:StatusRank[$mstat] -gt $script:StatusRank[$script:GradeStatusCap[$grade]]) { $errors.Add("LEDGER_STATUS_EXCEEDS_GRADE:$code") }
        $kind = Get-AField $e 'indicator_kind'
        $tier = Get-AField $e 'protective_tier'
        if (($kind -ceq 'baseline_non_ioc') -and $attack) { $errors.Add("LEDGER_BASELINE_ATTACK_SPECIFIC:$code") }
        if ((-not $attack) -and ($tier -cne 'none')) { $errors.Add("LEDGER_TIER_WITHOUT_ATTACK_SPECIFIC:$code") }
        # A non-attack-specific code must not be able to drive any X level (cap E1); cleanup is exempt
        # because cleanup only counts for row 5 when attack_specific (Y-01).
        if ((-not $attack) -and ($prop -cne 'cleanup') -and ($grade -cne 'E1')) { $errors.Add("LEDGER_NONSPECIFIC_ABOVE_E1:$code") }

        $index[$code] = @{
            finding_code      = $code
            check_id          = $check
            proposition       = $prop
            max_grade         = $grade
            max_status        = $mstat
            attack_specific   = [bool]$attack
            baseline          = ($kind -ceq 'baseline_non_ioc')
            protective_tier   = $tier
            source_kinds      = $kinds.Items
            execution_details = $execD.Items
            persistence_details = $persD.Items
        }
        [void]$checkIds.Add($check)
    }
    return @{ Index = $index; CheckIds = $checkIds; Errors = $errors; Version = $version }
}

# ================================================================= finding validation
function Resolve-AFinding {
    # -Integrity: $null for input 0.1 (no evidence_integrity, no integrity cap: U-2), else the result of
    # Resolve-AIntegrity (input 0.2).
    param($Raw, $Ledger, $Integrity)
    if (-not (Test-AIsObject $Raw)) { return @{ Ok = $false; Code = 'FINDING_NOT_OBJECT' } }

    $code = Get-AField $Raw 'finding_code'
    if (-not ((Test-AMatch $code $script:CodePattern) -and $Ledger.Index.ContainsKey($code))) { return @{ Ok = $false; Code = 'UNKNOWN_FINDING_CODE' } }
    $entry = $Ledger.Index[$code]

    $check = Get-AField $Raw 'check_id'
    if (-not (($check -is [string]) -and ($check -ceq $entry.check_id))) { return @{ Ok = $false; Code = 'CHECK_ID_MISMATCH' } }
    $prop = Get-AField $Raw 'proposition'
    if (-not (Test-AEnum 'proposition' $prop)) { return @{ Ok = $false; Code = 'ENUM_INVALID' } }
    if ($prop -cne $entry.proposition) { return @{ Ok = $false; Code = 'PROPOSITION_MISMATCH' } }

    $fs = Get-AField $Raw 'finding_status'
    $cs = Get-AField $Raw 'coverage_status'
    $ps = Get-AField $Raw 'proposition_status'
    $sk = Get-AField $Raw 'source_kind'
    if (-not ((Test-AEnum 'finding_status' $fs) -and (Test-AEnum 'coverage_status' $cs) -and (Test-AEnum 'proposition_status' $ps) -and (Test-AEnum 'source_kind' $sk))) {
        return @{ Ok = $false; Code = 'ENUM_INVALID' }
    }
    # Optional fields default to their weakest value.
    $cr = 'none'; if (Test-AHasField $Raw 'coverage_reason') { $cr = Get-AField $Raw 'coverage_reason' }
    $cw = 'unknown'; if (Test-AHasField $Raw 'coverage_window') { $cw = Get-AField $Raw 'coverage_window' }
    $ed = 'unknown'; if (Test-AHasField $Raw 'execution_detail') { $ed = Get-AField $Raw 'execution_detail' }
    $pd = 'unknown'; if (Test-AHasField $Raw 'persistence_detail') { $pd = Get-AField $Raw 'persistence_detail' }
    $tb = 'unavailable'; if (Test-AHasField $Raw 'time_basis') { $tb = Get-AField $Raw 'time_basis' }
    if (-not ((Test-AEnum 'coverage_reason' $cr) -and (Test-AEnum 'coverage_window' $cw) -and (Test-AEnum 'execution_detail' $ed) -and (Test-AEnum 'persistence_detail' $pd) -and (Test-AEnum 'time_basis' $tb))) {
        return @{ Ok = $false; Code = 'ENUM_INVALID' }
    }
    $grade = Get-AField $Raw 'evidence_grade'
    if (($null -ne $grade) -and (-not (Test-AEnum 'evidence_grade' $grade))) { return @{ Ok = $false; Code = 'ENUM_INVALID' } }
    if (($cs -ceq 'partial') -and ($cr -ceq 'none')) { return @{ Ok = $false; Code = 'PARTIAL_WITHOUT_REASON' } }
    # P2B-R02 (CR-A-15): 'complete' means the search finished without limitation, so any coverage_reason other than
    # 'none' contradicts it, whatever finding_status is. A limited search must be reported as 'partial'.
    if (($cs -ceq 'complete') -and ($cr -cne 'none')) { return @{ Ok = $false; Code = 'STATUS_INCONSISTENT' } }

    $consistent = $false
    switch -CaseSensitive ($fs) {
        'detected'      { $consistent = (($null -ne $grade) -and (@('suspected', 'probable', 'observed') -ccontains $ps)) }
        'not_detected'  { $consistent = (($null -eq $grade) -and (@('none_observed', 'unknown') -ccontains $ps)) }
        'indeterminate' { $consistent = (($null -eq $grade) -and ($ps -ceq 'unknown')) }
    }
    if (-not $consistent) { return @{ Ok = $false; Code = 'STATUS_INCONSISTENT' } }
    if (-not (($entry.execution_details -ccontains $ed) -and ($entry.persistence_details -ccontains $pd))) { return @{ Ok = $false; Code = 'DETAIL_NOT_ALLOWED' } }
    if (-not ($entry.source_kinds -ccontains $sk)) { return @{ Ok = $false; Code = 'SOURCE_KIND_MISMATCH' } }

    $sid = Get-AField $Raw 'source_id'
    if (($null -ne $sid) -and (-not (Test-AMatch $sid $script:SourceIdPattern))) { return @{ Ok = $false; Code = 'SOURCE_ID_INVALID' } }

    $impl = Get-AList $Raw 'implied_by'
    if (-not $impl.Ok) { return @{ Ok = $false; Code = 'IMPLIED_BY_INVALID' } }
    foreach ($i in $impl.Items) {
        if (-not ((Test-AMatch $i $script:CheckIdPattern) -and $Ledger.CheckIds.Contains($i))) { return @{ Ok = $false; Code = 'IMPLIED_BY_INVALID' } }
    }

    $notes = New-Object 'System.Collections.Generic.List[string]'
    # Input 0.2 (spec 3.5): evidence_integrity. Missing / invalid -> unverified. verified / case_only claim
    # that the whole case is intact; if the case-level data says otherwise the claim is contradictory:
    # it is treated as unverified and recorded (CASE_INTEGRITY_INCONSISTENT, spec 6.2).
    $ei = $null; $eiContradiction = $false
    if ($null -ne $Integrity) {
        $ei = 'unverified'
        $rawEi = Get-AField $Raw 'evidence_integrity'
        if (($rawEi -is [string]) -and ($script:IntegrityEnum['evidence_integrity'] -ccontains $rawEi)) { $ei = $rawEi }
        if ((@('verified', 'case_only') -ccontains $ei) -and (-not $Integrity.CaseOk)) { $ei = 'unverified'; $eiContradiction = $true }
    }
    # Time: a year-uncertain timestamp is never asserted (section 0.3 observed_time_utc, Y-04, T63).
    $timeText = $null
    $rawTime = Get-AField $Raw 'observed_time_utc'
    if ($null -ne $rawTime) {
        $t = ConvertTo-AUtc $rawTime
        if ($null -eq $t) { $notes.Add('TIME_DISCARDED_INVALID') }
        elseif (@('unavailable', 'inferred_year_local') -ccontains $tb) { $notes.Add('TIME_NOT_ASSERTED') }
        else { $timeText = Format-AUtc $t }
    }

    # Evidence caps: ledger maximum, origin_unverified -> E2 (Y-03), integrity not verified -> E2 (input 0.2,
    # spec 5.1), grade -> status cap. Each cap that lowers the input grade leaves its own note.
    $effGrade = $grade
    $effStatus = $ps
    if ($fs -ceq 'detected') {
        $capGrade = $entry.max_grade
        if (($cr -ceq 'origin_unverified') -and ($script:GradeRank[$capGrade] -gt 2)) {
            $capGrade = 'E2'
            if ($script:GradeRank[$grade] -gt 2) { $notes.Add('ORIGIN_UNVERIFIED_CAP') }
        }
        if (($null -ne $Integrity) -and ($ei -cne 'verified') -and ($script:GradeRank[$entry.max_grade] -gt 2)) {
            $capGrade = 'E2'
            if ($script:GradeRank[$grade] -gt 2) { $notes.Add('INTEGRITY_UNVERIFIED_CAP') }
        }
        if ($script:GradeRank[$grade] -gt $script:GradeRank[$capGrade]) { $effGrade = $capGrade; $notes.Add('GRADE_CAPPED') }
        $capStatus = Get-AMinStatus $entry.max_status $script:GradeStatusCap[$effGrade]
        $s2 = Get-AMinStatus $ps $capStatus
        if ($s2 -cne $ps) { $effStatus = $s2; $notes.Add('STATUS_CAPPED') }
    }

    $f = [ordered]@{
        check_id           = $entry.check_id
        proposition        = $entry.proposition
        finding_status     = $fs
        coverage_status    = $cs
        coverage_reason    = $cr
        coverage_window    = $cw
        evidence_grade     = $effGrade
        proposition_status = $effStatus
        input_evidence_grade     = $grade
        input_proposition_status = $ps
        evidence_integrity = $ei
        execution_detail   = $ed
        persistence_detail = $pd
        implied_by         = (ConvertTo-ASortedArray $impl.Items)
        source_kind        = $sk
        source_id          = $sid
        finding_code       = $entry.finding_code
        observed_time_utc  = $timeText
        time_basis         = $tb
    }
    return @{ Ok = $true; Finding = $f; Entry = $entry; Notes = $notes; IntegrityContradiction = $eiContradiction }
}

function Get-AFindingSortKey {
    param($F)
    $pi = [Array]::IndexOf($script:Enum['proposition'], $F.proposition)
    $parts = @(
        $pi.ToString('00'), $F.check_id, $F.finding_code, [string]$F.source_id, $F.finding_status,
        [string]$F.evidence_grade, $F.proposition_status, $F.coverage_status, $F.coverage_reason, $F.coverage_window,
        $F.execution_detail, $F.persistence_detail, ($F.implied_by -join ','), $F.source_kind, [string]$F.observed_time_utc, $F.time_basis
    )
    return ($parts -join '|')
}

# ================================================================= scope (section 4.3a)
function Read-AScopeEnum {
    param($Obj, [string]$Field, [string]$EnumName, [string]$Default, $Rejections)
    if (-not (Test-AHasField $Obj $Field)) { return $Default }
    $v = Get-AField $Obj $Field
    if (Test-AEnum $EnumName $v) { return $v }
    $Rejections.Add('SCOPE_FIELD_INVALID')
    return $Default
}

function Test-ARecordCovers {
    # A time-bounded record covers the evaluation period only if it is complete, its window is
    # 'covered', and its confirmed coverage starts at or before the evaluation start (4.3a-3).
    param($Rec, [DateTimeOffset]$Start, $Rejections)
    if (-not (Test-AIsObject $Rec)) { return @{ Covers = $false; Status = 'not_collected'; Reason = 'none'; Window = 'unknown' } }
    $s = Read-AScopeEnum $Rec 'coverage_status' 'coverage_status' 'not_collected' $Rejections
    $r = Read-AScopeEnum $Rec 'coverage_reason' 'coverage_reason' 'none' $Rejections
    $w = Read-AScopeEnum $Rec 'coverage_window' 'coverage_window' 'unknown' $Rejections
    # P2B-R02 (CR-A-15): complete + a reason other than 'none' is contradictory: reject it and never let it cover.
    $contradictory = (($s -ceq 'complete') -and ($r -cne 'none'))
    if ($contradictory) { $Rejections.Add('SCOPE_FIELD_INVALID') }
    $from = ConvertTo-AUtc (Get-AField $Rec 'covered_from_utc')
    $covers = (($s -ceq 'complete') -and (-not $contradictory) -and ($w -ceq 'covered') -and ($null -ne $from) -and ($from -le $Start))
    return @{ Covers = $covers; Status = $s; Reason = $r; Window = $w }
}

function New-AGap {
    param([string]$Code, [string]$Source, $Status, $Reason, $Window, [bool]$Fatal)
    return [ordered]@{ gap_code = $Code; source = $Source; coverage_status = $Status; coverage_reason = $Reason; coverage_window = $Window; fatal = $Fatal }
}

function Resolve-AScope {
    param($Scope, $Rejections, $EngineNotes)
    $gaps = New-Object 'System.Collections.Generic.List[object]'
    $tss = Read-AScopeEnum $Scope 'target_scope_status' 'target_scope_status' 'unresolved' $Rejections
    if ($tss -cne 'resolved') { $gaps.Add((New-AGap 'TARGET_SCOPE_NOT_RESOLVED' 'target_scope' $null $null $null $true)) }

    # Evaluation start = max(tamper time, verified first use); only verified_* may narrow it (4.3a-2, Y-04).
    $basis = Read-AScopeEnum $Scope 'period_start_basis' 'period_start_basis' 'unknown' $Rejections
    $tamper = ConvertTo-AUtc $script:TamperTimeUtc
    $start = $tamper
    if ($basis -ceq 'unknown') {
        $gaps.Add((New-AGap 'PERIOD_START_UNKNOWN' 'period_start' $null $null $null $true))
    }
    elseif (@('verified_install', 'verified_first_launch') -ccontains $basis) {
        # A-03: a verified_* basis without a usable verified UTC time cannot establish the evaluation
        # start (4.3a-2). Never guess: keep the outer bound and block X0 (fatal gap).
        $fu = ConvertTo-AUtc (Get-AField $Scope 'verified_first_use_utc')
        if ($null -eq $fu) {
            $EngineNotes.Add(@('PERIOD_START_TIME_MISSING', $null, $null))
            $gaps.Add((New-AGap 'PERIOD_START_TIME_UNVERIFIED' 'period_start' $null $null $null $true))
        }
        elseif ($fu -gt $tamper) { $start = $fu }
        else { $EngineNotes.Add(@('PERIOD_START_CLAMPED_TO_TAMPER_TIME', $null, $null)) }
    }

    # Primary record = debug.log; an independently preserved record may supplement it. tinyget is not required.
    $primary = Test-ARecordCovers (Get-AField $Scope 'primary_log') $start $Rejections
    $supp = Test-ARecordCovers (Get-AField $Scope 'independent_supplement') $start $Rejections
    if (-not ($primary.Covers -or $supp.Covers)) {
        $gaps.Add((New-AGap 'PRIMARY_RECORD_NOT_COVERING_PERIOD' 'primary_log' $primary.Status $primary.Reason $primary.Window $true))
    }

    $core = Get-AField $Scope 'core_sources'
    foreach ($k in $script:CoreSourceKeys) {
        $src = Get-AField $core $k
        $s = 'not_collected'; $r = 'none'
        if (Test-AIsObject $src) {
            $s = Read-AScopeEnum $src 'coverage_status' 'coverage_status' 'not_collected' $Rejections
            $r = Read-AScopeEnum $src 'coverage_reason' 'coverage_reason' 'none' $Rejections
        }
        # P2B-R02 (CR-A-15): complete + a reason other than 'none' is rejected and treated as not evaluated (fatal).
        $contradictory = (($s -ceq 'complete') -and ($r -cne 'none'))
        if ($contradictory) { $Rejections.Add('SCOPE_FIELD_INVALID') }
        elseif (@('complete', 'not_applicable') -ccontains $s) { continue }
        if (($s -ceq 'partial') -and ($script:NonFatalPartialReasons -ccontains $r) -and ($script:NonFatalPartialCoreSources -ccontains $k)) {
            $gaps.Add((New-AGap 'CORE_SOURCE_PARTIAL_NONFATAL' $k $s $r $null $false))
        }
        else {
            $gaps.Add((New-AGap 'CORE_SOURCE_NOT_EVALUATED' $k $s $r $null $true))
        }
    }

    $da = @('unknown')
    if (Test-AHasField $Scope 'deletion_attribution') {
        $lst = Get-AList $Scope 'deletion_attribution'
        $valid = $lst.Ok -and ($lst.Items.Count -gt 0)
        $set = New-AOrdinalSet
        foreach ($i in $lst.Items) {
            if (-not (Test-AEnum 'deletion_attribution' $i)) { $valid = $false; break }
            if (-not $set.Add($i)) { $valid = $false; break }
        }
        if ($valid -and $set.Contains('unknown') -and ($set.Count -gt 1)) { $valid = $false }
        if ($valid) { $da = ConvertTo-AEnumOrderedArray 'deletion_attribution' $lst.Items }
        else { $Rejections.Add('DELETION_ATTRIBUTION_INVALID') }
    }

    return @{
        TargetScopeStatus   = $tss
        PeriodStartBasis    = $basis
        EvaluationStartUtc  = (Format-AUtc $start)
        Gaps                = $gaps
        DeletionAttribution = $da
    }
}

# ================================================================= input 0.2: case integrity / collection
function Read-AIntEnum {
    param($Obj, [string]$Field, [string]$EnumName, $State)
    $v = Get-AField $Obj $Field
    if (($v -is [string]) -and ($script:IntegrityEnum[$EnumName] -ccontains $v)) { return $v }
    $State.Invalid = $true
    return $script:IntegrityWorst[$EnumName]
}

function Read-AIntCount {
    # Non-negative integer (JSON number without fraction). Anything else -> -1 (worst) and invalid.
    param($Obj, [string]$Field, $State)
    $v = Get-AField $Obj $Field
    # Type names instead of type literals keep the module inside the ENG-P01 type allowlist.
    if (($null -ne $v) -and (-not ($v -is [bool])) -and (@('Int16', 'Int32', 'Int64', 'Double', 'Decimal') -ccontains $v.GetType().Name)) {
        if (($v -ge 0) -and (($v % 1) -eq 0)) { return $v }
    }
    $State.Invalid = $true
    return -1
}

function Read-AIntBool {
    param($Obj, [string]$Field, $State)
    $v = Get-AField $Obj $Field
    if ($v -is [bool]) { return $v }
    $State.Invalid = $true
    return $null
}

function Get-AKeys {
    param($Obj)
    $l = New-Object 'System.Collections.Generic.List[string]'
    if ($Obj -is [System.Collections.IDictionary]) { foreach ($k in $Obj.Keys) { $l.Add([string]$k) } }
    elseif ($Obj -is [System.Management.Automation.PSCustomObject]) { foreach ($p in $Obj.PSObject.Properties) { $l.Add($p.Name) } }
    return , $l.ToArray()
}

function Resolve-AIntegrity {
    <#
      Input 0.2 (spec v0.2 sections 3-4, 6). Pure. Returns
        Gaps      : fatal gaps (X0 preconditions not met)
        Codes     : scope-level rejection codes (FIELD_INVALID / INCONSISTENT / MISMATCH)
        CaseOk    : case-level integrity holds (spec 3.5; external hashes not required) - basis for evidence_integrity
        Mismatch  : a root / external hash mismatch -> the whole input is uninterpretable (spec 6.3)
      The Parser verifies; this function only turns its declared results into X0 preconditions. verified_by is
      audit metadata and is never read here (spec 2).
    #>
    param($Scope)
    $gaps = New-Object 'System.Collections.Generic.List[object]'
    $codes = New-Object 'System.Collections.Generic.List[string]'
    $st = @{ Invalid = $false; Inconsistent = $false }
    $ci = Get-AField $Scope 'case_integrity'
    $co = Get-AField $Scope 'collection'
    $caseOk = $false; $mismatch = $false; $notProvided = $false

    # ---- case_integrity (spec 3.1)
    if (-not (Test-AHasField $Scope 'case_integrity')) { $notProvided = $true }
    elseif (-not (Test-AIsObject $ci)) { $st.Invalid = $true; $gaps.Add((New-AGap 'CASE_INTEGRITY_UNVERIFIED' 'case_integrity' $null $null $null $true)) }
    else {
        $extIdx = Read-AIntEnum $ci 'external_case_index_hash' 'external_hash' $st
        $extSum = Read-AIntEnum $ci 'external_summary_hash' 'external_hash' $st
        $root = Read-AIntEnum $ci 'root_hash_status' 'root_hash_status' $st
        $sum = Read-AIntEnum $ci 'summary_status' 'summary_status' $st
        $isyn = Read-AIntEnum $ci 'index_syntax' 'index_syntax' $st
        $icon = Read-AIntEnum $ci 'index_content' 'index_content' $st
        $copy = Read-AIntCount $ci 'copy_hash_failures' $st
        $man = Read-AIntEnum $ci 'manifest_status' 'manifest_status' $st
        $iss = Read-AIntEnum $ci 'issues_status' 'issues_status' $st
        $issCnt = Read-AIntBool $ci 'issues_count_consistent' $st
        $recInv = Read-AIntCount $ci 'issue_records_invalid' $st
        $codeUnk = Read-AIntCount $ci 'issue_codes_unrecognized' $st
        $ver = Read-AIntEnum $ci 'collector_version_status' 'collector_version_status' $st
        $mismatch = (($root -ceq 'mismatch') -or ($extIdx -ceq 'mismatch') -or ($extSum -ceq 'mismatch'))
        $caseOk = ((@('verified_external', 'consistent_internal_only') -ccontains $root) -and ($sum -ceq 'ok') -and ($isyn -ceq 'valid') -and ($icon -ceq 'verified') -and
            ($copy -eq 0) -and ($man -ceq 'ok') -and ($iss -ceq 'ok') -and ($issCnt -eq $true) -and ($recInv -eq 0) -and ($codeUnk -eq 0) -and ($ver -ceq 'known'))
        # verified_external means the external case index hash matched (spec 3.1); either without the other is contradictory.
        # A self-contradictory hash verification is not an intact case: no finding keeps 'verified' (A02-R01, spec 6.2).
        if (($root -ceq 'verified_external') -ne ($extIdx -ceq 'match')) { $st.Inconsistent = $true; $caseOk = $false }
        if (-not (($extIdx -ceq 'match') -and ($extSum -ceq 'match'))) { $gaps.Add((New-AGap 'EXTERNAL_HASH_NOT_VERIFIED' 'case_integrity' $null $null $null $true)) }
        if ((-not $caseOk) -or ($root -cne 'verified_external') -or $mismatch) { $gaps.Add((New-AGap 'CASE_INTEGRITY_UNVERIFIED' 'case_integrity' $null $null $null $true)) }
    }

    # ---- collection (spec 3.2-3.3)
    if (-not (Test-AHasField $Scope 'collection')) { $notProvided = $true }
    elseif (-not (Test-AIsObject $co)) { $st.Invalid = $true; $gaps.Add((New-AGap 'COLLECTION_INTERRUPTED' 'collection' $null $null $null $true)) }
    else {
        $ab = Read-AIntBool $co 'aborted' $st
        $rt = Read-AIntEnum $co 'runtime_status' 'runtime_status' $st
        $ph = Get-AField $co 'phases'
        $allDone = $true; $anyDone = $false
        if (-not (Test-AIsObject $ph)) { $st.Invalid = $true; $allDone = $false }
        else {
            foreach ($k in (Get-AKeys $ph)) { if (-not ($script:CollectorPhases -ccontains $k)) { $st.Invalid = $true } }
            foreach ($n in $script:CollectorPhases) {
                $v = Read-AIntEnum $ph $n 'phase_status' $st
                if ($v -ceq 'completed') { $anyDone = $true } else { $allDone = $false }
            }
        }
        # Optional, display / audit only: options not run (not an interruption) and budget_reached.
        if (Test-AHasField $co 'options_not_run') {
            $opt = Get-AList $co 'options_not_run'
            $seen = New-AOrdinalSet
            if (-not $opt.Ok) { $st.Invalid = $true }
            foreach ($o in $opt.Items) { if (-not (($o -is [string]) -and ($script:IntegrityEnum['option_not_run'] -ccontains $o) -and $seen.Add($o))) { $st.Invalid = $true } }
        }
        if (Test-AHasField $co 'budget_reached') {
            $br = Get-AField $co 'budget_reached'
            if (-not (($null -eq $br) -or ($br -is [bool]))) { $st.Invalid = $true }
        }
        $interrupted = ($ab -ne $false) -or ($rt -cne 'ok') -or (-not $allDone)
        if (($ab -is [bool]) -and (-not $ab) -and (-not $allDone)) { $st.Inconsistent = $true }   # "finished" but a phase is not
        if (($rt -cne 'ok') -and $anyDone) { $st.Inconsistent = $true }                          # phases without a readable runtime record
        if ($interrupted) { $gaps.Add((New-AGap 'COLLECTION_INTERRUPTED' 'collection' $null $null $null $true)) }
    }

    if ($notProvided) { $gaps.Add((New-AGap 'CASE_INTEGRITY_NOT_PROVIDED' 'case_integrity' $null $null $null $true)) }
    if ($st.Invalid) { $codes.Add('CASE_INTEGRITY_FIELD_INVALID') }
    if ($st.Inconsistent) {
        $codes.Add('CASE_INTEGRITY_INCONSISTENT')
        $has = $false; foreach ($g in $gaps) { if ($g.gap_code -ceq 'CASE_INTEGRITY_UNVERIFIED') { $has = $true } }
        if (-not $has) { $gaps.Add((New-AGap 'CASE_INTEGRITY_UNVERIFIED' 'case_integrity' $null $null $null $true)) }
    }
    if ($mismatch) { $codes.Add('CASE_INTEGRITY_MISMATCH') }
    return @{ Gaps = $gaps; Codes = $codes; CaseOk = [bool]$caseOk; Mismatch = [bool]$mismatch }
}

# ================================================================= public API
function Get-NikkeAssessEnum {
    <# Returns a copy of the closed section 0.3 enums used by the engine. #>
    $o = [ordered]@{}
    foreach ($k in $script:Enum.Keys) { $o[$k] = @($script:Enum[$k]) }
    return $o
}

function Get-NikkeAssessCatalog {
    <# Returns fixed codes/texts that may appear in the output (used by the allowlist test). #>
    return [ordered]@{
        engine_version        = $script:EngineVersion
        input_schema_version  = $script:InputSchemaVersion
        output_schema_version = $script:OutputSchemaVersion
        tamper_time_utc       = $script:TamperTimeUtc
        core_source_keys      = @($script:CoreSourceKeys)
        messages              = $script:MessageCatalog
        notes                 = $script:NoteCatalog
        recommendations       = $script:RecommendationCatalog
        engine_note_codes     = @($script:EngineNoteCodes)
        gap_codes             = @($script:GapCodes)
        non_fatal_partial_reasons = @($script:NonFatalPartialReasons)
        non_fatal_partial_finding_source_kinds = @($script:NonFatalPartialFindingSourceKinds)
        non_fatal_partial_core_sources = @($script:NonFatalPartialCoreSources)
        rejection_codes       = @($script:RejectionCodes)
        gap_sources           = @(@('target_scope', 'period_start', 'primary_log', 'finding_search', 'input', 'case_integrity', 'collection') + $script:CoreSourceKeys)
        section43a_condition5_literal = @($script:Section43aCondition5Literal)
        input_schema_versions = @($script:InputSchemaVersionV01, $script:InputSchemaVersion)
        integrity_enums       = $script:IntegrityEnum
        collector_phases      = @($script:CollectorPhases)
        suspicious_propositions       = @($script:SuspiciousPropositions)
    }
}

function Test-NikkeAssessLedger {
    <# Validates an IOC ledger object. Returns an array of error codes (empty when valid). #>
    param([Parameter(Mandatory = $true)] $Ledger)
    $l = ConvertTo-ALedgerIndex $Ledger
    return , (ConvertTo-ASortedArray $l.Errors)
}

function Invoke-NikkeAssess {
    <#
      Pure decision function. -InputObject: { schema_version, findings: [...], scope: {...} } (hashtable or
      ConvertFrom-Json object). -Ledger: parsed ioc-ledger.json. Returns an ordered dictionary
      that contains only allowlisted values. Throws only when the ledger itself is invalid.
    #>
    param(
        [Parameter(Mandatory = $true)] [AllowNull()] $InputObject,
        [Parameter(Mandatory = $true)] $Ledger
    )
    $led = ConvertTo-ALedgerIndex $Ledger
    if ($led.Errors.Count -gt 0) { throw 'ASSESS_LEDGER_INVALID' }

    $rejections = New-Object 'System.Collections.Generic.List[string]'          # input-/scope-level codes
    $findingRejections = New-Object 'System.Collections.Generic.List[object]'   # each: @(finding_index, code)
    $engineNotes = New-Object 'System.Collections.Generic.List[object]'         # each: @(code, check_id, finding_code)

    # ---- A-02: whole-input validation. "findings: []" (searched, nothing found) is the only way to
    # say "no findings"; a missing/null/non-array findings field or an unknown schema makes the whole
    # input uninterpretable -> no finding is evaluated and the result is XU/coverage_insufficient.
    $interpretable = $true
    $isV01 = $false
    if (-not (Test-AIsObject $InputObject)) {
        $rejections.Add('INPUT_NOT_OBJECT'); $interpretable = $false
    }
    else {
        $sv = Get-AField $InputObject 'schema_version'
        # Input 0.1 is accepted (U-1); normalised here so the version check below stays a single comparison.
        if (($sv -is [string]) -and ($sv -ceq $script:InputSchemaVersionV01)) { $isV01 = $true; $sv = $script:InputSchemaVersion }
        if ($null -eq $sv) { $rejections.Add('SCHEMA_VERSION_MISSING'); $interpretable = $false }
        elseif (-not (($sv -is [string]) -and ($sv -ceq $script:InputSchemaVersion))) { $rejections.Add('SCHEMA_VERSION_UNSUPPORTED'); $interpretable = $false }
        if (-not (Test-AHasField $InputObject 'findings')) { $rejections.Add('FINDINGS_MISSING'); $interpretable = $false }
        elseif ($null -eq (Get-AField $InputObject 'findings')) { $rejections.Add('FINDINGS_NULL'); $interpretable = $false }
        elseif (-not (Get-AList $InputObject 'findings').Ok) { $rejections.Add('FINDINGS_NOT_ARRAY'); $interpretable = $false }
    }
    $inputVersion = $null
    if ($interpretable) { if ($isV01) { $inputVersion = $script:InputSchemaVersionV01 } else { $inputVersion = $script:InputSchemaVersion } }
    # ---- input 0.2: case integrity / collection (spec v0.2). A root or external hash mismatch stops the
    # automatic assessment: the input is uninterpretable and no finding is evaluated (spec 6.3, Q1).
    $integ = $null
    if ($interpretable -and (-not $isV01)) {
        $integ = Resolve-AIntegrity (Get-AField $InputObject 'scope')
        foreach ($c in $integ.Codes) { $rejections.Add($c) }
        if ($integ.Mismatch) { $interpretable = $false }
    }
    $rawItems = @()
    if ($interpretable) { $rawItems = (Get-AList $InputObject 'findings').Items }

    # ---- validate and project findings (an invalid finding is dropped; valid ones are kept)
    $accepted = New-Object 'System.Collections.Generic.List[object]'
    $baselineCount = 0
    for ($fi = 0; $fi -lt $rawItems.Count; $fi++) {
        $r = Resolve-AFinding $rawItems[$fi] $led $integ
        if (-not $r.Ok) { $findingRejections.Add(@($fi, $r.Code)); continue }
        if ($r.IntegrityContradiction -and (-not ($rejections -ccontains 'CASE_INTEGRITY_INCONSISTENT'))) { $rejections.Add('CASE_INTEGRITY_INCONSISTENT') }
        if ($r.Entry.baseline) {
            $baselineCount++
            $engineNotes.Add(@('BASELINE_NON_IOC_IGNORED', $r.Finding.check_id, $r.Finding.finding_code))
            continue
        }
        foreach ($n in $r.Notes) { $engineNotes.Add(@($n, $r.Finding.check_id, $r.Finding.finding_code)) }
        $accepted.Add(@{ F = $r.Finding; E = $r.Entry; Key = (Get-AFindingSortKey $r.Finding) })
    }
    # Deterministic order independent of input order. (Array.Sort(keys, items) does not reorder
    # items reliably under PS 5.1 overload binding, so sort keys and map back.) The index suffix
    # only separates byte-identical findings, whose projections are identical anyway.
    $byKey = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::Ordinal)
    $keyList = New-Object 'System.Collections.Generic.List[string]'
    for ($i = 0; $i -lt $accepted.Count; $i++) {
        $k = $accepted[$i].Key + '|' + $i.ToString('000000')
        $byKey[$k] = $accepted[$i]; $keyList.Add($k)
    }
    $sortedItems = New-Object 'System.Collections.Generic.List[object]'
    foreach ($k in (ConvertTo-ASortedArray $keyList)) { $sortedItems.Add($byKey[$k]) }
    $items = $sortedItems.ToArray()

    # ---- per-proposition aggregation (section 0.3a: no cross-proposition transfer)
    $agg = @{}
    foreach ($p in $script:Enum['proposition']) {
        $direct = 'unknown'; $anyDetected = $false; $anyCleanNegative = $false; $anyUncertain = $false; $maxGrade = $null
        $checks = New-AOrdinalSet; $impl = New-AOrdinalSet; $execD = New-AOrdinalSet; $persD = New-AOrdinalSet
        foreach ($it in $items) {
            $f = $it.F
            if ($f.proposition -cne $p) { continue }
            if ($f.finding_status -ceq 'detected') {
                if (-not $anyDetected) { $direct = $f.proposition_status; $anyDetected = $true }
                else { $direct = Get-AMaxStatus $direct $f.proposition_status }
                if (($null -eq $maxGrade) -or ($script:GradeRank[$f.evidence_grade] -gt $script:GradeRank[$maxGrade])) { $maxGrade = $f.evidence_grade }
                [void]$checks.Add($f.check_id)
                foreach ($x in $f.implied_by) { [void]$impl.Add($x) }
                if ($f.execution_detail -cne 'unknown') { [void]$execD.Add($f.execution_detail) }
                if ($f.persistence_detail -cne 'unknown') { [void]$persD.Add($f.persistence_detail) }
            }
            # Clean negative = not_detected + complete + proposition_status none_observed (P2B-R01: a declared 'unknown'
            # is not turned into a negative).
            elseif (($f.finding_status -ceq 'not_detected') -and ($f.coverage_status -ceq 'complete') -and ($f.proposition_status -ceq 'none_observed')) { $anyCleanNegative = $true }
            # P2-b: an unresolved search of the same proposition (any check / source_id) - indeterminate with any
            # coverage, not_detected that is not complete / not_applicable, or not_detected + complete + unknown -
            # must not be hidden by a clean negative elsewhere. not_detected + not_applicable stays neutral.
            elseif (($f.finding_status -ceq 'indeterminate') -or (@('not_applicable') -cnotcontains $f.coverage_status)) { $anyUncertain = $true }
        }
        # none_observed only when every search of this proposition that Assess received was a clean negative
        # (detected still wins; the X-level table uses ranks >= suspected only, so X0..X4 are unchanged).
        if ((-not $anyDetected) -and $anyCleanNegative -and (-not $anyUncertain)) { $direct = 'none_observed' }
        $agg[$p] = @{ Direct = $direct; Status = $direct; MaxGrade = $maxGrade; Checks = $checks; Implied = $impl; Exec = $execD; Pers = $persD; Inferred = $false }
    }

    # ---- reverse inference (section 4.2 rule 2): never above 'suspected'; stage2 never implies execution
    $ae = $agg['agent_execution']
    if ($script:StatusRank[$ae.Direct] -lt 2) {
        foreach ($src in @('persistence_install', 'collection')) {
            if ($script:StatusRank[$agg[$src].Direct] -ge 3) {
                $ae.Status = 'suspected'; $ae.Inferred = $true
                foreach ($c in $agg[$src].Checks) { [void]$ae.Implied.Add($c) }
            }
        }
        if ($ae.Inferred) { $engineNotes.Add(@('AGENT_EXECUTION_INFERRED_SUSPECTED', $null, $null)) }
    }

    # ---- scope / coverage (section 4.3a)
    $scopeObj = $null
    if ($interpretable) {
        if (-not (Test-AHasField $InputObject 'scope')) { $rejections.Add('SCOPE_MISSING') }
        else {
            $scopeObj = Get-AField $InputObject 'scope'
            if (-not (Test-AIsObject $scopeObj)) { $rejections.Add('SCOPE_NOT_OBJECT'); $scopeObj = $null }
        }
    }
    $scopeRes = Resolve-AScope $scopeObj $rejections $engineNotes
    $gaps = $scopeRes.Gaps
    # X0 preconditions of input 0.2; input 0.1 carries no integrity data, so X0 is never allowed (U-1).
    if ($null -ne $integ) { foreach ($g in $integ.Gaps) { $gaps.Add($g) } }
    elseif ($interpretable -and $isV01) { $gaps.Add((New-AGap 'CASE_INTEGRITY_NOT_PROVIDED' 'case_integrity' $null $null $null $true)) }
    $seenGap = New-AOrdinalSet
    foreach ($it in $items) {
        $f = $it.F
        if (@('complete', 'not_applicable') -ccontains $f.coverage_status) { continue }
        # A-04: partial is non-fatal ONLY for allowlisted reasons on a finding whose search produced a
        # result (detected / not_detected). indeterminate, parser_error, limit_reached, ... block X0
        # even when the scope claims the core source is complete (the stricter state wins).
        $code = 'FINDING_SEARCH_NOT_EVALUATED'; $isFatal = $true
        if ($f.coverage_status -ceq 'partial') {
            $code = 'FINDING_SEARCH_PARTIAL_FATAL'
            if (($script:NonFatalPartialReasons -ccontains $f.coverage_reason) -and ($script:NonFatalPartialFindingSourceKinds -ccontains $f.source_kind) -and ($f.finding_status -cne 'indeterminate')) { $code = 'FINDING_SEARCH_PARTIAL_NONFATAL'; $isFatal = $false }
        }
        $k = "$code|$($f.coverage_status)|$($f.coverage_reason)"
        if ($seenGap.Add($k)) { $gaps.Add((New-AGap $code 'finding_search' $f.coverage_status $f.coverage_reason $null $isFatal)) }
    }
    if (($rejections.Count + $findingRejections.Count) -gt 0) { $gaps.Add((New-AGap 'INPUT_REJECTED' 'input' $null $null $null $true)) }
    $fatal = $false
    foreach ($g in $gaps) { if ($g.fatal) { $fatal = $true } }
    $coverageWarning = ($gaps.Count -gt 0)

    # ---- section 4.3b decision table, evaluated top-down
    $st = @{}; foreach ($p in $script:Enum['proposition']) { $st[$p] = $script:StatusRank[$agg[$p].Status] }
    $uploadStrong = $false
    foreach ($it in $items) {
        $f = $it.F
        if (($f.proposition -ceq 'upload_observed') -and ($f.finding_status -ceq 'detected') -and ($script:StatusRank[$f.proposition_status] -ge 3) -and $it.E.attack_specific) { $uploadStrong = $true }
    }
    # Q-01 (design review round 4): a reliable load record of an attack-specific DLL is X1 evidence on
    # its own (row 4 extended). Requires the finding itself to be persistence_load, >=probable, detail
    # load_observed and attack-specific in the ledger (only load-record codes allow load_observed, so
    # file presence / name / hash findings can never qualify). It never implies agent_execution.
    $loadStrong = $false
    # Q-07: attack-specific upload record (E2+, >=suspected) vs weak network traces (SRUM volume,
    # HSTS, WFP allow, ...: any other upload_observed / c2_contact finding below E3). Weak traces are
    # never worded as transmission.
    $uploadSpecific = $false; $weakNetwork = $false
    foreach ($it in $items) {
        $f = $it.F
        if ($f.finding_status -cne 'detected') { continue }
        if (($f.proposition -ceq 'persistence_load') -and ($script:StatusRank[$f.proposition_status] -ge 3) -and ($f.persistence_detail -ceq 'load_observed') -and $it.E.attack_specific) { $loadStrong = $true }
        $specificUpload = (($f.proposition -ceq 'upload_observed') -and $it.E.attack_specific -and ($script:GradeRank[$f.evidence_grade] -ge 2) -and ($script:StatusRank[$f.proposition_status] -ge 2))
        if ($specificUpload) { $uploadSpecific = $true }
        elseif ((@('upload_observed', 'c2_contact') -ccontains $f.proposition) -and ($script:GradeRank[$f.evidence_grade] -le 2)) { $weakNetwork = $true }
    }
    # A-01: X3 needs collection<->upload correlation on the same host, target SID, time window and
    # process/session (section 4.3b row 2). The section 0.3 record cannot express that (check_id /
    # implied_by name check types, not evidence events), so X3 is FAIL-CLOSED until a correlation
    # model is approved (errata E-04). Never derive it from check_id / implied_by matches.
    $x3CorrelationVerified = $false
    $triggers = New-Object 'System.Collections.Generic.List[object]'
    foreach ($it in $items) {
        $f = $it.F
        if (($f.finding_status -ceq 'detected') -and $it.E.attack_specific -and ($script:SuspiciousPropositions -ccontains $f.proposition) -and ($script:GradeRank[$f.evidence_grade] -ge 2) -and ($script:StatusRank[$f.proposition_status] -ge 2)) {
            $triggers.Add($it)
        }
    }

    $level = 'X0'; $reason = 'not_detected_within_scope'; $rule = 7
    if ($agg['exfiltration_content'].Status -ceq 'observed') { $level = 'X4'; $reason = 'evidence_present'; $rule = 1 }
    elseif (($st['collection'] -ge 3) -and $uploadStrong -and $x3CorrelationVerified) { $level = 'X3'; $reason = 'evidence_present'; $rule = 2 }
    elseif ($st['collection'] -ge 3) { $level = 'X2'; $reason = 'evidence_present'; $rule = 3 }
    elseif (($st['agent_execution'] -ge 3) -or ($st['agent_stage_reached'] -ge 3) -or ($st['persistence_install'] -ge 3) -or $loadStrong) { $level = 'X1'; $reason = 'evidence_present'; $rule = 4 }
    elseif ($triggers.Count -gt 0) { $level = 'XU'; $reason = 'suspicious_unresolved'; $rule = 5 }
    elseif ($fatal) { $level = 'XU'; $reason = 'coverage_insufficient'; $rule = 6 }
    if (($rule -eq 3) -and $uploadStrong) { $engineNotes.Add(@('X3_CORRELATION_NOT_SUPPORTED', $null, $null)) }

    $x1Basis = New-Object 'System.Collections.Generic.List[string]'
    foreach ($p in @('agent_execution', 'agent_stage_reached', 'persistence_install')) { if ($st[$p] -ge 3) { $x1Basis.Add($p) } }
    if ($loadStrong) { $x1Basis.Add('persistence_load') }
    $suspBasis = New-AOrdinalSet; $highTier = $false; $reviewTier = $false
    foreach ($it in $triggers) {
        [void]$suspBasis.Add($it.F.proposition)
        if ($it.E.protective_tier -ceq 'high') { $highTier = $true }
        if ($it.E.protective_tier -ceq 'review') { $reviewTier = $true }
    }
    $phase1Contact = $false
    foreach ($it in $items) {
        if (($it.F.proposition -ceq 'exposure') -and ($it.F.finding_status -ceq 'detected') -and $it.E.attack_specific -and ($script:GradeRank[$it.F.evidence_grade] -ge 2)) { $phase1Contact = $true }
    }
    $anyDetected = $false
    foreach ($it in $items) { if ($it.F.finding_status -ceq 'detected') { $anyDetected = $true } }

    # ---- message / notes / recommendations (fixed codes, Y-02)
    $msg = 'MSG_X0_NO_KNOWN_IOC'
    switch -CaseSensitive ($level) {
        'X4' { $msg = 'MSG_X4' }
        'X3' { $msg = 'MSG_X3' }
        'X2' { $msg = 'MSG_X2' }
        'X1' {
            if ($st['agent_execution'] -ge 3) {
                if ($agg['agent_execution'].Exec.Contains('agent_started_observed')) { $msg = 'MSG_X1_AGENT_STARTED' } else { $msg = 'MSG_X1_AGENT_INITIALIZATION' }
            }
            elseif ($st['agent_stage_reached'] -ge 3) { $msg = 'MSG_X1_STAGE2' }
            elseif ($loadStrong) { $msg = 'MSG_X1_PERSISTENCE_LOAD' }
            else { $msg = 'MSG_X1_PERSISTENCE' }
        }
        'XU' { if ($reason -ceq 'suspicious_unresolved') { $msg = 'MSG_XU_SUSPICIOUS' } else { $msg = 'MSG_XU_COVERAGE' } }
        'X0' {
            if ($phase1Contact) { $msg = 'MSG_X0_PHASE1_CONTACT' }
            elseif ($anyDetected) { $msg = 'MSG_X0_LOW_SPECIFICITY' }
        }
    }

    $noteSet = New-AOrdinalSet
    $isPositive = (@('X1', 'X2', 'X3', 'X4') -ccontains $level)
    if ($phase1Contact) { [void]$noteSet.Add('NOTE_PHASE1_CONTACT_OBSERVED') }
    if (@('X1', 'X2') -ccontains $level) { [void]$noteSet.Add('NOTE_EXFILTRATION_NOT_CONFIRMED') }
    if ($level -ceq 'X3') { [void]$noteSet.Add('NOTE_CONTENT_NOT_CONFIRMED') }
    if ((@('X1', 'X2', 'XU') -ccontains $level) -and $uploadSpecific) { [void]$noteSet.Add('NOTE_UPLOAD_TRACE_UNCORRELATED') }
    if (($level -cne 'X4') -and $weakNetwork) { [void]$noteSet.Add('NOTE_WEAK_NETWORK_TRACE') }
    if ($level -ceq 'X1') {
        if ($st['agent_execution'] -lt 3) { [void]$noteSet.Add('NOTE_LUA_EXECUTION_NOT_CONFIRMED') }
        elseif (-not $agg['agent_execution'].Exec.Contains('agent_started_observed')) { [void]$noteSet.Add('NOTE_FULL_START_NOT_CONFIRMED') }
    }
    if ($isPositive) { [void]$noteSet.Add('NOTE_CREDENTIALS_MAY_BE_EXPOSED') }
    if ($level -ceq 'XU') { [void]$noteSet.Add('NOTE_NOT_INFECTION_CONFIRMATION'); [void]$noteSet.Add('NOTE_EXFILTRATION_NOT_CONFIRMED') }
    if (@('XU', 'X0') -ccontains $level) { [void]$noteSet.Add('NOTE_NOT_PROOF_OF_SAFETY') }
    if ($coverageWarning) { [void]$noteSet.Add('NOTE_COVERAGE_WARNING') }
    if ($interpretable -and $isV01) { [void]$noteSet.Add('NOTE_INTEGRITY_NOT_VERIFIED_V01') }

    $recSet = New-AOrdinalSet
    $protective = @('REC_KEEP_OFFLINE', 'REC_PRESERVE_EVIDENCE', 'REC_PROTECT_ACCOUNTS_FROM_CLEAN_DEVICE', 'REC_REVOKE_SESSIONS_AND_TOKENS')
    if ($isPositive) {
        foreach ($c in $protective) { [void]$recSet.Add($c) }
        [void]$recSet.Add('REC_CONSIDER_CLEAN_REINSTALL')
    }
    elseif ($reason -ceq 'suspicious_unresolved') {
        [void]$recSet.Add('REC_VERIFY_SUSPICIOUS_FINDING')
        [void]$recSet.Add('REC_KEEP_OFFLINE'); [void]$recSet.Add('REC_PRESERVE_EVIDENCE')
        if ($highTier) { foreach ($c in $protective) { [void]$recSet.Add($c) } }
        if ($reviewTier) { [void]$recSet.Add('REC_CORRELATE_WEAK_NETWORK_TRACE') }
    }
    elseif ($reason -ceq 'coverage_insufficient') {
        [void]$recSet.Add('REC_PRESERVE_EVIDENCE'); [void]$recSet.Add('REC_EXTEND_COVERAGE')
    }
    else { [void]$recSet.Add('REC_X0_LIMITED_MEANING') }
    if ($phase1Contact -and (-not $isPositive)) { [void]$recSet.Add('REC_REVIEW_PHASE1_CONTACT') }
    if ($coverageWarning) { [void]$recSet.Add('REC_EXTEND_COVERAGE') }

    $notesOut = New-Object 'System.Collections.Generic.List[object]'
    foreach ($k in $script:NoteCatalog.Keys) { if ($noteSet.Contains($k)) { $notesOut.Add([ordered]@{ code = $k; text_ja = $script:NoteCatalog[$k] }) } }
    $recsOut = New-Object 'System.Collections.Generic.List[object]'
    foreach ($k in $script:RecommendationCatalog.Keys) { if ($recSet.Contains($k)) { $recsOut.Add([ordered]@{ code = $k; text_ja = $script:RecommendationCatalog[$k] }) } }

    # ---- proposition summary, phase flags
    $propsOut = New-Object 'System.Collections.Generic.List[object]'
    foreach ($p in $script:Enum['proposition']) {
        $a = $agg[$p]
        $propsOut.Add([ordered]@{
            proposition          = $p
            proposition_status   = $a.Status
            direct_status        = $a.Direct
            inferred             = $a.Inferred
            max_evidence_grade   = $a.MaxGrade
            supporting_check_ids = (ConvertTo-ASortedArray $a.Checks)
            implied_by           = (ConvertTo-ASortedArray $a.Implied)
            execution_details    = (ConvertTo-AEnumOrderedArray 'execution_detail' $a.Exec)
            persistence_details  = (ConvertTo-AEnumOrderedArray 'persistence_detail' $a.Pers)
        })
    }
    $phase = [ordered]@{}
    $phaseMap = [ordered]@{
        phase1       = @('exposure')
        phase2       = @('payload_download', 'agent_stage_reached', 'agent_execution')
        phase3       = @('persistence_install', 'persistence_load')
        phase4       = @('collection', 'c2_contact', 'upload_observed', 'exfiltration_content')
        post_cleanup = @('cleanup')
    }
    foreach ($ph in $phaseMap.Keys) {
        $best = 'unknown'; $allNone = $true
        foreach ($p in $phaseMap[$ph]) {
            $s = $agg[$p].Status
            $best = Get-AMaxStatus $best $s
            if ($s -cne 'none_observed') { $allNone = $false }
        }
        if ($script:StatusRank[$best] -lt 2) { if ($allNone) { $best = 'none_observed' } else { $best = 'unknown' } }
        $phase[$ph] = $best
    }

    # ---- engine notes (deterministic order)
    $enKeys = New-Object 'System.Collections.Generic.List[string]'
    $enMap = @{}
    foreach ($n in $engineNotes) {
        $k = "$($n[0])|$([string]$n[1])|$([string]$n[2])"
        if (-not $enMap.ContainsKey($k)) { $enMap[$k] = $n; $enKeys.Add($k) }
    }
    $enOut = New-Object 'System.Collections.Generic.List[object]'
    foreach ($k in (ConvertTo-ASortedArray $enKeys)) {
        $n = $enMap[$k]
        $enOut.Add([ordered]@{ note_code = $n[0]; check_id = $n[1]; finding_code = $n[2] })
    }

    $findingsOut = New-Object 'System.Collections.Generic.List[object]'
    foreach ($it in $items) { $findingsOut.Add($it.F) }
    $gapsOut = New-Object 'System.Collections.Generic.List[object]'
    foreach ($g in $gaps) { $gapsOut.Add($g) }
    $rejSet = New-AOrdinalSet
    $rejOut = New-Object 'System.Collections.Generic.List[object]'
    foreach ($r in $rejections) { [void]$rejSet.Add($r); $rejOut.Add([ordered]@{ finding_index = $null; code = $r }) }
    foreach ($r in $findingRejections) { [void]$rejSet.Add($r[1]); $rejOut.Add([ordered]@{ finding_index = $r[0]; code = $r[1] }) }

    return [ordered]@{
        schema_version            = $script:OutputSchemaVersion
        engine_version            = $script:EngineVersion
        input_schema_version      = $inputVersion
        ioc_ledger_version        = $led.Version
        exfiltration_level        = $level
        assessment_reason         = $reason
        decision_rule             = $rule
        coverage_warning          = $coverageWarning
        target_scope_status       = $scopeRes.TargetScopeStatus
        period_start_basis        = $scopeRes.PeriodStartBasis
        evaluation_start_utc      = $scopeRes.EvaluationStartUtc
        deletion_attribution      = $scopeRes.DeletionAttribution
        phase1_contact_observed   = $phase1Contact
        x1_basis                  = $x1Basis.ToArray()
        suspicious_basis          = (ConvertTo-AEnumOrderedArray 'proposition' $suspBasis)
        message_code              = $msg
        message_ja                = $script:MessageCatalog[$msg]
        display_notes             = $notesOut.ToArray()
        recommendations           = $recsOut.ToArray()
        propositions              = $propsOut.ToArray()
        phase_flags               = $phase
        coverage_gaps             = $gapsOut.ToArray()
        engine_notes              = $enOut.ToArray()
        findings                  = $findingsOut.ToArray()
        findings_accepted_count   = $items.Count
        baseline_ignored_count    = $baselineCount
        input_interpretable       = $interpretable
        input_rejected_count      = $rejOut.Count
        input_rejection_codes     = (ConvertTo-ASortedArray $rejSet)
        input_rejections          = $rejOut.ToArray()
    }
}

Export-ModuleMember -Function Invoke-NikkeAssess, Test-NikkeAssessLedger, Get-NikkeAssessEnum, Get-NikkeAssessCatalog
