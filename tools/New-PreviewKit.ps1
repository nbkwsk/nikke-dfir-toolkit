#requires -Version 5.1
<#
New-PreviewKit.ps1 - assembles a NON-DISTRIBUTION preview folder of the integrated launcher U0.1 for synthetic tests.
  -OutDir        new folder (must not exist); the kit is created at <OutDir>\NIKKE-DFIR-Toolkit
  -SrcDir        folder with Start-NikkeDfir.ps1, NIKKE_DFIRを起動.cmd, README_FIRST_JA.txt (U0.1 sources)
  -CoreKit       Core preview kit (…\NIKKE-DFIR-Core) built by Build-CoreAnalyzerKit.ps1 from the BOM commit
  -BomPath       core-bom.json (13 files: path, git blob, SHA-256) of the FORMAL Core commit 066a5c8 (PM-E-007); a BOM with a "candidate" field is
                 refused in EVERY build (PM-E-007: the old E-RC1 candidate BOM is retired)
  -Collector     NIKKE-B0-Collect.ps1 (SHA-256 must equal $CollectorSha; v0.2.1-rc3 of PM-RC1-QUALITY-FINAL-001, formally fixed in QF1 commit 30e734de / DEV-RC1-QF1-FIXATION-001)
  -ReviewBannerPendingRights  PM-E-010: PREVIEW only (refused in an ACCEPTANCE and in a PRODUCT). While $GuiBannerRightsConfirmed is $true (banner
                 block below), every kit built with -GuiSource carries gui\assets\banner.png anyway, so this switch has no further effect.
  -LicenseSource  PM-E-011 (G LIC-01 / LIC-02 / LIC-03): folder with LICENSE, THIRD_PARTY_NOTICES.md, DEPENDENCIES.md. Each must equal $LicenseFixed
                 (the G R1 candidates, byte for byte) in EVERY build; copied to the kit root. REQUIRED in a PRODUCT and an ACCEPTANCE. In a PREVIEW it is
                 required whenever -GuiSource is given (the banner is then in the kit and BANNER_NOTICE.md comes from this folder, else
                 BANNER_NOTICE_SOURCE_MISSING); optional otherwise.
  -AcceptanceBuild  PM-E-012: the LIMITED REAL-DEVICE ACCEPTANCE kit (not for distribution; it needs its own approval). As strict as a PRODUCT, with its own
                 tables ($AcceptanceFixed / $AcceptanceFileFixed / $AcceptanceGuiCmdSha): every input required (SRUM A / SRUM B / SRE / GUI / docs /
                 license), the acceptance launcher / README / starter equal to their pins, the launcher's pins / approval references / label / start
                 method checked from its source, the banner + BANNER_NOTICE always included, the marker says ACCEPTANCE - NOT FOR DISTRIBUTION. Never combined with
                 -ProductBuild. Acceptance values / labels can never make a PRODUCT.
  -SrumManifest  OPTIONAL (S2-R1, development contract nikke-launcher-srum-kit-manifest-dev-v1): adds SRUM files
  -SrumSource    OPTIONAL, required with -SrumManifest: folder that holds the srum\... tree named by the manifest
  -SrumBSource   OPTIONAL in a PREVIEW, REQUIRED in a PRODUCT: folder with the four SRUM B run files of the J-005 portable contract
                 (PM-E-005-R1: no installer), copied to the kit's srumb\ (PM-E-007: PREVIEW and PRODUCT both use the one FORMAL table
                 $SrumBFixed, source: RC1 fix set = formal 08df1409 + C3a-01, SRUM B id EX-RC1-20261213-SRUMB, approved under DEV-RC1-FINAL-EXEC-001 (planned ledger rows 101-106); there is no candidate table any more). In the portable kit
                 these files ARE run (the entry elevated by UAC), so the exact allow-list keeps test code / other files out of srumb\.
Every Core file: SHA-256 and git blob id of the SOURCE and of the COPY are compared with the BOM. Any mismatch,
missing file or existing output -> stop (nothing is overwritten; the work folder "<kit>.partial" is never renamed to
the kit name, so an incomplete kit is never produced). A PREVIEW marker file is always written.
SRUM (S2-R1, preparation only): the manifest must list EXACTLY the four executables of ledger row 73 and (E-RC1-FIX, owner
decision) NO document (a "documents" entry is refused; never anything below srum\acquisition\ = SRUM B). Values are
TAKEN from the manifest and only verified: the builder never computes a pin from the files it finds, never writes an
approval id and never changes the launcher (SrumApprovedBuild / SrumKitFiles stay empty, so SRUM stays disabled in the
kit). Source chain / file attributes are checked before any file is read (no reparse point, cloud placeholder, offline,
recall or unknown state). A matching SHA-256 is internal consistency with the manifest, not authenticity.
S2-R1 resume (RES-03): output folder on a Fixed / Removable drive, EXISTS and UNKNOWN refused separately, its parent a
plain directory chain; the manifest file itself and the SRUM source on a local drive with a plain chain; manifest paths
without reserved device names, 8.3-like short names or trailing dots; the Core BOM must be the fixed 13-file set; every
destination folder chain re-checked right before each copy; the kit name must still be absent before the final rename.
S2-R1a (S2-BLD01): output checked in the order plain local path -> drive -> parent chain -> state of the output itself;
EVERY input (Core BOM, Core kit + each Core file, collector, launcher / README / CMD, SRUM manifest / source) is checked
on a local drive through a plain chain BEFORE its content is read; every destination folder is created one level at a
time, only below an already checked chain, and checked again after creation and right before each copy (no overwrite);
the final listing goes one level at a time (an unsafe / unknown entry stops it, nothing below is entered), the actual
file set must equal the expected set (13 Core + collector + 3 sources + PREVIEW marker + optional SRUM set), the marker
and SHA256SUMS.txt are created new (never overwritten); on any failure the ".partial" folder is left as it is (never
deleted, never renamed to the kit name). Same-user replacement between check and use (TOCTOU) is not prevented.
PM-E-005-R1: the JACC2-R1 acceptance profiles (TEST-J004-A / -B, method C) are WITHDRAWN (their kits are preserved, not rebuilt). Their values
stay in a RETIRED list that no product value may equal. A normal PREVIEW refuses a launcher carrying SRUM B pins / an approval id / an acceptance
label; a PRODUCT refuses every retired value. A new portable acceptance profile needs its own ledger row (not invented here).
PM-E-007 (W5 / W7): -GuiSource (folder holding gui\...) copies EXACTLY the GUI distribution files of $GuiFixed (I FINAL) to the kit's gui\ (the
banner image only when $GuiBannerRightsConfirmed; not confirmed -> the GUI shows its text title); -DocsSource copies EXACTLY the four user
documents ($DocsNames, H FINAL) to the kit's docs\. Tests, mocks, design notes or any other file of those sources are never copied. A PRODUCT
build needs both (GUI and CLI in one product) and the documents equal to $DocsFixed (EMPTY until their formal fixation -> PRODUCT_PINS_NOT_SET).
No network, no git writes, no ZIP.
#>
param(
    [Parameter(Mandatory=$true)][string]$OutDir,
    [Parameter(Mandatory=$true)][string]$SrcDir,
    [Parameter(Mandatory=$true)][string]$CoreKit,
    [Parameter(Mandatory=$true)][string]$BomPath,
    [Parameter(Mandatory=$true)][string]$Collector,
    [string]$SrumManifest,
    [string]$SrumSource,
    [string]$SrumBSource,
    [switch]$AllowSyntheticSrumForTests,
    [string]$SreSource,
    [string]$GuiSource,
    [string]$DocsSource,
    [string]$LicenseSource,
    [switch]$ProductBuild,
    [switch]$ReviewBannerPendingRights,
    [switch]$AcceptanceBuild
)
Set-StrictMode -Version 2.0
$ErrorActionPreference='Stop'
$CollectorSha='a082c33f56740897e911e556908ae9acb14b772d8f83945b1ee94fa2eff6331c'   # v0.2.1-rc3 (PM-RC1-QUALITY-FINAL-001), formally fixed in QF1 commit 30e734de (DEV-RC1-QF1-FIXATION-001); before: ee617988 (PM-E-009A)
$CoreCommit='30e734deb4433391dc587b40840c6a587209f800'   # QF1 fixation commit QF-C1 (release/rc1-qf1-final, DEV-RC1-QF1-FIXATION-001, D-2; 4 Core files of PM-RC1-QUALITY-FINAL-001). Before: e5d48643 = PM-E-021: formal Core commit SA-11 + N01 (feature/core-report-assess-ux-final, parent 066a5c8)
# PM-E-005-R1 (PM-PORTABLE-001, J005 connection contract J5-R06): the kit's srumb\ holds EXACTLY the four RUN files, each with exactly its
# SHA-256 (an allow-list; srum\acquisition stays refused). No installer, no admin-only bin, no output-root / setup-leaf value (the launcher derives
# the output root per user at run time). FORMAL values (product): EMPTY until the SRUM B formal fixation. A product build needs them.
# PM-E-007: FORMAL values of the SRUM B run files, source: RC1 fix set (formal 08df1409 + C3a-01; fixation branch release/rc1-r7-final; SRUM B ids EX-RC1-20261213-SRUMB (PRODUCT) / EX-RC1-20261213-SRUMB-ACC (ACCEPTANCE), label ACC-RC1-R6; approved under DEV-RC1-FINAL-EXEC-001 (planned ledger rows 101-106)). Used by PREVIEW and PRODUCT builds. [QF1 (DEV-RC1-QF1-FIXATION-001): Start-SrumVssAcquire.ps1 and the SRUM A entry changed since then; the ids above are history; current ids: see $ApprovalFixed / $AcceptanceFixed]
# A file set equal to these values is internal consistency, not authenticity, and NOT an approval (the launcher's SRUM B pins / approval id stay
# empty until the formal registration; this builder never writes them).
$SrumBFixed=[ordered]@{ 'NIKKE-SrumVssAcquire.ps1'='2a28a82630238ad22dd79ff3c146f935b510b468628111e29413cae7aafba79e'; 'Start-SrumVssAcquire.ps1'='13b23e0b51285ea1d8021da276d1d8b3c86d98f868c74018067deff5af0d109b'; 'Test-SrumVssHandoff.ps1'='42adbd30a9334f943953f8590db85926288e50d597fb811eb293b09fd3221209'; 'Invoke-SrumVssPrecheck.ps1'='ef9220135130579ba06b85a00e53e535c3f1c033088aa219dcdf2a6f1402a43e' }            # the four RUN files (name -> SHA-256), formal
$SrumBRunNames=@('NIKKE-SrumVssAcquire.ps1','Start-SrumVssAcquire.ps1','Test-SrumVssHandoff.ps1','Invoke-SrumVssPrecheck.ps1')   # = the launcher's SrumBRequiredFiles (exact case)
$SrumBRetiredNames=@('Install-SrumBBin.ps1')   # method C installer: never in a kit, never a pin, refused in a SRUM B source
# RC1: SRE-5 product modules (kit srum\evaluation\<name>, SRE5 spec sec. 7.5). In a PREVIEW build the five names are required and the
# hashes are recorded; in a PRODUCT build every file must equal the pins below (filled only after the SRE-5 formal fixation).
# PM-E-019: SRUM A R4 values (Analysis 0d4d4c3a, L4 dbbed126) replace R3 in $SrumAFixed (candidate, not formal).
# PM-E-017 CANDIDATE values (not formal): SRE R3 Io / Report / Product, SRUM A R3 L4 / Analysis / ResultText, G-LN01 notices. Core commit / BOM
# stay at the formal 066a5c8 until the SA-11 Core commit exists (no invented commit); ACCEPTANCE values stay at E-014 until a new ACCEPTANCE is approved.
$SreNames=@('NIKKE-SrumEvaluation.psm1','NIKKE-SrumAdapter.psm1','NIKKE-SrumIo.psm1','NIKKE-SrumReport.psm1','NIKKE-SreProduct.psm1')
$SreFixed=[ordered]@{ 'NIKKE-SrumEvaluation.psm1'='04696b7c6889459cfc84d1b03128915d7bc280bce2d9e52e4d0f538f5f9eb0f9'; 'NIKKE-SrumAdapter.psm1'='ff656728e9f3194df6d042a542e64a4e04828a32e3ff58a33ff17e590d5d7ff2'; 'NIKKE-SrumIo.psm1'='98272de21f5d658c68d47b142f2c5ad9968b0ac8fc670958048cd9c17b3cbf8b'; 'NIKKE-SrumReport.psm1'='19cdde7663a9e1bc9255d437f5947dce6f41b806defe45d128c4e977a41cea72'; 'NIKKE-SreProduct.psm1'='81d1148dac7422dadf6fd6fbe4986a21bd92a375322bde084ac791c654ddf5a8' }       # name -> SHA-256. PM-E-017 CANDIDATE (SRE R3, NOT formally fixed; the last formal SRE commit is eaa9bbe5 with Io 4f66c002 / Report d459a8df / Product 1f1e6a91). NO PRODUCT may be built with these values before the SRE R3 formal fixation (FABLE F-02).
# SRUM A set for a PRODUCT build (relative path -> SHA-256). PM-E-017 CANDIDATE (SRUM A R3, NOT formally fixed; the last formal SRUM A commit is
# 01169486 with L4 0dfbaf30 / Analysis 7c45913f / ResultText 2a8c1e33). NO PRODUCT may be built with these values before the SRUM A R3 formal fixation (FABLE F-02).
$SrumAFixed=[ordered]@{ 'srum\Start-NikkeSrumImport.ps1'='74b10f43501839d8f6abe0ac7967befbb9ead23439378fa19d211a9b040034b5'; 'srum\NIKKE-B0-SrumPreserve.ps1'='f7340c1e4830c83f08e1b8985d2fc49ffad4a37c5a9248618b002f74736a8e18'; 'srum\analysis\NIKKE-SrumAnalysis.ps1'='0d4d4c3a2e3901f0051d6d24fbe65494ae97348bc2e97dd50115286576bedd2f'; 'srum\NIKKE-SrumResultText.ps1'='4ab59070ef31a890bdcdeaa253c5ecad9e20862ae9996082d3c78cb866f712fe' }
# PM-E-007 (W5): GUI distribution set (I FINAL: GUI ZIP 1eb0ecce, handoff GUI_FINAL_HANDOFF_TO_E_v2) -> kit gui\ (PREVIEW and PRODUCT alike).
# Exactly these files with exactly these SHA-256; nothing else of the GUI source (tests, mocks, design notes) is ever copied.
# PM-E-010: I PM-I-002-FINAL-LOGO (ZIP ad29f23b, REG ZIP fd13dc3a, handoff GUI_LOGO_HANDOFF_TO_E_v2): logo GUI, product name v1.0 RC1, E's two
# lines kept. PM-E-021 (owner decision A-5): the EP-GUI starter a76bdb88 is the GUI starter of PRODUCT and ACCEPTANCE alike. Candidate values until the formal fixation.
# PM-EI-GUI-UX-002/003 (gui-v1, REVIEW-ONLY candidate values): launcher / .cmd / README_FIRST of PRODUCT and ACCEPTANCE, the GUI, two user documents and (003, R-01) the SRUM A L4 entry
# (QUICK_START, USER_GUIDE) changed; the pins below carry the candidate values. Formal values only after the approved fixation.
$GuiFixed=[ordered]@{ 'gui\Start-NikkeDfirGui.ps1'='8939fd323c8e1b4374ee47ac9961f4dbb8ae06a9cd059985365c3abac926662d'; 'gui\NIKKE_DFIR_GUIを起動.cmd'='a76bdb88db241dbeef973c7aff9661320428e05d2ff68fe3f6de5c2237d32b2e'; 'gui\assets\start_failed_ja.txt'='dff305ba53a6511528a5908797772b7432c0f60c508d3e947cb77cf220280db6' }
# The banner image (history: PM-E-010 logo adopted, G rights audit; PM-E-021 below). $GuiBannerRightsConfirmed (below) decides: while it is $true,
# every kit built with -GuiSource carries the image (PREVIEW, ACCEPTANCE and PRODUCT) and BANNER_NOTICE.md travels with it; if it were $false, a
# PRODUCT would be refused (PRODUCT_BANNER_RIGHTS_NOT_CONFIRMED) and only -ReviewBannerPendingRights would add it to a PREVIEW. Text-title fallback stays.
# PM-E-011 (E010-N06, G R2 owner decision): the GUI above = I 088e0b78 with ONLY its banner pin (line 54) and the I2-RA-02 wording of exit 1 changed
# (22563d35). The banner is the NEW image 1143d765 (2,096,766 bytes); the old 27123c10 is not a product / public file any more.
# PM-E-012 (owner decision 2026-12-06): the banner is the file the owner handed over, 8816a57b (1,778,974 bytes, 1774x887); the GUI pins the same value (81c691ca at PM-E-012; the PM-EI-GUI-UX-002/003 candidate GUI likewise).
# PM-E-021: G final rights confirmation (BANNER_RIGHTS_FINAL_JA.md c3da1682, 2026-12-08) for 8816a57b ONLY, together with BANNER_NOTICE.md e3ce6594.
$GuiBannerRel='gui\assets\banner.png'; $GuiBannerSha='8816a57bc5bc26c3ee118cf6819d49ebbde4614903e20d688c8e135ff58386fe'; $GuiBannerRightsConfirmed=$true
# PM-E-012: BANNER_NOTICE.md (kit root, from -LicenseSource) travels with the banner whenever the banner is in a kit.
$BannerNoticeFixed=[ordered]@{ 'BANNER_NOTICE.md'='e3ce659415218513594e4f4d622a4a439dff13cf03dda0817ca52967fd1f38b1' }   # PM-E-021: G update (original work / rights holder section)
# PM-E-011 (G LIC-01 / LIC-02 / LIC-03): the project license and notices of the G R1 candidates (ZIP 5975d7d1), byte for byte, kit root.
$LicenseFixed=[ordered]@{ 'LICENSE'='d609ead4cf5a97f59c077381b1f2a24a14de979704f8e2e75493d2d6ec4fd6db'; 'THIRD_PARTY_NOTICES.md'='3bd316c6313dae06596fe9ebbcb2495f48e9a14f04d71151c67a2c45d310f9b3'; 'DEPENDENCIES.md'='812254bb4c29eb2b401d70c009eb442ca5c1a066f68e2cc2b3587078278eb4ce' }
# PM-E-007 (W7): user documents (H FINAL, PM-UX-TEXT-001) -> kit docs\. Names fixed. PRODUCT: SHA-256 must equal $DocsFixed (EMPTY until the
# documents are formally fixed -> PRODUCT_PINS_NOT_SET). PREVIEW: exactly these names, hashes recorded.
$DocsNames=@('QUICK_START_JA.md','USER_GUIDE_JA.md','RESULT_INTERPRETATION_JA.md','FAQ_JA.md')
$DocsFixed=[ordered]@{ 'QUICK_START_JA.md'='2dc2c14980bbe8e16b7ef5dc5bde4bbabd01609aa52917602ae476b4ef5b4501'; 'USER_GUIDE_JA.md'='4499f8acc5ef4302f665dcf8a58c738cf01c7ef6e6de178e316396c2bd69c74b'; 'RESULT_INTERPRETATION_JA.md'='a8be228a24a8cc962fea442b57620cf5a529270586b7f73caf4186d97bb2d550'; 'FAQ_JA.md'='1fef869ffaec0eb5e5ea4f35a3e02ff43e21ccc1f6e43d4f96901e0d521d9e96' }   # PM-E-021: user documents of E-020 (formal values)
# E-F07 / G SA-08 / SA-09: the formally fixed launcher-side files and the Core BOM file itself for a PRODUCT build
# (name -> SHA-256: 'Start-NikkeDfir.ps1', 'NIKKE_DFIRを起動.cmd', 'README_FIRST_JA.txt', 'core-bom.json'). EMPTY until the formal fixation.
$ProductFileFixed=[ordered]@{ 'Start-NikkeDfir.ps1'='837d0d3c8ab53ad95afd28e8859e7c536d6449105b740e8ea38ab39a7e9fc635'; 'NIKKE_DFIRを起動.cmd'='b03d929e2f08e89042a7d5c1073812ec54e60328b30fbb3fdfbc715db86891cb'; 'README_FIRST_JA.txt'='dcf5430323f2cf69eea972dadf5e52c1c0ef4ea1d5086f8c5599ed59d2d8084d'; 'core-bom.json'='c69cd2c2a4981cd6bea295de6279ba6cb3178777a7d941ed71ed1fa14c70e616' }   # PM-E-021
# E-RC1 F-1: approval ids the PRODUCT launcher must carry, equal to the launcher's $script:SrumApprovedBuild / SrumBApprovedBuild.
# Set ONLY after the formal registration (no invented id here); EMPTY -> PRODUCT_PINS_NOT_SET.
$ApprovalFixed=[ordered]@{ SrumApprovedBuild='EX-RC1-20261217-QF2-SRUMA'; SrumBApprovedBuild='EX-RC1-20261217-QF2-SRUMB' }   # QF2 approval ids (PM-RC1-QF2-FINAL-FIXATION-001, 2026-12-17; SRUM B writer verdict, QF2-C1 c32b14f2); the earlier ids (QF1 EX-RC1-20261217-QF1-SRUMA / EX-RC1-20261217-QF1-SRUMB, EX-RC1-20261208-SRUMA / EX-RC1-20261213-SRUMB) belong to the previous bytes only
# PM-E-010 (N02-5): limited-acceptance (Stage 2) values, kept apart from the general-distribution values above. EMPTY until a limited-acceptance
# approval is registered (no invented id): -AcceptanceBuild is refused (ACCEPTANCE_PINS_NOT_SET), and a PRODUCT refuses any approval value that is
# also an acceptance value (PRODUCT_ACCEPTANCE_VALUE_REFUSED).
# PM-E-012 history: the earlier acceptance ids named instruction PM-E-012 sec. 4. The SRUM B id and label below: approved under DEV-RC1-FINAL-EXEC-001 (planned ledger rows 101-106); they are [QF1 (DEV-RC1-QF1-FIXATION-001): Start-SrumVssAcquire.ps1 and the SRUM A entry changed since then; the ids above are history; current ids: see $ApprovalFixed / $AcceptanceFixed]
# NOT ledger rows and NOT general-distribution approvals (a PRODUCT refuses them: PRODUCT_ACCEPTANCE_VALUE_REFUSED).
$AcceptanceFixed=[ordered]@{ SrumApprovedBuild='EX-RC1-20261217-QF2-SRUMA-ACC'; SrumBApprovedBuild='EX-RC1-20261217-QF2-SRUMB-ACC'; AcceptanceTestLabel='ACC-RC1-QF2' }   # QF2 acceptance ids and label (PM-RC1-QF2-FINAL-FIXATION-001, 2026-12-17); the label is a test-build label, not an approval id; the previous values (QF1, R7) are refused ($RetiredAcceptanceValues)
# PM-E-012: the acceptance launcher / README / starter (make_acceptance_src.py: value substitutions of the E-012 REVIEW-ONLY launcher only)
$AcceptanceFileFixed=[ordered]@{ 'Start-NikkeDfir.ps1'='fa6548d4c4849e35dd710bdd94bddde8bd4088c2670350b01f74e725e0bf4520'; 'NIKKE_DFIRを起動.cmd'='0499aa1f763b86fb9ee8098630755b78fc2334e763fbf54489bcb5ec7a750d37'; 'README_FIRST_JA.txt'='2e95a05f3d21f947bc6ed3ad89bce5f3e13999177b223fb4614bb3810a5bbdcc' }   # PM-E-021   # PM-E-014: E013-D01 fix + README wording
# PM-E-012 review R-04 / R-05: the acceptance kit's user documents and the Core BOM file itself are pinned too (as strict as a PRODUCT)
$AcceptanceDocsFixed=[ordered]@{ 'QUICK_START_JA.md'='2dc2c14980bbe8e16b7ef5dc5bde4bbabd01609aa52917602ae476b4ef5b4501'; 'USER_GUIDE_JA.md'='4499f8acc5ef4302f665dcf8a58c738cf01c7ef6e6de178e316396c2bd69c74b'; 'RESULT_INTERPRETATION_JA.md'='a8be228a24a8cc962fea442b57620cf5a529270586b7f73caf4186d97bb2d550'; 'FAQ_JA.md'='1fef869ffaec0eb5e5ea4f35a3e02ff43e21ccc1f6e43d4f96901e0d521d9e96' }   # PM-E-021: = $DocsFixed
$AcceptanceBomSha='c69cd2c2a4981cd6bea295de6279ba6cb3178777a7d941ed71ed1fa14c70e616'   # PM-E-021: the formal Core BOM (same as the product)
# PM-E-012 EP-GUI (approval draft e-2): the acceptance kit's GUI starter is the EP-GUI candidate (one -ExecutionPolicy Bypass for the GUI process only)
$AcceptanceGuiCmdSha='a76bdb88db241dbeef973c7aff9661320428e05d2ff68fe3f6de5c2237d32b2e'
# E-RC1-FIX (owner decision): NO SRUM A document in any kit (the stand-alone kit's README is not distributed; its content is in
# README_FIRST_JA.txt). A manifest with any "documents" entry is refused; a product launcher must not mention SrumDocFiles.
# E-RC1 F-4: the formal version name (PM-E-010 target 'v1.0 RC1', the same string in the launcher, README and starter); '' until the formal switch. PREVIEW / REVIEW-ONLY names never pass.
$ProductVersionFixed='v1.0 RC1'   # PM-E-021: formal product name NIKKE DFIR Toolkit v1.0 RC1
# PM-E-005-R1: RETIRED values (withdrawn JACC2-R1 / PM-J-004 method C acceptance profiles and their SRUM A test id). Kept ONLY so that none of
# them can ever become a formal value or appear in a product launcher (PRODUCT_ACCEPTANCE_VALUE_REFUSED). Not usable for any build.
$RetiredAcceptanceValues=@('PM-J-004-R2R3','v0.1-RC1-TEST-J004-REVIEW-ONLY','TEST-J004-A','TEST-J004-B','C:\NIKKE_SRUM_BIN_A','C:\NIKKE_SRUM_ACQ_A','C:\NIKKE_SRUM_BIN_B','C:\NIKKE_SRUM_ACQ_B','TEST-J004-SRUMA-CAND','C:\NIKKE_SRUM_BIN','C:\NIKKE_SRUM_ACQ','EX-RC1-20261208-SRUMA-ACC','EX-RC1-20261213-SRUMB-ACC','ACC-RC1-R6','EX-RC1-20261217-QF1-SRUMA-ACC','EX-RC1-20261217-QF1-SRUMB-ACC','ACC-RC1-QF1')   # QF1 D-3: the R7 acceptance ids and label are retired; QF2: the QF1 acceptance ids and label are retired too
# review B S-2: the same folder names without a drive (a launcher could build them with another drive / Join-Path); the per-user NIKKE_SRUM_ACQ_U<hex>
# and the dated NIKKE_SRUM_ACQ_<UTC>_<hex> acquisition names differ in the next character and are not matched
$RetiredFolderNames=@('NIKKE_SRUM_BIN','NIKKE_SRUM_ACQ','NIKKE_SRUM_BIN_A','NIKKE_SRUM_ACQ_A','NIKKE_SRUM_BIN_B','NIKKE_SRUM_ACQ_B','NIKKE_SRUMB_SETUP','NIKKE_SRUMB_SETUP_A','NIKKE_SRUMB_SETUP_B')
# review B S-3: SRUM B run / installer hashes of withdrawn builds (method C J-003 j3final, r7.1, r7.2-ja, installers acc1 / acc2): never a formal value
$RetiredSrumBSha=@('56b66a9af5aa323ca007f892be100128825f307de9712f80914e4cf7ef1fd36c','3dfda81c19de3222e32e47fe4953e9747cc3a0eef6e0a2dd4657f59f8dee1ae7','3a080b7d9e76aac0bf6b83dea2f4e61695cf44114f12e2e17c76a9ea27a4fa69','ae1b07cd2fcc6b7bde32152bd74079adc3b37763969aa3b938bac04e499fb4d5','efe5fdfd6690c2c78bbe2c9bd264302f45e9d70a529b91c45822961b6703d455','e4074d9b550d727508e62ec9224e3a98217bc2cfc0c45f2c2be65332513ecb96','c109894b6c863f380c1cf8eef144441eafaa3363790d9959b882a1313fc4c2d6')
$ProductTestValue='(?i)(^|[^A-Z])(TEST[A-Z]*|SYNTH[A-Z]*|DUMMY[A-Z]*|DUMMIES|FAKE[A-Z]*|PREVIEW|REVIEW-ONLY|EXAMPLE[A-Z]*|SAMPLE[A-Z]*|EX-ISOLATED)([^A-Z]|$)'   # whole words; EX-ISOLATED = the ids of this project's tests
function Get-LauncherPinTable([string]$LauncherPath,[string]$VarName) {
    # E-F07: the literal value of $script:<VarName>=[ordered]@{ 'k'='v'; ... } (or a string literal) in the launcher's Initialize-DfirState,
    # read by the PowerShell parser only (never executed). Exactly one assignment; only constant strings; otherwise PRODUCT_LAUNCHER_PINS_UNREADABLE.
    $tk=$null; $er=$null; $ast=[Management.Automation.Language.Parser]::ParseFile($LauncherPath,[ref]$tk,[ref]$er)
    if (@($er).Count -gt 0) { throw 'PRODUCT_LAUNCHER_PINS_UNREADABLE' }
    # review A1-S4: every reference to the variable (any case, ${...}, with or without script:) is found; only ONE plain assignment
    # inside Initialize-DfirState is allowed; index / member writes, method calls or Set-Variable / New-Variable naming it -> refused
    $refs=@($ast.FindAll({ param($x) $x -is [Management.Automation.Language.VariableExpressionAst] -and [string]::Equals(([string]$x.VariablePath.UserPath -replace '^(?i)script:',''),$VarName,[StringComparison]::OrdinalIgnoreCase) },$true))
    $as=@($ast.FindAll({ param($x) $x -is [Management.Automation.Language.AssignmentStatementAst] -and ($x.Left -is [Management.Automation.Language.VariableExpressionAst]) -and [string]::Equals(([string]$x.Left.VariablePath.UserPath -replace '^(?i)script:',''),$VarName,[StringComparison]::OrdinalIgnoreCase) },$true))
    $bad=@($ast.FindAll({ param($x) ($x -is [Management.Automation.Language.AssignmentStatementAst] -and -not ($x.Left -is [Management.Automation.Language.VariableExpressionAst]) -and $x.Left.Extent.Text -match ('(?i)\$\{?(script:)?'+[regex]::Escape($VarName)+'\b')) -or ($x -is [Management.Automation.Language.InvokeMemberExpressionAst] -and $x.Expression.Extent.Text -match ('(?i)^\$\{?(script:)?'+[regex]::Escape($VarName)+'\}?$')) -or ($x -is [Management.Automation.Language.CommandAst] -and [string]$x.GetCommandName() -match '^(?i)(Set-Variable|New-Variable|sv|nv)$' -and $x.Extent.Text -match ('(?i)\b'+[regex]::Escape($VarName)+'\b')) },$true))
    if ($as.Count -ne 1 -or $bad.Count -gt 0 -or [string]$as[0].Left.VariablePath.UserPath -cne ('script:'+$VarName)) { throw 'PRODUCT_LAUNCHER_PINS_UNREADABLE' }
    $fn=$as[0].Parent; while ($null -ne $fn -and -not ($fn -is [Management.Automation.Language.FunctionDefinitionAst])) { $fn=$fn.Parent }
    if ($null -eq $fn -or $fn.Name -cne 'Initialize-DfirState') { throw 'PRODUCT_LAUNCHER_PINS_UNREADABLE' }
    foreach($v in $refs) { $pa=$v.Parent; if ($pa -is [Management.Automation.Language.AssignmentStatementAst] -and $pa -ne $as[0] -and $pa.Left -eq $v) { throw 'PRODUCT_LAUNCHER_PINS_UNREADABLE' } }
    $r=$as[0].Right; $e=$null; if ($r -is [Management.Automation.Language.CommandExpressionAst]) { $e=$r.Expression }
    if ($e -is [Management.Automation.Language.StringConstantExpressionAst]) { return [string]$e.Value }
    if ($e -is [Management.Automation.Language.ConvertExpressionAst]) { $e=$e.Child }
    if (-not ($e -is [Management.Automation.Language.HashtableAst])) { throw 'PRODUCT_LAUNCHER_PINS_UNREADABLE' }
    $d=[ordered]@{}
    foreach($kv in $e.KeyValuePairs) {
        $v=$kv.Item2; if ($v -is [Management.Automation.Language.PipelineAst] -and @($v.PipelineElements).Count -eq 1) { $v=$v.PipelineElements[0] }
        if ($v -is [Management.Automation.Language.CommandExpressionAst]) { $v=$v.Expression }
        if (-not ($kv.Item1 -is [Management.Automation.Language.StringConstantExpressionAst]) -or -not ($v -is [Management.Automation.Language.StringConstantExpressionAst])) { throw 'PRODUCT_LAUNCHER_PINS_UNREADABLE' }
        $d[[string]$kv.Item1.Value]=[string]$v.Value
    }
    return $d
}
function Test-SamePinTable($A,$B) {
    if ($A.Count -ne $B.Count) { return $false }
    $bk=@($B.Keys | ForEach-Object { [string]$_ })
    foreach($k in @($A.Keys)) { if ($bk -cnotcontains [string]$k -or [string]$B[$k] -cne [string]$A[$k]) { return $false } }   # case-sensitive keys (review A1 note 7)
    return $true
}
function Get-ProductDisplayRefusal([string]$LauncherPath,[string[]]$TextFiles) {
    # PM-K-001 K-P06 (reads only, nothing executed): '' or a refusal code. A PRODUCT never ships text that calls the build a preview / review /
    # candidate build or leaves a "to be filled in at release" place open:
    #  - the launcher's start-screen note ($script:BuildNote, the ONLY source of the bracket text of the start screen) must be '';
    #  - README (whole text), GUI files and user documents: no PREVIEW / REVIEW-ONLY wording, no open "未確定" / "未定" / "正式公開時に記入".
    # Passing this check does NOT make a build a product: pins, approval ids, version name and the fixed file hashes are separate gates, and
    # the wording is changed only in the SAME approved change that sets them (never by deleting the words alone).
    if ([string](Get-LauncherPinTable $LauncherPath 'BuildNote') -ne '') { return 'PRODUCT_DISPLAY_REFUSED BuildNote' }
    foreach($f in @($TextFiles)) {
        if ([string]::IsNullOrEmpty($f)) { continue }
        if (@('.ps1','.cmd','.txt','.md') -notcontains ([IO.Path]::GetExtension($f)).ToLowerInvariant()) { continue }
        $t=$null; try { $t=[IO.File]::ReadAllText($f,[Text.Encoding]::UTF8) } catch { return ('PRODUCT_DISPLAY_UNREADABLE '+[IO.Path]::GetFileName($f)) }
        # internal review R1-03: PREVIEW as a word of its own (the GUI's "$form.KeyPreview" is not wording)
        if ($t -match '(?i)(?<![A-Za-z])PREVIEW(?![A-Za-z])|REVIEW-ONLY|未確定|未定(?!義)|正式公開時に記入') { return ('PRODUCT_DISPLAY_REFUSED '+[IO.Path]::GetFileName($f)) }
    }
    return ''
}
$SrumRequired=@('srum\Start-NikkeSrumImport.ps1','srum\NIKKE-B0-SrumPreserve.ps1','srum\analysis\NIKKE-SrumAnalysis.ps1','srum\NIKKE-SrumResultText.ps1')
$CodeExt='^\.(ps1|psm1|psd1|ps1xml|cmd|bat|com|exe|dll|vbs|vbe|js|jse|wsf|wsh|hta|lnk|scr|msi|cpl)$'
function Get-Sha([string]$P) { (Get-FileHash -LiteralPath $P -Algorithm SHA256).Hash.ToLowerInvariant() }
function Get-Blob([string]$P) {
    $b=[IO.File]::ReadAllBytes($P); $h=[Text.Encoding]::ASCII.GetBytes('blob '+$b.Length+[char]0)
    $s=[Security.Cryptography.SHA1]::Create(); try { $all=New-Object byte[] ($h.Length+$b.Length); [Array]::Copy($h,$all,$h.Length); [Array]::Copy($b,0,$all,$h.Length,$b.Length)
        return ([BitConverter]::ToString($s.ComputeHash($all))).Replace('-','').ToLowerInvariant() } finally { $s.Dispose() }
}
function Get-AttrOrNull([string]$P) { try { return [int][IO.File]::GetAttributes($P) } catch [IO.FileNotFoundException] { return $null } catch [IO.DirectoryNotFoundException] { return $null } catch { return -1 } }
function Test-SafeChain([string]$Full,[bool]$LastIsFile) {
    # every existing segment below the drive root: present, no reparse / offline / recall / pinned / unpinned bit;
    # intermediate segments are directories; the last one a file when $LastIsFile. Metadata only.
    if ($Full -notmatch '^[A-Za-z]:\\[^\\]' -or $Full.StartsWith('\\') -or $Full.IndexOf(':',2) -ge 0) { return $false }
    $segs=@($Full.Substring(3).TrimEnd('\').Split('\')); $cur=$Full.Substring(0,3)
    for ($i=0; $i -lt $segs.Count; $i++) {
        if ($segs[$i].Length -eq 0 -or $segs[$i] -eq '.' -or $segs[$i] -eq '..') { return $false }
        $cur=[IO.Path]::Combine($cur,$segs[$i]); $a=Get-AttrOrNull $cur
        if ($null -eq $a -or $a -lt 0) { return $false }
        if (($a -band (0x400 -bor 0x1000 -bor 0x40000 -bor 0x400000 -bor 0x80000 -bor 0x100000)) -ne 0) { return $false }
        $isDir=(($a -band 0x10) -ne 0)
        if ($i -lt $segs.Count-1 -and -not $isDir) { return $false }
        if ($i -eq $segs.Count-1 -and ($isDir -eq $LastIsFile)) { return $false }
    }
    return $true
}
function Test-LocalDriveOk([string]$Full) {
    # drive type first (Fixed / Removable only), then readiness; anything else / any error -> not allowed
    try { $d=[IO.DriveInfo]::new($Full.Substring(0,3)); if (@('Fixed','Removable') -notcontains [string]$d.DriveType) { return $false }; return [bool]$d.IsReady } catch { return $false }
}
function Get-PathStateB([string]$P) { $a=Get-AttrOrNull $P; if ($null -eq $a) { return 'ABSENT' }; if ($a -lt 0) { return 'UNKNOWN' }; return 'EXISTS' }
function Test-ManifestRelPath([string]$Rel) {
    # pure: srum\<plain names>; no '.' / '..', no segment ending in '.', no 8.3-like short name (~digit), no Windows
    # reserved device name (CON, PRN, AUX, NUL, COM1-9, LPT1-9, with or without extension)
    if ($Rel -cnotmatch '^srum\\[A-Za-z0-9_.\-]+(\\[A-Za-z0-9_.\-]+)*$') { return $false }
    foreach($s in $Rel.Split('\')) {
        if ($s -eq '.' -or $s -eq '..' -or $s.EndsWith('.') -or $s -match '~[0-9]') { return $false }
        if ($s -match '(?i)^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$') { return $false }
    }
    return $true
}
$CoreFixed=@('core/Invoke-NikkeCore.ps1','parser/src/B0Case.psm1','parser/src/B0ToAssess.psm1','parser/src/LauncherLogs.psm1','parser/src/CodeCache.psm1','parser/src/LevelDbLight.psm1','parser/src/K2FResidual.psm1','parser/src/TransportSecurity.psm1','assess/src/Assess.psm1','assess/src/AssessJson.psm1','assess/config/ioc-ledger.json','report/src/Report.psm1','report/src/ReportOutput.psm1')
$SrcNames=@('Start-NikkeDfir.ps1','NIKKE_DFIRを起動.cmd','README_FIRST_JA.txt')
$MarkerName='PREVIEW_NOT_FOR_DISTRIBUTION.txt'
function Test-PlainPathString([string]$P) {
    # string only: drive-letter absolute path, no UNC / device / ADS / wildcard / control character
    return (-not [string]::IsNullOrWhiteSpace($P) -and $P -match '^[A-Za-z]:\\[^\\]' -and -not $P.StartsWith('\\') -and $P.IndexOf(':',2) -lt 0 -and $P -notmatch '[\x00-\x1f*?"<>|]')
}
function Get-SafeInput([string]$P,[bool]$IsFile,[string]$Code) {
    # S2-BLD01: an input is used only after: plain path string -> local drive (Fixed / Removable, ready) -> every
    # segment present and plain (no reparse / cloud / offline / recall / unknown), the last one of the expected kind.
    # Returns the full path; anything else -> throw $Code BEFORE the content is read.
    if (-not (Test-PlainPathString $P)) { throw $Code }
    $f=$null; try { $f=[IO.Path]::GetFullPath($P) } catch { throw $Code }
    if ($f.Length -gt 3) { $f=$f.TrimEnd('\') }
    if (-not (Test-PlainPathString $f) -or -not (Test-LocalDriveOk $f) -or -not (Test-SafeChain $f $IsFile)) { throw $Code }
    return $f
}
function Read-SafeText([string]$P,[int]$Max,[string]$Code) {
    # small input text file: checked as above, size limit, then read
    $f=Get-SafeInput $P $true $Code
    if (([IO.FileInfo]::new($f)).Length -gt $Max) { throw ($Code+'_TOO_LARGE') }
    return [IO.File]::ReadAllText($f)
}
function New-DstDir([string]$Base,[string]$RelDir) {
    # S2-BLD01: creates $Base\$RelDir one level at a time. Before each creation the EXISTING chain down to the parent is
    # checked; after it the new folder is checked; an existing level must be a plain folder; UNKNOWN -> stop.
    $cur=$Base
    if (-not (Test-SafeChain $cur $false)) { throw 'DESTINATION_CHAIN_UNSAFE' }
    if ([string]::IsNullOrEmpty($RelDir)) { return $cur }
    foreach($seg in $RelDir.Split('\')) {
        $next=[IO.Path]::Combine($cur,$seg)
        $s=Get-PathStateB $next
        if ($s -eq 'UNKNOWN') { throw 'DESTINATION_STATE_UNKNOWN' }
        if ($s -eq 'ABSENT') {
            if (-not (Test-SafeChain $cur $false)) { throw 'DESTINATION_CHAIN_UNSAFE' }
            [void][IO.Directory]::CreateDirectory($next)
        }
        if (-not (Test-SafeChain $next $false)) { throw 'DESTINATION_CHAIN_UNSAFE' }
        $cur=$next
    }
    return $cur
}
function Copy-ToKit([string]$Src,[string]$Dst) {
    # right before the copy: the destination folder chain again and the destination confirmed ABSENT; never overwrites
    if (-not (Test-SafeChain ([IO.Path]::GetDirectoryName($Dst)) $false)) { throw 'DESTINATION_CHAIN_UNSAFE' }
    $s=Get-PathStateB $Dst; if ($s -eq 'EXISTS') { throw 'DESTINATION_EXISTS' }; if ($s -ne 'ABSENT') { throw 'DESTINATION_STATE_UNKNOWN' }
    [IO.File]::Copy($Src,$Dst,$false)
}
function Write-NewFile([string]$Dst,[string]$Text) {
    # UTF-8 with BOM, created new (FileMode.CreateNew: an existing file is never overwritten)
    if (-not (Test-SafeChain ([IO.Path]::GetDirectoryName($Dst)) $false)) { throw 'DESTINATION_CHAIN_UNSAFE' }
    [byte[]]$b=[byte[]]((New-Object Text.UTF8Encoding($true)).GetPreamble()+[Text.Encoding]::UTF8.GetBytes($Text))
    $fs=[IO.File]::Open($Dst,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $fs.Write($b,0,$b.Length); $fs.Flush() } finally { $fs.Dispose() }
}
function Get-SafeTree([string]$Root) {
    # S2-BLD01: one level at a time. Each folder's chain is checked right before it is listed; each entry's attributes
    # are read BEFORE it is used; a reparse point / cloud / offline / recall / pinned / unpinned / unknown entry stops
    # at once (nothing below it is entered). Returns @{files; dirs} as relative paths.
    $files=New-Object System.Collections.ArrayList; $dirs=New-Object System.Collections.ArrayList
    $stack=New-Object System.Collections.Stack; $stack.Push($Root)
    while ($stack.Count -gt 0) {
        $cur=$stack.Pop()
        if (-not (Test-SafeChain $cur $false)) { throw 'TREE_UNSAFE_ENTRY' }
        foreach($e in [IO.Directory]::GetFileSystemEntries($cur)) {
            $a=Get-AttrOrNull $e
            if ($null -eq $a -or $a -lt 0) { throw 'TREE_STATE_UNKNOWN' }
            if (($a -band (0x400 -bor 0x1000 -bor 0x40000 -bor 0x400000 -bor 0x80000 -bor 0x100000)) -ne 0) { throw 'TREE_UNSAFE_ENTRY' }
            $rel=$e.Substring($Root.Length+1)
            if (($a -band 0x10) -ne 0) { [void]$dirs.Add($rel); $stack.Push($e) } else { [void]$files.Add($rel) }
        }
    }
    return [pscustomobject]@{files=@($files.ToArray()); dirs=@($dirs.ToArray())}
}
# ---- output (S2-BLD01 order): plain local path -> drive (Fixed / Removable, ready) -> parent: an existing plain directory
#      chain -> only then the state of the output folder itself (ABSENT required; EXISTS / UNKNOWN refused separately).
if (-not (Test-PlainPathString $OutDir)) { throw 'OUTDIR_PATH' }
$OutDir=[IO.Path]::GetFullPath($OutDir).TrimEnd('\')
if (-not (Test-PlainPathString $OutDir)) { throw 'OUTDIR_PATH' }
if (-not (Test-LocalDriveOk $OutDir)) { throw 'OUTDIR_DRIVE' }
$outParent=[IO.Path]::GetDirectoryName($OutDir)
if ([string]::IsNullOrEmpty($outParent) -or ($outParent.Length -gt 3 -and -not (Test-SafeChain $outParent $false))) { throw 'OUTDIR_PARENT_UNSAFE' }
$st=Get-PathStateB $OutDir
if ($st -eq 'EXISTS') { throw 'OUTDIR_EXISTS' }
if ($st -ne 'ABSENT') { throw 'OUTDIR_STATE_UNKNOWN' }
# ---- trusted development inputs: path / drive / chain checked BEFORE any content is read (S2-BLD01)
$bom=(Read-SafeText $BomPath 1048576 'BOM_FILE_UNSAFE') | ConvertFrom-Json
if (@($bom.files).Count -ne 13) { throw 'BOM_COUNT' }
if ($bom.core_commit -ne $CoreCommit) { throw 'BOM_COMMIT' }
if ($null -ne $bom.PSObject.Properties['candidate']) { throw 'CANDIDATE_BOM_REFUSED' }   # PM-E-007: no candidate BOM in any build
$bomPaths=@($bom.files | ForEach-Object { [string]$_.path })
if (@($CoreFixed | Where-Object { $bomPaths -cnotcontains $_ }).Count -gt 0 -or @($bomPaths | Select-Object -Unique).Count -ne 13) { throw 'BOM_FILE_SET' }
$CoreKit=Get-SafeInput $CoreKit $false 'CORE_KIT_UNSAFE'
$Collector=Get-SafeInput $Collector $true 'COLLECTOR_UNSAFE'
if ((Get-Sha $Collector) -ne $CollectorSha) { throw 'COLLECTOR_SHA' }
$SrcDir=Get-SafeInput $SrcDir $false 'SRC_UNSAFE'
foreach($n in $SrcNames) { $s=[IO.Path]::Combine($SrcDir,$n); if ((Get-PathStateB $s) -eq 'ABSENT') { throw ('SRC_MISSING '+$n) }; [void](Get-SafeInput $s $true 'SRC_UNSAFE') }
# ---- S2-R1: the SRUM manifest is validated completely BEFORE anything is created.
$srumRows=@(); $srcRoot=''
$hasManifest=-not [string]::IsNullOrEmpty($SrumManifest); $hasSource=-not [string]::IsNullOrEmpty($SrumSource)
if ($hasManifest -ne $hasSource) { throw 'SRUM_ARGS_INCOMPLETE' }
if ($hasManifest) {
    $mFull=Get-SafeInput $SrumManifest $true 'SRUM_MANIFEST_FILE_UNSAFE'
    if (([IO.FileInfo]::new($mFull)).Length -gt 65536) { throw 'SRUM_MANIFEST_TOO_LARGE' }
    $m=[IO.File]::ReadAllText($mFull) | ConvertFrom-Json
    if ([string]$m.schema -cne 'nikke-launcher-srum-kit-manifest-dev-v1') { throw 'SRUM_MANIFEST_SCHEMA' }
    if (@('synthetic_test','pinned_reference') -cnotcontains [string]$m.purpose) { throw 'SRUM_MANIFEST_PURPOSE' }
    # S5 (review A3-4): synthetic stand-ins never reach a kit by accident: only with the explicit test switch, and then the marker says so
    if (([string]$m.purpose -ceq 'synthetic_test') -and -not $AllowSyntheticSrumForTests) { throw 'SRUM_MANIFEST_SYNTHETIC_REFUSED' }
    if ([string]$m.purpose -ceq 'pinned_reference' -and ([string]$m.srum_commit) -cnotmatch '^[0-9a-f]{40}$') { throw 'SRUM_MANIFEST_COMMIT' }
    $seen=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $mrows=New-Object System.Collections.ArrayList
    # E-RC1-FIX (owner decision): no SRUM A document in any kit; a "documents" key with any entry is refused (an empty list is allowed)
    if ($null -ne $m.PSObject.Properties['documents'] -and @($m.documents | Where-Object { $null -ne $_ }).Count -gt 0) { throw 'SRUM_MANIFEST_DOCUMENT_REFUSED' }
    $list=@(); if ($null -ne $m.PSObject.Properties['executables']) { $list=@($m.executables) }
    foreach($e in $list) {
        $rel=([string]$e.path).Replace('/','\'); $sha=[string]$e.sha256
        if (-not (Test-ManifestRelPath $rel)) { throw 'SRUM_MANIFEST_PATH' }
        if ($rel -match '(?i)^srum\\acquisition(\\|$)') { throw 'SRUM_MANIFEST_SRUM_B_REFUSED' }
        if ($sha -cnotmatch '^[0-9a-f]{64}$') { throw 'SRUM_MANIFEST_HASH_FORM' }
        if (-not $seen.Add($rel)) { throw 'SRUM_MANIFEST_DUPLICATE' }
        if ($SrumRequired -cnotcontains $rel) { throw 'SRUM_MANIFEST_UNKNOWN_EXECUTABLE' }
        [void]$mrows.Add([pscustomobject]@{kind='executables'; rel=$rel; sha256=$sha})
    }
    $exe=@($mrows | Where-Object { $_.kind -eq 'executables' } | ForEach-Object { $_.rel })
    if ($exe.Count -ne $SrumRequired.Count -or @($SrumRequired | Where-Object { $exe -cnotcontains $_ }).Count -gt 0) { throw 'SRUM_MANIFEST_EXECUTABLE_SET' }
    $srcRoot=Get-SafeInput $SrumSource $false 'SRUM_SOURCE_UNSAFE'
    foreach($r in $mrows) {
        $src=[IO.Path]::Combine($srcRoot,$r.rel)
        if (-not (Test-SafeChain $src $true)) { throw ('SRUM_SOURCE_FILE_UNSAFE '+$r.rel) }
        if ((Get-Sha $src) -cne $r.sha256) { throw ('SRUM_SOURCE_MISMATCH '+$r.rel) }
    }
    $srumRows=@($mrows.ToArray())
}
# ---- PM-E-005-R1: build kind normal PREVIEW / PRODUCT, told apart by the launcher's own values (no acceptance profile any more).
$lpSrc=[IO.Path]::Combine($SrcDir,'Start-NikkeDfir.ps1')
# PM-E-005-R1 (review A S-4): owner decision D-P2 (other-credential elevation) is pending -> the launcher's switch must be exactly one literal $false
$dp2Text=[IO.File]::ReadAllText($lpSrc)
if (@([regex]::Matches($dp2Text,'(?im)\$(script:)?SrumBAllowOtherCredential\s*=')).Count -ne 1 -or -not ($dp2Text -cmatch '(?m)^\s*\$script:SrumBAllowOtherCredential=\$false\s')) { throw 'LAUNCHER_DP2_NOT_DECIDED' }
if (-not $ProductBuild -and -not $AcceptanceBuild) {
    # normal PREVIEW (configuration A): SRUM B stays off; a launcher carrying SRUM B pins, an approval id or an acceptance label is refused here
    $pvB=Get-LauncherPinTable $lpSrc 'SrumBBinFiles'
    if (-not ($pvB -is [Collections.IDictionary]) -or $pvB.Count -ne 0 -or [string](Get-LauncherPinTable $lpSrc 'AcceptanceTestLabel') -ne '' -or [string](Get-LauncherPinTable $lpSrc 'SrumBApprovedBuild') -ne '') { throw 'PREVIEW_LAUNCHER_ACCEPTANCE_VALUES_REFUSED' }
    if ([string](Get-LauncherPinTable $lpSrc 'SrumChildPolicy') -cne 'RemoteSigned') { throw 'PREVIEW_LAUNCHER_ACCEPTANCE_VALUES_REFUSED' }   # PM-E-012 review R-01: no approved start method in a normal PREVIEW
}
# ---- PM-E-010 (N02-5): build purpose. REVIEW-ONLY / PREVIEW (default), ACCEPTANCE (structure only: refused until approved values exist), PRODUCT.
if ($AcceptanceBuild -and $ProductBuild) { throw 'BUILD_PURPOSE_CONFLICT' }
if ($AcceptanceBuild) {
    # PM-E-012: the limited real-device acceptance kit. Checked BEFORE anything is created; any doubt -> refused (no relaxed fallback).
    if ($ReviewBannerPendingRights) { throw 'ACCEPTANCE_REVIEW_BANNER_REFUSED' }   # the banner is always part of an acceptance kit
    if ($AllowSyntheticSrumForTests) { throw 'ACCEPTANCE_SYNTHETIC_REFUSED' }
    if ($AcceptanceFixed.Count -ne 3 -or $AcceptanceFileFixed.Count -ne 3 -or $SrumAFixed.Count -ne 4 -or $SrumBFixed.Count -ne 4 -or $SreFixed.Count -ne 5 -or [string]::IsNullOrEmpty($AcceptanceGuiCmdSha)) { throw 'ACCEPTANCE_PINS_NOT_SET' }
    foreach($ap in @([string]$AcceptanceFixed['SrumApprovedBuild'],[string]$AcceptanceFixed['SrumBApprovedBuild'])) { if ($ap -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$') { throw 'ACCEPTANCE_PINS_INVALID' } }
    foreach($v in @($AcceptanceFixed.Values)) { foreach($a in $RetiredAcceptanceValues) { if ([string]::Equals([string]$v,$a,[StringComparison]::OrdinalIgnoreCase)) { throw 'ACCEPTANCE_RETIRED_VALUE_REFUSED' } } }
    foreach($av in @($ApprovalFixed.Values)) { if (-not [string]::IsNullOrEmpty([string]$av) -and (@($AcceptanceFixed.Values) -contains [string]$av)) { throw 'ACCEPTANCE_PRODUCT_VALUE_SHARED' } }
    if (-not $hasManifest -or [string]::IsNullOrEmpty($SreSource) -or [string]::IsNullOrEmpty($SrumBSource) -or [string]::IsNullOrEmpty($GuiSource) -or [string]::IsNullOrEmpty($DocsSource) -or [string]::IsNullOrEmpty($LicenseSource)) { throw 'ACCEPTANCE_INPUT_MISSING' }
    if ($null -ne $bom.PSObject.Properties['candidate']) { throw 'ACCEPTANCE_CANDIDATE_BOM_REFUSED' }
    if ($null -ne $m.PSObject.Properties['review_only'] -or [string]$m.purpose -cne 'pinned_reference') { throw 'ACCEPTANCE_SRUM_NOT_PINNED' }
    $mr=@($srumRows); if ($mr.Count -ne $SrumAFixed.Count) { throw 'ACCEPTANCE_SRUM_SET' }
    foreach($r in $mr) { if ([string]$r.kind -cne 'executables' -or -not $SrumAFixed.Contains([string]$r.rel) -or [string]$SrumAFixed[[string]$r.rel] -cne [string]$r.sha256) { throw 'ACCEPTANCE_SRUM_SET' } }
    foreach($n in $SrcNames) { if (-not $AcceptanceFileFixed.Contains($n) -or (Get-Sha ([IO.Path]::Combine($SrcDir,$n))) -cne [string]$AcceptanceFileFixed[$n]) { throw ('ACCEPTANCE_FILE_MISMATCH '+$n) } }
    if ((Get-Sha $BomPath) -cne $AcceptanceBomSha -or $AcceptanceDocsFixed.Count -ne $DocsNames.Count) { throw 'ACCEPTANCE_FILE_MISMATCH core-bom.json' }   # review R-05
    $la=[IO.Path]::Combine($SrcDir,'Start-NikkeDfir.ps1')
    $expS=[ordered]@{}; foreach($k in $SreFixed.Keys) { $expS[('srum\evaluation\'+$k)]=$SreFixed[$k] }
    $expA=[ordered]@{}; foreach($k in $SrumAFixed.Keys) { $expA[([string]$k).Replace('/','\')]=$SrumAFixed[$k] }
    $tA=Get-LauncherPinTable $la 'SrumKitFiles'; $tS=Get-LauncherPinTable $la 'SreKitFiles'; $tB=Get-LauncherPinTable $la 'SrumBBinFiles'
    if (-not ($tA -is [Collections.IDictionary]) -or -not (Test-SamePinTable $expA $tA)) { throw 'ACCEPTANCE_LAUNCHER_PINS_MISMATCH SrumKitFiles' }
    if (-not ($tS -is [Collections.IDictionary]) -or -not (Test-SamePinTable $expS $tS)) { throw 'ACCEPTANCE_LAUNCHER_PINS_MISMATCH SreKitFiles' }
    if (-not ($tB -is [Collections.IDictionary]) -or -not (Test-SamePinTable $SrumBFixed $tB)) { throw 'ACCEPTANCE_LAUNCHER_PINS_MISMATCH SrumBBinFiles' }
    foreach($k in @('SrumApprovedBuild','SrumBApprovedBuild','AcceptanceTestLabel')) { if ([string](Get-LauncherPinTable $la $k) -cne [string]$AcceptanceFixed[$k]) { throw ('ACCEPTANCE_LAUNCHER_PINS_MISMATCH '+$k) } }
    if ([string](Get-LauncherPinTable $la 'SrumChildPolicy') -cne 'Bypass') { throw 'ACCEPTANCE_LAUNCHER_PINS_MISMATCH SrumChildPolicy' }   # C-1 / C-2 / C-3
    if ([string](Get-LauncherPinTable $la 'SrumL4File') -cne 'srum\Start-NikkeSrumImport.ps1') { throw 'ACCEPTANCE_SRUM_ENTRY_NOT_PINNED' }
    if (-not ([string](Get-LauncherPinTable $la 'LauncherVersion')).Contains('ACCEPTANCE') -or -not ([string](Get-LauncherPinTable $la 'BuildNote')).Contains('一般配布禁止')) { throw 'ACCEPTANCE_LABEL_MISSING Start-NikkeDfir.ps1' }
    $rdHeadA=@([IO.File]::ReadAllLines([IO.Path]::Combine($SrcDir,'README_FIRST_JA.txt'),[Text.Encoding]::UTF8) | Select-Object -First 3) -join "`n"
    if (-not $rdHeadA.Contains('ACCEPTANCE') -or -not $rdHeadA.Contains('一般配布禁止')) { throw 'ACCEPTANCE_LABEL_MISSING README_FIRST_JA.txt' }
}
if ($ProductBuild -and $ReviewBannerPendingRights) { throw 'PRODUCT_REVIEW_BANNER_REFUSED' }
# ---- RC1: build kind. PRODUCT: no synthetic input, SRUM A + SRUM B + SRE all present and equal to the fixed sets above (a manifest's
#      own "pinned_reference" claim is never enough). PREVIEW: development kit, always marked as such.
if ($ProductBuild) {
    if ($AllowSyntheticSrumForTests) { throw 'PRODUCT_SYNTHETIC_REFUSED' }
    if ($SrumAFixed.Count -eq 0 -or $SreFixed.Count -eq 0 -or $ProductFileFixed.Count -ne 4 -or [string]::IsNullOrEmpty([string]$ApprovalFixed['SrumApprovedBuild']) -or [string]::IsNullOrEmpty($ProductVersionFixed)) { throw 'PRODUCT_PINS_NOT_SET' }
    # PM-E-005-R1 (full-feature product): the SRUM B formal set (the four run files + approval id) is REQUIRED; no path values exist any more
    if ($SrumBFixed.Count -ne 4 -or [string]::IsNullOrEmpty([string]$ApprovalFixed['SrumBApprovedBuild'])) { throw 'PRODUCT_PINS_NOT_SET' }
    foreach($rn in $SrumBRetiredNames) { if ($SrumBFixed.Contains($rn)) { throw 'PRODUCT_SRUMB_INSTALLER_IS_RUN_PIN' } }   # the installer is never a run pin
    foreach($bv in @($SrumBFixed.Values)) { if ($RetiredSrumBSha -contains ([string]$bv).ToLowerInvariant()) { throw 'PRODUCT_SRUMB_RETIRED_HASH' } }   # review B S-3
    # E-RC1-FIX (review A S4 / B S2): the formal SRUM B values must have exactly the forms the launcher accepts (else SRUM B would be
    # silently off in a 'full-feature' product): the four run names (exact case), lower-case 64-hex values, approval-id form
    $bk=@($SrumBFixed.Keys | ForEach-Object { [string]$_ })
    if ($bk.Count -ne 4 -or @($SrumBRunNames | Where-Object { $bk -cnotcontains $_ }).Count -gt 0 -or @($bk | Where-Object { [string]$SrumBFixed[$_] -cnotmatch '^[0-9a-f]{64}$' }).Count -gt 0) { throw 'PRODUCT_PINS_INVALID' }
    foreach($ap in @([string]$ApprovalFixed['SrumApprovedBuild'],[string]$ApprovalFixed['SrumBApprovedBuild'])) { if ($ap -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$') { throw 'PRODUCT_PINS_INVALID' } }
    # PM-E-005-R1: no retired acceptance value (test ids, labels, versions, method C paths) ever becomes a formal value
    foreach($v in @([string]$ApprovalFixed['SrumApprovedBuild'],[string]$ApprovalFixed['SrumBApprovedBuild'],$ProductVersionFixed)) { foreach($a in $RetiredAcceptanceValues) { if ($v.Length -gt 0 -and [string]::Equals($v,$a,[StringComparison]::OrdinalIgnoreCase)) { throw 'PRODUCT_ACCEPTANCE_VALUE_REFUSED' } } }
    # E-RC1 F-1 / F-4: a value that looks like a test / preview value never becomes a product value
    foreach($v in @([string]$ApprovalFixed['SrumApprovedBuild'],[string]$ApprovalFixed['SrumBApprovedBuild'],$ProductVersionFixed)) { if ($v -match $ProductTestValue) { throw 'PRODUCT_TEST_VALUE_REFUSED' } }
    # E-RC1 (review B S-2 / S-5): a CANDIDATE BOM or a REVIEW-ONLY SRUM manifest never reaches a product
    if ($null -ne $bom.PSObject.Properties['candidate']) { throw 'PRODUCT_CANDIDATE_BOM_REFUSED' }
    if ($hasManifest -and $null -ne $m.PSObject.Properties['review_only']) { throw 'PRODUCT_REVIEW_ONLY_MANIFEST_REFUSED' }
    # E-RC1-FIX (owner: full-feature RC1): SRUM A, SRE AND SRUM B are all required in a product. A product without SRUM B needs a
    # separate approval and is NOT offered by this builder (no switch); a development PREVIEW may still leave SRUM B out.
    if (-not $hasManifest -or [string]::IsNullOrEmpty($SreSource) -or [string]::IsNullOrEmpty($SrumBSource)) { throw 'PRODUCT_INPUT_MISSING' }
    # PM-E-007: GUI and CLI in one product, with the user documents; the documents must be formally fixed
    if ([string]::IsNullOrEmpty($GuiSource) -or [string]::IsNullOrEmpty($DocsSource)) { throw 'PRODUCT_INPUT_MISSING' }
    if ([string]::IsNullOrEmpty($LicenseSource)) { throw 'PRODUCT_INPUT_MISSING' }   # PM-E-011: LICENSE / notices are in every product
    if ($DocsFixed.Count -ne $DocsNames.Count) { throw 'PRODUCT_PINS_NOT_SET' }
    # PM-E-010: the logo product: the image is required, and only with a confirmed right (the adoption decision alone is not the rights audit)
    if (-not $GuiBannerRightsConfirmed) { throw 'PRODUCT_BANNER_RIGHTS_NOT_CONFIRMED' }
    foreach($av in @($ApprovalFixed.Values)) { if (-not [string]::IsNullOrEmpty([string]$av) -and (@($AcceptanceFixed.Values) -contains [string]$av)) { throw 'PRODUCT_ACCEPTANCE_VALUE_REFUSED' } }
    # E-F07 / G SA-08 / SA-09: launcher, starter, README and the BOM file itself equal the fixed values (one byte changed -> refused)
    foreach($n in $SrcNames) { if (-not $ProductFileFixed.Contains($n) -or (Get-Sha ([IO.Path]::Combine($SrcDir,$n))) -cne [string]$ProductFileFixed[$n]) { throw ('PRODUCT_FILE_MISMATCH '+$n) } }
    if (-not $ProductFileFixed.Contains('core-bom.json') -or (Get-Sha $BomPath) -cne [string]$ProductFileFixed['core-bom.json']) { throw 'PRODUCT_FILE_MISMATCH core-bom.json' }
    # E-F07: the LAUNCHER's own pins (read from its source, never executed) must equal the builder's fixed values, so a product never
    # ships a launcher whose SRUM A / SRE / SRUM B would silently stay disconnected or point at other files
    $lp=[IO.Path]::Combine($SrcDir,'Start-NikkeDfir.ps1')
    $lA=Get-LauncherPinTable $lp 'SrumKitFiles'; $lS=Get-LauncherPinTable $lp 'SreKitFiles'; $lB=Get-LauncherPinTable $lp 'SrumBBinFiles'
    $expS=[ordered]@{}; foreach($k in $SreFixed.Keys) { $expS[('srum\evaluation\'+$k)]=$SreFixed[$k] }
    $expA=[ordered]@{}; foreach($k in $SrumAFixed.Keys) { $expA[([string]$k).Replace('/','\')]=$SrumAFixed[$k] }
    if (-not ($lA -is [Collections.IDictionary]) -or -not (Test-SamePinTable $expA $lA)) { throw 'PRODUCT_LAUNCHER_PINS_MISMATCH SrumKitFiles' }
    if (-not ($lS -is [Collections.IDictionary]) -or -not (Test-SamePinTable $expS $lS)) { throw 'PRODUCT_LAUNCHER_PINS_MISMATCH SreKitFiles' }
    # E-RC1 F-1: the SAME approval id in the launcher and the builder (not only "not empty")
    if ([string](Get-LauncherPinTable $lp 'SrumApprovedBuild') -cne [string]$ApprovalFixed['SrumApprovedBuild']) { throw 'PRODUCT_LAUNCHER_PINS_MISMATCH SrumApprovedBuild' }
    # PM-E-005-R1: the launcher's SRUM B pins = the four RUN files exactly (the installer is never among them) and the same approval id
    # (an empty value would silently leave SRUM B disconnected in a full product)
    if (-not ($lB -is [Collections.IDictionary]) -or -not (Test-SamePinTable $SrumBFixed $lB)) { throw 'PRODUCT_LAUNCHER_PINS_MISMATCH SrumBBinFiles' }
    if ([string](Get-LauncherPinTable $lp 'SrumBApprovedBuild') -cne [string]$ApprovalFixed['SrumBApprovedBuild']) { throw 'PRODUCT_LAUNCHER_PINS_MISMATCH SrumBApprovedBuild' }
    if ([string](Get-LauncherPinTable $lp 'AcceptanceTestLabel') -ne '') { throw 'PRODUCT_ACCEPTANCE_VALUE_REFUSED' }   # JACC2-R1: no acceptance label in a product launcher
    $lpText=([IO.File]::ReadAllText($lp)).Replace('/','\'); foreach($a in @($RetiredAcceptanceValues)+@($RetiredFolderNames)) { if ($lpText -match ('(?i)(?<![A-Za-z0-9_])'+[regex]::Escape($a)+'(?![A-Za-z0-9_])')) { throw 'PRODUCT_ACCEPTANCE_VALUE_REFUSED' } }   # whole token, any prefix incl. \\?\ and '/' (review B S-2; C:\NIKKE_SRUM_ACQ is a prefix of the per-user name)   # PM-E-005-R1: no retired value anywhere in a product launcher
    # PM-E-005-R1: the method C variables are gone from a product launcher (a leftover would mean a mixed build)
    $tkM=$null; $erM=$null; $astM=[Management.Automation.Language.Parser]::ParseFile($lp,[ref]$tkM,[ref]$erM)
    if (@($astM.FindAll({ param($x) $x -is [Management.Automation.Language.VariableExpressionAst] -and @('SrumBBinFolder','SrumBSetupLeaf') -contains ([string]$x.VariablePath.UserPath -replace '^(?i)script:','') },$true)).Count -gt 0) { throw 'PRODUCT_LAUNCHER_METHOD_C_REFUSED' }
    # E-RC1-FIX (owner decision): no SRUM A document table in a product launcher (the parser finds every reference, any spelling)
    $tkD=$null; $erD=$null; $astD=[Management.Automation.Language.Parser]::ParseFile($lp,[ref]$tkD,[ref]$erD)
    if (@($astD.FindAll({ param($x) $x -is [Management.Automation.Language.VariableExpressionAst] -and [string]::Equals(([string]$x.VariablePath.UserPath -replace '^(?i)script:',''),'SrumDocFiles',[StringComparison]::OrdinalIgnoreCase) },$true)).Count -gt 0) { throw 'PRODUCT_LAUNCHER_DOCS_REFUSED' }
    # E-RC1 F-3: the entry the launcher really starts is one of the pinned executables
    $l4e=[string](Get-LauncherPinTable $lp 'SrumL4File'); if ($l4e -cne 'srum\Start-NikkeSrumImport.ps1' -or -not $expA.Contains($l4e)) { throw 'PRODUCT_SRUM_ENTRY_NOT_PINNED' }   # review B N-3: the L4 entry itself
    # E-RC1 F-4: one formal version name in the launcher, README and starter; no PREVIEW / REVIEW-ONLY name
    if ([string](Get-LauncherPinTable $lp 'LauncherVersion') -cne $ProductVersionFixed) { throw 'PRODUCT_VERSION_MISMATCH Start-NikkeDfir.ps1' }
    $rdHead=@([IO.File]::ReadAllLines([IO.Path]::Combine($SrcDir,'README_FIRST_JA.txt'),[Text.Encoding]::UTF8) | Select-Object -First 3) -join "`n"
    if (-not $rdHead.Contains($ProductVersionFixed) -or $rdHead -match '(?i)PREVIEW|REVIEW-ONLY') { throw 'PRODUCT_VERSION_MISMATCH README_FIRST_JA.txt' }
    $cmdHead=@([IO.File]::ReadAllLines([IO.Path]::Combine($SrcDir,'NIKKE_DFIRを起動.cmd'),[Text.Encoding]::UTF8) | Where-Object { $_ -match '(?i)integrated launcher' })
    if ($cmdHead.Count -ne 1 -or -not $cmdHead[0].Contains($ProductVersionFixed) -or $cmdHead[0] -match '(?i)PREVIEW|REVIEW-ONLY') { throw 'PRODUCT_VERSION_MISMATCH NIKKE_DFIRを起動.cmd' }
    if ([string]$m.purpose -cne 'pinned_reference') { throw 'PRODUCT_SRUM_NOT_PINNED' }
    # E-RC1 F-2 / E-RC1-FIX: the real SRUM A file set = the four executables in $SrumAFixed, nothing else (no document)
    $mr=@($srumRows); if ($mr.Count -ne $SrumAFixed.Count) { throw 'PRODUCT_SRUM_SET' }
    foreach($r in $mr) { if ([string]$r.kind -cne 'executables' -or -not $SrumAFixed.Contains([string]$r.rel) -or [string]$SrumAFixed[[string]$r.rel] -cne [string]$r.sha256) { throw 'PRODUCT_SRUM_SET' } }
}
# ---- RC1: SRE-5 modules (optional in a preview, required in a product build): exactly the five names, checked before anything is created
$sreRows=@()
if (-not [string]::IsNullOrEmpty($SreSource)) {
    $seRoot=Get-SafeInput $SreSource $false 'SRE_SOURCE_UNSAFE'
    foreach($n in $SreNames) {
        $s=[IO.Path]::Combine($seRoot,$n)
        if (-not (Test-SafeChain $s $true)) { throw ('SRE_SOURCE_FILE_UNSAFE '+$n) }
        $h=Get-Sha $s
        if (($ProductBuild -or $AcceptanceBuild) -and ([string]$SreFixed[$n] -cne $h)) { throw ('SRE_SOURCE_MISMATCH '+$n) }   # PM-E-012 review R-02: ACCEPTANCE too
        $sreRows+=[pscustomobject]@{name=$n; src=$s; sha256=$h}
    }
}
# RC1 (review A3-S6): srum\evaluation\ belongs to the SRE modules only, with or without -SreSource
foreach($r in $srumRows) { if ([string]$r.rel -match '(?i)^srum\\evaluation(\\|$)') { throw 'SRUM_MANIFEST_SRE_OVERLAP' } }
# ---- S4 / PM-E-005-R1: SRUM B (optional in a PREVIEW, required in a PRODUCT): exactly the four run files of the J-005 portable contract, each
#      equal to the FORMAL table (PM-E-007: preview and product alike); a source that holds the retired installer is refused;
#      checked before anything is created
$srumBRows=@()
if (-not [string]::IsNullOrEmpty($SrumBSource)) {
    $bRun=$SrumBFixed
    $bKeys=@($bRun.Keys | ForEach-Object { [string]$_ })
    if ($bKeys.Count -ne 4 -or @($SrumBRunNames | Where-Object { $bKeys -cnotcontains $_ }).Count -gt 0) { throw 'SRUMB_TABLE_INVALID' }
    $sbRoot=Get-SafeInput $SrumBSource $false 'SRUMB_SOURCE_UNSAFE'
    foreach($rn in $SrumBRetiredNames) { if ((Get-PathStateB ([IO.Path]::Combine($sbRoot,$rn))) -ne 'ABSENT') { throw ('SRUMB_SOURCE_RETIRED_FILE '+$rn) } }
    foreach($n in $SrumBRunNames) {
        $s=[IO.Path]::Combine($sbRoot,$n)
        if (-not (Test-SafeChain $s $true)) { throw ('SRUMB_SOURCE_FILE_UNSAFE '+$n) }
        if ((Get-Sha $s) -cne [string]$bRun[$n]) { throw ('SRUMB_SOURCE_MISMATCH '+$n) }
        $srumBRows+=[pscustomobject]@{name=[string]$n; src=$s; sha256=[string]$bRun[$n]; role='run'}
    }
}
# ---- PM-E-007: GUI files and user documents (optional in a PREVIEW, required in a PRODUCT), checked before anything is created
$guiRows=@()
if (-not [string]::IsNullOrEmpty($GuiSource)) {
    $gRoot=Get-SafeInput $GuiSource $false 'GUI_SOURCE_UNSAFE'
    $gSet=[ordered]@{}; foreach($k in $GuiFixed.Keys) { $gSet[$k]=$GuiFixed[$k] }
    if ($GuiBannerRightsConfirmed -or $AcceptanceBuild -or ($ReviewBannerPendingRights -and -not $ProductBuild)) { $gSet[$GuiBannerRel]=$GuiBannerSha }   # PM-E-010; PM-E-012: always in ACCEPTANCE
    if ($AcceptanceBuild) { $gSet['gui\NIKKE_DFIR_GUIを起動.cmd']=$AcceptanceGuiCmdSha }   # PM-E-012 EP-GUI (acceptance only)
    foreach($k in $gSet.Keys) {
        $s=[IO.Path]::Combine($gRoot,$k)
        if (-not (Test-SafeChain $s $true)) { throw ('GUI_SOURCE_FILE_UNSAFE '+$k) }
        if ((Get-Sha $s) -cne [string]$gSet[$k]) { throw ('GUI_SOURCE_MISMATCH '+$k) }
        $guiRows+=[pscustomobject]@{rel=[string]$k; src=$s; sha256=[string]$gSet[$k]}
    }
}
$docRows=@()
if (-not [string]::IsNullOrEmpty($DocsSource)) {
    $dRoot=Get-SafeInput $DocsSource $false 'DOCS_SOURCE_UNSAFE'
    foreach($n in $DocsNames) {
        $s=[IO.Path]::Combine($dRoot,$n)
        if (-not (Test-SafeChain $s $true)) { throw ('DOCS_SOURCE_FILE_UNSAFE '+$n) }
        $h=Get-Sha $s
        if ($ProductBuild -and ([string]$DocsFixed[$n] -cne $h)) { throw ('DOCS_SOURCE_MISMATCH '+$n) }
        if ($AcceptanceBuild -and ([string]$AcceptanceDocsFixed[$n] -cne $h)) { throw ('DOCS_SOURCE_MISMATCH '+$n) }   # PM-E-012 review R-04
        $docRows+=[pscustomobject]@{rel=('docs\'+$n); src=$s; sha256=$h}
    }
}
# ---- PM-E-011: license files (exact names, exact G hashes in every build), kit root
$licRows=@()
if (-not [string]::IsNullOrEmpty($LicenseSource)) {
    $lRoot=Get-SafeInput $LicenseSource $false 'LICENSE_SOURCE_UNSAFE'
    foreach($n in $LicenseFixed.Keys) {
        $s=[IO.Path]::Combine($lRoot,$n)
        if (-not (Test-SafeChain $s $true)) { throw ('LICENSE_SOURCE_FILE_UNSAFE '+$n) }
        if ((Get-Sha $s) -cne [string]$LicenseFixed[$n]) { throw ('LICENSE_SOURCE_MISMATCH '+$n) }
        $licRows+=[pscustomobject]@{rel=[string]$n; src=$s; sha256=[string]$LicenseFixed[$n]}
    }
    if (@($guiRows | Where-Object { [string]$_.rel -ceq $GuiBannerRel }).Count -gt 0) {   # PM-E-012: the banner never travels without its notice
        foreach($n in $BannerNoticeFixed.Keys) {
            $s=[IO.Path]::Combine($lRoot,$n)
            if (-not (Test-SafeChain $s $true)) { throw ('LICENSE_SOURCE_FILE_UNSAFE '+$n) }
            if ((Get-Sha $s) -cne [string]$BannerNoticeFixed[$n]) { throw ('LICENSE_SOURCE_MISMATCH '+$n) }
            $licRows+=[pscustomobject]@{rel=[string]$n; src=$s; sha256=[string]$BannerNoticeFixed[$n]}
        }
    }
} elseif (@($guiRows | Where-Object { [string]$_.rel -ceq $GuiBannerRel }).Count -gt 0) { throw 'BANNER_NOTICE_SOURCE_MISSING' }   # PM-E-012
# ---- PM-K-001 K-P06: a PRODUCT is refused while any shipped text still calls the build a preview / review-only / candidate build
if ($ProductBuild) {
    $pdr=Get-ProductDisplayRefusal ([IO.Path]::Combine($SrcDir,'Start-NikkeDfir.ps1')) (@([IO.Path]::Combine($SrcDir,'README_FIRST_JA.txt'))+@($guiRows | ForEach-Object { [string]$_.src })+@($docRows | ForEach-Object { [string]$_.src }))
    if (-not [string]::IsNullOrEmpty($pdr)) { throw $pdr }
}
# ---- work folder: the output parent chain again, then the output folder, then "<kit>.partial", one level at a time
$kit=[IO.Path]::Combine($OutDir,'NIKKE-DFIR-Toolkit')
$partial=$kit+'.partial'
if ($outParent.Length -gt 3 -and -not (Test-SafeChain $outParent $false)) { throw 'OUTDIR_PARENT_UNSAFE' }
$st=Get-PathStateB $OutDir; if ($st -eq 'EXISTS') { throw 'OUTDIR_EXISTS' }; if ($st -ne 'ABSENT') { throw 'OUTDIR_STATE_UNKNOWN' }
[void][IO.Directory]::CreateDirectory($OutDir)
if (-not (Test-SafeChain $OutDir $false)) { throw 'OUTDIR_UNSAFE' }
$ps=Get-PathStateB $partial; if ($ps -eq 'EXISTS') { throw 'PARTIAL_EXISTS' }; if ($ps -ne 'ABSENT') { throw 'PARTIAL_STATE_UNKNOWN' }
[void][IO.Directory]::CreateDirectory($partial)
if (-not (Test-SafeChain $partial $false)) { throw 'PARTIAL_UNSAFE' }
$rows=New-Object System.Collections.ArrayList
foreach($f in $bom.files) {
    $rel=([string]$f.path).Replace('/','\')
    $src=[IO.Path]::Combine($CoreKit,$rel)
    if ((Get-PathStateB $src) -eq 'ABSENT') { throw ('CORE_MISSING '+$rel) }
    if (-not (Test-SafeChain $src $true)) { throw ('CORE_SOURCE_UNSAFE '+$rel) }
    if ((Get-Sha $src) -ne $f.sha256 -or (Get-Blob $src) -ne $f.blob) { throw ('CORE_SOURCE_MISMATCH '+$rel) }
    [void](New-DstDir $partial ([IO.Path]::GetDirectoryName($rel)))
    $dst=[IO.Path]::Combine($partial,$rel)
    if (-not (Test-SafeChain $src $true)) { throw ('CORE_SOURCE_UNSAFE '+$rel) }
    Copy-ToKit $src $dst
    if ((Get-Sha $dst) -ne $f.sha256 -or (Get-Blob $dst) -ne $f.blob) { throw ('CORE_COPY_MISMATCH '+$rel) }
    [void]$rows.Add([pscustomobject]@{path=$rel; sha256=$f.sha256; source_ok=$true; copy_ok=$true})
}
if (-not (Test-SafeChain $Collector $true)) { throw 'COLLECTOR_UNSAFE' }
Copy-ToKit $Collector ([IO.Path]::Combine($partial,'NIKKE-B0-Collect.ps1'))
if ((Get-Sha ([IO.Path]::Combine($partial,'NIKKE-B0-Collect.ps1'))) -ne $CollectorSha) { throw 'COLLECTOR_COPY_SHA' }
foreach($n in $SrcNames) {
    $s=[IO.Path]::Combine($SrcDir,$n)
    if (-not (Test-SafeChain $s $true)) { throw 'SRC_UNSAFE' }
    Copy-ToKit $s ([IO.Path]::Combine($partial,$n))
}
foreach($r in $srumRows) {
    # source re-checked right before the copy (attributes + SHA-256); the copy never overwrites and is re-hashed
    $src=[IO.Path]::Combine($srcRoot,$r.rel)
    if (-not (Test-SafeChain $src $true) -or (Get-Sha $src) -cne $r.sha256) { throw ('SRUM_SOURCE_CHANGED '+$r.rel) }
    [void](New-DstDir $partial ([IO.Path]::GetDirectoryName($r.rel)))
    $dst=[IO.Path]::Combine($partial,$r.rel)
    Copy-ToKit $src $dst
    if ((Get-Sha $dst) -cne $r.sha256) { throw ('SRUM_COPY_MISMATCH '+$r.rel) }
    [void]$rows.Add([pscustomobject]@{path=$r.rel; sha256=$r.sha256; source_ok=$true; copy_ok=$true})
}
foreach($b in $srumBRows) {
    if (-not (Test-SafeChain $b.src $true) -or (Get-Sha $b.src) -cne $b.sha256) { throw ('SRUMB_SOURCE_CHANGED '+$b.name) }
    [void](New-DstDir $partial 'srumb')
    $dst=[IO.Path]::Combine($partial,'srumb',$b.name)
    Copy-ToKit $b.src $dst
    if ((Get-Sha $dst) -cne $b.sha256) { throw ('SRUMB_COPY_MISMATCH '+$b.name) }
    [void]$rows.Add([pscustomobject]@{path=('srumb\'+$b.name); sha256=$b.sha256; source_ok=$true; copy_ok=$true})
}
$synthNote=''; if ($hasManifest -and ([string]$m.purpose -ceq 'synthetic_test')) { $synthNote="CONTAINS SYNTHETIC SRUM TEST STAND-INS (not SRUM code).`r`n" }
if (-not $ProductBuild -and -not $AcceptanceBuild -and @($srumBRows).Count -gt 0) { $synthNote=$synthNote+"CONTAINS SRUM B RUN FILES (the SRUM B table of this builder; the launcher's SRUM B pins / approval stay empty, so SRUM B is off; this builder never sets them; not an approval).`r`n" }
foreach($e in $sreRows) {
    if (-not (Test-SafeChain $e.src $true) -or (Get-Sha $e.src) -cne $e.sha256) { throw ('SRE_SOURCE_CHANGED '+$e.name) }
    [void](New-DstDir $partial 'srum\evaluation')
    $dst=[IO.Path]::Combine($partial,'srum','evaluation',$e.name)
    Copy-ToKit $e.src $dst
    if ((Get-Sha $dst) -cne $e.sha256) { throw ('SRE_COPY_MISMATCH '+$e.name) }
    [void]$rows.Add([pscustomobject]@{path=('srum\evaluation\'+$e.name); sha256=$e.sha256; source_ok=$true; copy_ok=$true})
}
foreach($e in (@($guiRows)+@($docRows)+@($licRows))) {   # PM-E-011: + license files
    # PM-E-007: source re-checked right before the copy; destination folders one level at a time; never overwrites; the copy re-hashed
    if (-not (Test-SafeChain $e.src $true) -or (Get-Sha $e.src) -cne $e.sha256) { throw ('EXTRA_SOURCE_CHANGED '+$e.rel) }
    [void](New-DstDir $partial ([IO.Path]::GetDirectoryName($e.rel)))
    $dst=[IO.Path]::Combine($partial,$e.rel)
    Copy-ToKit $e.src $dst
    if ((Get-Sha $dst) -cne $e.sha256) { throw ('EXTRA_COPY_MISMATCH '+$e.rel) }
    [void]$rows.Add([pscustomobject]@{path=$e.rel; sha256=$e.sha256; source_ok=$true; copy_ok=$true})
}
if (-not $ProductBuild) {
    if (@($guiRows | Where-Object { [string]$_.rel -ceq $GuiBannerRel }).Count -gt 0 -and -not $GuiBannerRightsConfirmed) { $synthNote=$synthNote+"CONTAINS gui\assets\banner.png FOR REVIEW ONLY: the owner adopted the logo, the rights audit is PENDING; not a distribution approval.`r`n" }   # PM-E-010
    if ($AcceptanceBuild) {
        $synthNote=$synthNote+("ACCEPTANCE BUILD ({0}; SRUM A {1}; SRUM B {2}): limited real-device acceptance only (the approval record is kept outside this kit; this marker is not an approval; real-device execution needs its own approval). The SRUM start method is the process-only Bypass (C-1 / C-2 / C-3); the GUI starter is the EP-GUI form. The acceptance ids are not a general-distribution approval.`r`n" -f $AcceptanceFixed['AcceptanceTestLabel'],$AcceptanceFixed['SrumApprovedBuild'],$AcceptanceFixed['SrumBApprovedBuild'])
        $mHead="ACCEPTANCE - NOT FOR DISTRIBUTION.`r`nNIKKE DFIR Toolkit v1.0 RC1 limited real-device acceptance kit. Not a release; not a product; do not share outside the approved acceptance.`r`n"
    } else {
    $synthNote=$synthNote+"PREVIEW BUILD: not a release.`r`n"
$mHead="PREVIEW - NOT FOR DISTRIBUTION.`r`nIntegrated launcher U0.1 preview for synthetic tests only. Not a release; do not share.`r`n"
    }
Write-NewFile ([IO.Path]::Combine($partial,$MarkerName)) ($mHead+$synthNote)
}   # E-F07: a PRODUCT kit carries no PREVIEW marker (and no synthetic input, refused above)
# ---- final listing (one level at a time) and the expected file set; SHA256SUMS.txt (ordinal sort, '/' paths, every file
#      except itself) created new
if ($ProductBuild) { foreach($n in $SrcNames) { if ((Get-Sha ([IO.Path]::Combine($partial,$n))) -cne [string]$ProductFileFixed[$n]) { throw ('PRODUCT_COPY_MISMATCH '+$n) } } }   # review A1-S3
$expected=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach($p in $CoreFixed) { [void]$expected.Add($p.Replace('/','\')) }
[void]$expected.Add('NIKKE-B0-Collect.ps1'); foreach($n in $SrcNames) { [void]$expected.Add($n) }; if (-not $ProductBuild) { [void]$expected.Add($MarkerName) }
foreach($r in $srumRows) { [void]$expected.Add([string]$r.rel) }
foreach($b in $srumBRows) { [void]$expected.Add('srumb\'+$b.name) }
foreach($e in $sreRows) { [void]$expected.Add('srum\evaluation\'+$e.name) }
foreach($e in (@($guiRows)+@($docRows)+@($licRows))) { [void]$expected.Add([string]$e.rel) }   # PM-E-007, PM-E-011
$expDirs=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach($p in $expected) { $d=[IO.Path]::GetDirectoryName($p); while (-not [string]::IsNullOrEmpty($d)) { [void]$expDirs.Add($d); $d=[IO.Path]::GetDirectoryName($d) } }
$tree=Get-SafeTree $partial
$actual=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach($f in $tree.files) { [void]$actual.Add($f) }
if ($actual.Count -ne @($tree.files).Count -or -not $actual.SetEquals($expected) -or @($tree.dirs | Where-Object { -not $expDirs.Contains($_) }).Count -gt 0) { throw 'KIT_FILE_SET' }
$files=[string[]]@($tree.files)
[Array]::Sort($files,[StringComparer]::Ordinal)
$lines=New-Object System.Collections.ArrayList
foreach($r in $files) {
    $fp=[IO.Path]::Combine($partial,$r)
    if (-not (Test-SafeChain $fp $true)) { throw 'TREE_UNSAFE_ENTRY' }
    [void]$lines.Add((Get-Sha $fp)+'  '+$r.Replace('\','/'))
}
Write-NewFile ([IO.Path]::Combine($partial,'SHA256SUMS.txt')) (($lines -join "`r`n")+"`r`n")
# ---- finish: the work folder and the output chain again, the kit name confirmed ABSENT, then the one rename
if (-not (Test-SafeChain $partial $false)) { throw 'PARTIAL_UNSAFE' }
$ks=Get-PathStateB $kit; if ($ks -ne 'ABSENT') { throw 'KIT_NAME_NOT_ABSENT' }
[IO.Directory]::Move($partial,$kit)
$rows | Format-Table -AutoSize | Out-String | Write-Output
if ($ProductBuild) { Write-Output ('PRODUCT KIT (fixed sets; release still needs the owner''s approval): '+$kit) } else { Write-Output ('PREVIEW KIT (REVIEW-ONLY, not a release): '+$kit) }
Write-Output ('SRUM files: '+@($srumRows).Count+' (launcher pins unchanged: SRUM stays disabled)')
Write-Output ('SHA256SUMS.txt sha256: '+(Get-Sha ([IO.Path]::Combine($kit,'SHA256SUMS.txt'))))
