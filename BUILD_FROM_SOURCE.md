# NIKKE DFIR Toolkit v1.0 RC1 — building a development kit from this source tree

Status: public source of NIKKE DFIR Toolkit v1.0 RC1. The official distribution (PRODUCT) is `NIKKE-DFIR-Toolkit-v1.0-RC1.zip` on the GitHub Releases page
https://github.com/nbkwsk/nikke-dfir-toolkit/releases/tag/v1.0-rc1 ; its SHA-256 is published on that page and in the separate SHA256SUMS.txt asset. A kit built from this tree is a
development kit (PREVIEW), not the official PRODUCT. This is an unofficial tool. The project is licensed under the MIT
License (see LICENSE); third-party material keeps its own terms (see THIRD_PARTY_NOTICES.md, DEPENDENCIES.md and
BANNER_NOTICE.md).

Requirements: 64-bit Windows PowerShell 5.1, a standard (non-elevated) user, a local NTFS folder, no network.

Build a development (PREVIEW) kit (from the tree root, with an empty, not yet existing output folder):

    powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File tools\New-PreviewKit.ps1 ^
      -OutDir <new folder> -SrcDir launcher -CoreKit . -BomPath build\core-bom.json ^
      -Collector collector\NIKKE-B0-Collect.ps1 -SrumManifest build\manifest-e9179d7d.json -SrumSource . ^
      -SreSource srum\evaluation -SrumBSource srum\acquisition\vss -GuiSource . -DocsSource docs\user -LicenseSource . ^
      -ReviewBannerPendingRights

- Absolute paths are recommended for every argument.
- `-LicenseSource .` copies LICENSE, THIRD_PARTY_NOTICES.md and DEPENDENCIES.md to the kit root (each must equal the pinned
  hash in the builder), and BANNER_NOTICE.md whenever the banner image is in the kit.
- With `-GuiSource`, the builder copies gui\assets\banner.png into the kit (builder setting `$GuiBannerRightsConfirmed`), and
  `-LicenseSource` is then required for BANNER_NOTICE.md. `-ReviewBannerPendingRights` is accepted for a development kit but has
  no further effect in this builder.
- `-ProductBuild` is refused when run from this tree: the builder accepts only the formally fixed PRODUCT launcher / starter / README
  (with the approved ids and version name), which are not part of this tree. This tree therefore cannot reproduce a ZIP that is
  byte-identical to the official PRODUCT.
- `-AcceptanceBuild` builds only from the acceptance-only launcher sources of an approved limited acceptance; those sources are
  not part of this tree.
- The builder copies only the pinned files. The tests\ folders are never copied into a kit. The tree holds no unapproved
  execution-policy starter.
- The tests in this tree are the component tests that do not need files outside the tree. Some internal tests and the
  integration harnesses are not included, so this tree does not reproduce every internal test.
- The old stand-alone collector kit tools and records (`collector/dist`) are internal development files and are not in this
  tree; the RC1 kit is built only with `tools/New-PreviewKit.ps1` as above. The stand-alone collector starter (v0.2.1-rc2:
  `Start-NikkeB0.ps1`, its `.cmd`, README and `SHA256SUMS.txt`) is not in this tree; the collector of this tree (v0.2.1-rc3)
  is used only through the RC1 kit.
