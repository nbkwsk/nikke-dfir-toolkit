# THIRD-PARTY NOTICES

This project, "NIKKE DFIR Toolkit", is licensed under the MIT License (see `LICENSE`).
The MIT License applies only to material that the project's copyright holder can license.
The third-party materials listed below remain under their own terms; the MIT License does not replace or override those terms.

---

## 1. Third-party code included in this distribution (notice required)

### 1.1 SuperFastHash (Paul Hsieh)

- **Used in:** `parser/src/CodeCache.psm1`, function `Get-NikkeSuperFastHash`
- **What it is:** a PowerShell translation of `base/third_party/superfasthash/superfasthash.c` as distributed in the Chromium project
  (https://chromium.googlesource.com/chromium/src/+/main/base/third_party/superfasthash/)
- **Original author:** Paul Hsieh (http://www.azillionmonkeys.com/qed/hash.html)
- **License:** Paul Hsieh OLD BSD license (reproduced below). The author offers this code under more than one license, only one of which applies at a time; this project uses the Paul Hsieh OLD BSD license.
- **This function is not covered by the MIT License of this project.**
- The name of Paul Hsieh appears here only for attribution. It does not imply endorsement.

```
Paul Hsieh OLD BSD license

Copyright (c) 2010, Paul Hsieh
All rights reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:

* Redistributions of source code must retain the above copyright notice, this
  list of conditions and the following disclaimer.
* Redistributions in binary form must reproduce the above copyright notice, this
  list of conditions and the following disclaimer in the documentation and/or
  other materials provided with the distribution.
* Neither my name, Paul Hsieh, nor the names of any other contributors to the
  code use may not be used to endorse or promote products derived from this
  software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

---

## 2. Third-party data referenced by this project

### 2.1 WormW / ARTEX Analysis: nikke_malware_analysis

- **Source:** https://github.com/WormW/nikke_malware_analysis
- **Copyright:** Copyright (c) 2026 ARTEX Analysis
- **License of the report text and IOC data:** Creative Commons Attribution 4.0 International (CC BY 4.0), https://creativecommons.org/licenses/by/4.0/
  (The code in that repository is under the MIT License. Within the scope examined by this project's license audit, that code was not found in this project.)
- **How it is used:** cited as a source for rule entries in `assess/config/ioc-ledger.json`. Where an indicator value from this source appears in this project's documents, it is reproduced as a fact. The report text is not intentionally reproduced.
- **Changes:** facts are restated in this project's own words.
- This use does not imply endorsement by ARTEX Analysis or WormW.

### 2.2 Other public sources (cited by URL; informational)

The rule ledger and design documents cite the following public sources. The project intends to use only short individual facts (such as file names, log strings, domains, and IP addresses), restated in its own words; it does not intentionally reproduce the text of these sources. These sources are not covered by this project's MIT License.

- MotherSphere, gist "NIKKE PC launcher compromise (November 2026)": https://gist.github.com/MotherSphere/d6c049a09ba8ac3085c51ee9df24a4e5 (no license stated by the author)
- SpringZali, nikke-launcher-triage: https://github.com/SpringZali/nikke-launcher-triage (the `community/` reports are excluded from that repository's license; their content is not used by this project)
- Official notice on the NIKKE Japanese website (cited by URL only)
- Microsoft Learn documentation (cited by URL only)

---

## 3. References (informational; no code included, except as noted below)

The following public specifications and source files were read as references when this project's own code was written. Apart from the exception below, they were consulted as references only; within the scope examined by this project's license audit, and to the project's knowledge, no code copied from them is included.

- **Exception (SuperFastHash):** the function `Get-NikkeSuperFastHash` in `parser/src/CodeCache.psm1` is not a reference-only use. It is a PowerShell translation of third-party code (`base/third_party/superfasthash/superfasthash.c` as distributed in the Chromium project). It is described in section 1.1 and is under the Paul Hsieh OLD BSD license reproduced there, not under the MIT License of this project.

References:

- google/leveldb (BSD-3-Clause): log format, CRC32C, write batch, varint coding
- Chromium (BSD-3-Clause): simple disk cache format, generated code cache, transport security persister, local storage
- Microsoft Extensible Storage Engine (ESE / Jet) API documentation, used through the Windows-provided `esent.dll`

---

## 4. Operating system components (not redistributed; informational)

At run time, this project uses components that are part of Windows. They are not included in or redistributed with this project, and they are governed by the Windows license terms. See `DEPENDENCIES.md`.

---

## 5. Images

Images included in this distribution, if any, are described in a separate notice. They are not covered by the MIT License unless that notice says otherwise.

---

## 6. Trademarks and affiliation

This is an unofficial tool. It is not affiliated with, endorsed by, or sponsored by the developer or publisher of "GODDESS OF VICTORY: NIKKE" (勝利の女神：NIKKE).
"NIKKE", "GODDESS OF VICTORY: NIKKE", and "勝利の女神：NIKKE" are trademarks or copyrighted works of their respective owners. They are used in this project only to identify the software that this tool investigates.
