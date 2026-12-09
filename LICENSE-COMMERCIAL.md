# SealKiln Commercial & Open-Core Licensing Policy

Copyright (c) 2026 yangdw2024. All rights reserved.

## Dual-Licensing Summary

SealKiln follows an **Open-Core + Dual-License** model:

1. **Community / Open-Source Edition (`LICENSE` — GNU AGPL-3.0-or-later)**
   - Free to study, audit, self-host, and contribute to under the terms of the GNU Affero General Public License v3.0.
   - Covers the core engine: SQLite WAL state machine, host LLM budget proxy, hardened Docker sandbox runner, two-stage sealed delivery gateway, starter SKUs (`doc_format_gbt`, `pdf_to_excel`), standard channel adapters, and red-team test suite.
   - **Network Copyleft Rule**: If you modify SealKiln and operate it as a network service (including paid fulfillment storefronts, agency backends, or hosted SaaS), AGPLv3 requires you to make the complete corresponding source code of your modified system available under AGPLv3.

2. **Commercial License & Closed-Source Extensions (`SealKiln-Pro`)**
   - Required if you want to embed, white-label, or operate a modified SealKiln instance commercially **without** releasing your proprietary recipes, prompts, pricing engines, or private channel integrations under AGPLv3.
   - Private high-margin vertical SKU recipe packs, multi-tenant SaaS orchestration, and managed enterprise hosting remain closed-source commercial offerings.

## Contact for Commercial Licensing

- GitHub: `@yangdw2024`
- Email: `yangdw2021@gmail.com`
