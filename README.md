# SEC//SCAN

**Passive web security and vulnerability assessment utility with real-time scan streaming.**

![Status](https://img.shields.io/badge/Status-Live-16A34A?style=for-the-badge)
![Stack](https://img.shields.io/badge/Stack-React%2019%20%7C%20Vite%20%7C%20FastAPI-2B2B2B?style=for-the-badge)
![License](https://img.shields.io/badge/License-Proprietary%20%2F%20Closed--Source-B91C1C?style=for-the-badge)

**Live Demo:** [https://sec-scan.codewhix.lol](https://sec-scan.codewhix.lol)

> [!IMPORTANT]
> **Proprietary & Closed-Source Notice**
>
> **SEC//SCAN is closed-source, proprietary software.** No application source code, backend endpoints, tokens, or internal security thresholds are hosted here. This repository serves strictly as a **public overview, documentation hub, and issue tracker**.

---

## What SEC//SCAN Does

- **Passive Website Security Assessment:** Runs non-intrusive, scored security posture checks across publicly exposed web configurations without performing active exploitation.
- **Real-Time Scan Streaming (SSE):** Streams assessment progress and check results live to the browser via Server-Sent Events (SSE).
- **SSRF & DNS-Rebinding Safeguards:** Enforces built-in Server-Side Request Forgery (SSRF) protection and DNS-rebinding defenses before and during target inspection.
- **Per-IP Rate Limiting & Abuse Protection:** Protects service availability with per-IP daily rate limiting and automated abuse mitigation controls.
- **Modern Bento UI & Async Engine:** Pairs a responsive bento-style frontend built with **React 19** and **Vite** with an asynchronous **FastAPI** backend engine.
- **Automated Test Coverage:** Validated with automated test suites to help ensure consistent check behavior and reliability.

---

## Scope & Safe Use Notice

> [!NOTE]
> **Passive & Authorized Assessment Only**
>
> All checks performed by SEC//SCAN are **strictly passive** and designed for **authorized security assessment and educational visibility**. Do not submit targets you do not own or lack permission to inspect.

---

## Issues & Inquiries

- **Bug Reports & Feature Requests:** Open an issue in this repository's **Issues** tab describing the observed behavior (avoid posting sensitive targets, tokens, or private logs).
- **Inquiries:** Reach out to **codewhix** via GitHub (`@codewhixdev-bit`).

---

© 2026 codewhix. All rights reserved.
