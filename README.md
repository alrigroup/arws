<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://cdn.alrigroup.com/alrigroup_full-h-white.png">
    <source media="(prefers-color-scheme: light)" srcset="https://cdn.alrigroup.com/alrigroup_full-h-black.png">
    <img alt="ALRI Group" src="https://cdn.alrigroup.com/alrigroup_full-h-white.png" width="120">
  </picture>
</p>

<h1 align="center">ARWS</h1>
<p align="center"><strong>High-Performance Reverse Proxy, Load Balancer & Stream Proxy</strong></p>
<p align="center">
  <a href="https://github.com/alrigroup/alrios"><img alt="ALRIOS" src="https://img.shields.io/badge/Powered%20by-ALRIOS-blue?style=flat-square" /></a>
  <img alt="Language" src="https://img.shields.io/badge/language-C-00599C?style=flat-square" />
  <img alt="License" src="https://img.shields.io/badge/license-ARGLP-green?style=flat-square" />
</p>

---

> **Company:** ALRI Group | **Division:** ALRI Development | **Team:** Core Infrastructure | **Lead:** @alexsanderalri | **License:** ARGLP

## Overview

**ARWS** (ALRI Web Server) is a native C reverse proxy and load balancer built on top of the [ALRIOS](https://github.com/alrigroup/alrios) kernel. It is designed for high-throughput, low-latency production workloads.

### Features

- 🔄 **Reverse Proxy** — Route traffic to upstream backends with automatic health checks
- ⚖️ **Load Balancing** — Round-robin and weighted upstream distribution
- 🔌 **Stream Proxy** — Raw TCP/TLS stream proxying for databases & services
- 🛡️ **Rate Limiting** — Per-IP and per-route configurable rate limiting
- 🧊 **Response Caching** — In-memory cache for static and dynamic responses
- 🔒 **TLS Termination** — Native OpenSSL integration for HTTPS endpoints
- 🚀 **HTTP/2 & HTTP/3** — ALPN `h2` over TLS and HTTP/3 over QUIC (`ngtcp2`/`nghttp3`), with per-worker UDP `SO_REUSEPORT`
- ⚡ **103 Early Hints** — Optional preload hints for ARWE HTML routes (HTTP/1.1), toggleable via `early_hints`
- 🛡️ **Protocol Hardening** — Anti-Rapid Reset (CVE-2023-44487), QUIC 3× anti-amplification, strict CL/TE parsing
- 📡 **Gateway Mode** — Acts as the central API gateway for all ALRIOS services
- 🏠 **Built-in Home** — Default landing page and 404/maintenance pages

## Building

Requires the [ALRIOS SDK](https://github.com/alrigroup/alrios) installed:

```bash
armake build arws
```

## Architecture

ARWS runs as a shared library (`libarws.arlib`) loaded by the ALRIOS service manager. It registers routes dynamically and proxies requests to upstream applications.

## Part of ALRIOS

ARWS is a core component of the [ALRIOS Operating System](https://github.com/alrigroup/alrios).

---

<p align="center">© 2025 ALRI Group — All rights reserved.</p>

---

## License

This project is licensed under the **ARGLP** (ALRI Group License Permissive) - see the [LICENSE-ARGLP](https://github.com/alrigroup/licenses/blob/main/LICENSE-ARGLP) file for full terms.

*Commercial and enterprise use is permitted. Resale of the software itself is prohibited.*

---

## 🏢 Credits & Governance

- **Engineering & Architecture**: **[ALRI Development](https://alrigroup.com)** *(Software & Systems Division)*
- **Holding & Asset Management**: **[ALRI Group](https://alrigroup.com)** *(Holding Company)*
- **Licensing**: Governed by **ARGLP** owned by ALRI Group.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://cdn.alrigroup.com/alridev_short-v-white.png">
    <source media="(prefers-color-scheme: light)" srcset="https://cdn.alrigroup.com/alridev_short-v-black.png">
    <img alt="ARD Seal" src="https://cdn.alrigroup.com/alridev_short-v-white.png" width="80">
  </picture><br>
  <sub>© 2026 ALRI Group and its affiliates. Engineered by ALRI Development.</sub>
</p>
