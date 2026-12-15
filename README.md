# LUAV

<p align="center">
  <img src="https://placehold.co/180x180/0B0B0D/C8A9F4?text=LUAV" width="112" alt="LUAV placeholder logo"/>
</p>

<h3 align="center">Lightweight by design. Relentless by nature.</h3>

<p align="center">
  A Windows endpoint security platform built around intelligent detection, behavioural analysis and uncompromising engineering.
</p>

<p align="center">
  <strong>UNDER DEVELOPMENT</strong> · Windows · C# · .NET 10 · Open Engineering
</p>

<p align="center">
  <code>PREVENT</code> &nbsp; <code>DETECT</code> &nbsp; <code>UNDERSTAND</code> &nbsp; <code>RESPOND</code>
</p>

---

## Overview

LUAV is an independent Windows endpoint security project focused on building a modern, performance-conscious security platform.

The goal is to move beyond traditional file-based detection and develop an architecture capable of understanding what is happening across an endpoint.

That means looking beyond individual files and signatures.

Processes, execution context, file operations, system changes, network activity and behavioural relationships can all contribute to understanding whether something is malicious.

LUAV is being engineered around that principle.

**Understand the behaviour. Correlate the evidence. Make the right decision.**

The project is currently in its early engineering and architecture phase. Its long-term capabilities are design objectives, not claims of existing production protection.

## Philosophy

Security software should not needlessly consume the resources it exists to protect.

LUAV is being developed around five principles:

| Principle | Commitment |
|---|---|
| Performance | Minimise unnecessary resource consumption. |
| Intelligence | Correlate behaviour rather than rely exclusively on signatures. |
| Transparency | Report actual capabilities, limitations and sensor health. |
| Reliability | Prioritise correctness, stability and measurable results. |
| Responsibility | Never weaken the operating system's existing security protections. |

No simulated protection.

No fabricated telemetry.

No misleading security indicators.

If a capability is unavailable, LUAV should say so.

---

## Architecture

LUAV is designed as a modular endpoint security platform.

Its architecture separates detection intelligence from Windows-specific telemetry, privileged operations, storage and presentation.

### Core components

| Component | Responsibility |
|---|---|
| **LUAV.Core** | Application orchestration and shared functionality. |
| **LUAV.Domain** | Core security models and domain logic. |
| **LUAV.Contracts** | Shared interfaces and service contracts. |
| **LUAV.Detection** | Static inspection and threat identification. |
| **LUAV.Intelligence** | Contextual analysis and event correlation. |
| **LUAV.Behaviour** | Behavioural detection and anomaly analysis. |
| **LUAV.EDR** | Endpoint investigation and attack-chain reconstruction. |
| **LUAV.Protection** | Protection policies and response coordination. |
| **LUAV.Ransomware** | Ransomware and destructive-activity detection. |
| **LUAV.Network** | Network activity and threat monitoring. |
| **LUAV.Trust** | Digital signatures, provenance and executable trust analysis. |
| **LUAV.Exposure** | Endpoint exposure and vulnerable-service awareness. |
| **LUAV.Quarantine** | Evidence-aware isolation and restoration. |
| **LUAV.Sensor** | Windows telemetry abstraction and providers. |
| **LUAV.Service** | Privileged background operations. |
| **LUAV.Desktop** | Desktop application and user experience. |
| **LUAV.Foundry** | Continuous engineering and verification. |

These represent the intended architecture. Individual components will become available as they are implemented and validated.

### Detection pipeline

The intended detection architecture follows a structured process:

```text
         WINDOWS ENDPOINT
                |
                v
       TELEMETRY PROVIDERS
                |
                v
          NORMALISATION
                |
                v
           ENRICHMENT
                |
                v
       BEHAVIOURAL ANALYSIS
                |
                v
       INTELLIGENCE ENGINE
                |
                v
       EVIDENCE CORRELATION
                |
                v
       CONFIDENCE ASSESSMENT
                |
                v
       POLICY-BASED RESPONSE
                |
                v
       AUDIT & INVESTIGATION
```

Detection and response are deliberately separated.

An individual suspicious event should not automatically trigger aggressive containment. Decisions should be based on evidence, context, confidence and defined policies.

---

## Security capabilities

The following capabilities represent LUAV's development objectives.

### Detection and analysis

- Static executable inspection.
- PE file analysis.
- Cryptographic hashing.
- Digital signature verification.
- YARA-X integration.
- File reputation and provenance.
- Script and archive inspection.
- Potentially unwanted application detection.

### Behavioural intelligence

- Process lineage and relationship analysis.
- Suspicious execution-context detection.
- File and registry activity correlation.
- Unusual privilege changes.
- Service and scheduled-task monitoring.
- Living-off-the-land activity detection.
- Attack-chain reconstruction.

### Advanced endpoint protection

- Real-time file inspection.
- Ransomware behaviour detection.
- Canary-file monitoring.
- File-format validation.
- Recovery-interference detection.
- Quarantine and remediation.
- Security-service self-defence.
- Exploit and system-integrity monitoring.

### Network and exposure awareness

- Endpoint network activity monitoring.
- Suspicious connection analysis.
- Vulnerable software awareness.
- Exposed-service identification.
- IIS and ASP.NET security monitoring research.
- Cross-environment visibility research, including WSL.

These capabilities are not all implemented. Their availability will be documented against actual implementation and validation status.

---

## Windows security architecture

LUAV is being designed with Windows security boundaries in mind.

The platform will favour user-mode implementations where they provide sufficient visibility and protection.

Restricted Windows capabilities will not be assumed to be available.

### Capability before dependency

The architecture must remain independent of restricted Microsoft security technologies.

Research areas include:

- Windows Endpoint Security Platform (WESP).
- Microsoft Virus Initiative eligibility.
- Protected Process Light (PPL).
- Early Launch Anti-Malware (ELAM).
- Threat Intelligence ETW.
- Kernel driver signing.
- Windows Hardware Compatibility Program requirements.
- Virtualization-Based Security and Hypervisor-Protected Code Integrity compatibility.

Each capability requires independent eligibility assessment, implementation and testing.

The detection engine must remain functional without these technologies wherever technically possible.

### Kernel development policy

Kernel development is not an automatic requirement.

Any proposed driver must have:

1. A documented security requirement.
2. Evidence of a visibility or enforcement gap.
3. A defined threat model.
4. A safe implementation strategy.
5. Compatibility and performance testing.
6. A viable signing and distribution path.

Experimental drivers will remain isolated from normal production development.

LUAV will never weaken Secure Boot, VBS, HVCI, Microsoft Defender or Windows Firewall to simplify development.

---

## LUAV Foundry

**The engineering system behind the security platform.**

Foundry is a first-class LUAV subsystem intended to continuously verify the software being developed.

A successful build is not proof of security.

A successful test is not proof of runtime health.

A running process is not proof of functioning protection.

Foundry is designed to distinguish these conditions.

### Planned capabilities

- Source-change detection.
- Dependency-aware builds.
- Automated testing.
- Static analysis.
- Security regression testing.
- Runtime health verification.
- CPU and memory monitoring.
- Disk activity measurement.
- Crash and hang detection.
- Performance regression detection.
- Build and test history.
- Last-known-good build preservation.
- Security capability validation.

Foundry will eventually validate detection, quarantine, restoration and telemetry workflows using controlled test fixtures and isolated environments.

Its objective is simple:

**Every implemented capability should have evidence that it works.**

---

## Performance engineering

Performance is a product requirement, not an afterthought.

Initial engineering targets include:

| Metric | Initial target |
|---|---:|
| Average idle CPU | Below 0.5% |
| Background memory | Below 150 MB |
| Unnecessary idle disk activity | Near zero |
| Foreground workload impact | Minimise |
| Background scanning | Resource-aware |

These are engineering aspirations, not measured product specifications or guarantees.

Actual results will be published only when supported by repeatable benchmarks.

Protection quality must never be sacrificed merely to achieve a performance target.

---

## Technology direction

The proposed technology stack:

| Technology | Purpose |
|---|---|
| C# | Primary application and detection development |
| .NET 10 | Application runtime and framework |
| Avalonia UI | Cross-platform UI framework used for the Windows desktop |
| MVVM | Presentation architecture |
| SQLite | Local persistence |
| Serilog | Structured logging |
| xUnit | Automated testing |
| NSubstitute | Test doubles |
| BenchmarkDotNet | Performance benchmarking |
| GitHub Actions | Continuous integration |
| CodeQL | Static security analysis |

Dependencies and framework compatibility will be reviewed as implementation progresses.

---

## Development roadmap

LUAV is being developed incrementally.

| Milestone | Focus |
|---|---|
| M0 | Research, requirements and repository discovery |
| M1 | Architecture and threat modelling |
| M2 | Solution and engineering foundation |
| M3 | LUAV Foundry |
| M4 | Windows telemetry and sensor providers |
| M5 | Static inspection and detection engine |
| M6 | Event correlation and intelligence |
| M7 | Real-time protection |
| M8 | Behavioural detection |
| M9 | Ransomware protection |
| M10 | Quarantine and remediation |
| M11 | Network and web protection |
| M12 | Threat intelligence and updates |
| M13 | Exploit and system-integrity research |
| M14 | Performance engineering |
| M15 | Desktop application |
| M16 | Adversarial validation and compatibility |
| M17 | Production hardening and release preparation |

Milestones will only be considered complete when their acceptance criteria are met.

---

## Security testing

Testing must be safe, repeatable and evidence-based.

Planned validation resources include:

- EICAR test files.
- Harmless security test fixtures.
- Isolated disposable virtual machines.
- MITRE ATT&CK mapping.
- Reviewed Atomic Red Team tests.
- Unit and integration tests.
- Security regression suites.
- Performance benchmarks.

Destructive malware will never be executed on the development host.

Detection claims must be supported by reproducible evidence.

---

## Development status

**LUAV is an early-stage project.**

It is not currently presented as a production-ready antivirus or endpoint protection product.

The architecture, engineering infrastructure and implementation milestones are being established before broader protection functionality is introduced.

No protection capability should be assumed available simply because it appears in the roadmap.

---

## Contributing

LUAV values careful engineering, technical discussion and reproducible contributions.

Contributions should:

- Follow the established architecture.
- Include appropriate automated tests.
- Avoid unnecessary dependencies.
- Preserve existing Windows security protections.
- Document security-sensitive decisions.
- Include performance considerations where relevant.
- Never introduce simulated security functionality.

Changes should be submitted through pull requests.

The `main` branch is protected. Development should take place on feature branches, with changes reviewed before merging.

Contributions are accepted only under a Contributor License Agreement. See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## License

LUAV is free and open-source software, licensed under the **GNU Affero General Public License v3.0 only** (AGPL-3.0-only). See [LICENSE](LICENSE).

You may use, study, modify and share LUAV. If you distribute it, or let others use a modified version over a network, you must make the complete corresponding source available under the same licence.

**Commercial licensing.** If the AGPL does not suit your use, for example to include LUAV in a closed-source product or service, a separate commercial licence is available from the copyright holder. Open an issue on this repository to get in touch.

**Name and logo.** The licence covers the code, not the brand. Forks are welcome but must not be called LUAV or use its logo. See [TRADEMARK.md](TRADEMARK.md).

---

## Responsible development

LUAV is intended for defensive security research and endpoint protection.

Security research must be conducted responsibly.

The project does not aim to provide offensive malware, credential theft tooling, destructive payloads or mechanisms for bypassing security products.

Vulnerability findings should be handled through appropriate responsible-disclosure processes.

---

## Project status

| Area | Status |
|---|---|
| Product direction | Defined |
| Initial architecture | In development |
| Threat model | In development |
| Solution foundation | Planned |
| Foundry | Planned |
| Detection engine | Planned |
| Behavioural intelligence | Planned |
| Real-time protection | Planned |
| Production release | Not available |

---

<p align="center">
  <strong>LUAV</strong>
  <br/>
  Lightweight by design. Relentless by nature.
  <br/><br/>
  <sub>Built with discipline. Verified through evidence.</sub>
</p>
