# SRAM PUF-Based Authentication Project

## 1. Project Overview

This repository contains the implementation and experimental evaluation of a lightweight, SRAM Physical Unclonable Function (PUF)-based mutual authentication and key establishment protocol for resource-constrained IoT devices.

The project investigates the use of device-specific SRAM startup characteristics as a hardware-rooted source of identity-related responses. The proposed authentication protocol is designed to provide:

- PUF-based device authentication.
- Mutual authentication between the Device and Verifier.
- Device identity anonymity through evolving pseudonyms.
- Session-key establishment and confirmation.
- Credential-update authorization and synchronization.
- Lightweight cryptographic operations suitable for resource-constrained devices.
- State lifecycle management across authentication and credential synchronization.

The protocol implementation follows the finalized **V1.6 specification**.

## 2. Protocol Overview

The system consists of two principal entities:

- **Device (D):** An IoT device equipped with SRAM PUF functionality.
- **Verifier (V):** A trusted verification entity responsible for device authentication and reference information management.

The protocol is organized into enrollment, authentication, session-key establishment, and credential synchronization.

The authentication and synchronization exchange follows the M1–M8 message sequence:

| Message | Direction | Purpose |
|---|---|---|
| M1 | Device → Verifier | Authentication initiation |
| M2 | Verifier → Device | Authentication challenge |
| M3 | Device → Verifier | PUF response and reconciliation information |
| M4 | Verifier → Device | Reconciliation result and verifier confirmation |
| M5 | Device → Verifier | Device confirmation |
| M6 | Verifier → Device | Credential-update authorization |
| M7 | Device → Verifier | Credential-update confirmation |
| M8 | Verifier → Device | Final credential-update confirmation |

The protocol incorporates cryptographic primitives and mechanisms including SHA-256, HMAC-SHA256, Ascon-AEAD128, and BCH-based response reconciliation.

The Device maintains its PUF logical-to-physical mapping locally. This mapping is not transmitted to the Verifier.

For the complete protocol definition, refer to the finalized V1.6 specification maintained separately from this repository.

## 3. Current Project Status

**Current milestone: Phase 1 software implementation and Board 1 PUF characterization completed. Final embedded implementation is pending.**

### 3.1 Completed Work

- Finalized the V1.6 authentication protocol specification.
- Established the modular Python project structure.
- Implemented Python-based Device and Verifier protocol logic.
- Implemented PUF acquisition, response extraction, logical-to-physical mapping, and reference-vector handling.
- Implemented BCH-based response reconciliation.
- Implemented credential storage and synchronization mechanisms.
- Completed initial SRAM PUF characterization of Board 1.
- Generated the Board 1 reference vector and Device-local mapping.
- Executed ten consecutive physical-PUF-based authentication trials.
- Verified session-key agreement, mutual authentication, credential synchronization, counter advancement, and endpoint readiness across all ten trials.
- Completed the Board 1 characterization visualization set.
- Completed the automated software test suite.

### 3.2 Pending Work

- Characterization of the remaining four ESP32 boards.
- Finalization and validation of the multi-board PUF reference-selection strategy.
- Embedded Device-side implementation of V1.6 using ESP-IDF and C.
- Integration of the embedded Device with the host-side Verifier.
- Physical communication and message exchange between the ESP32 and Verifier.
- Embedded execution and protocol correctness evaluation.
- Measurement of memory, storage, computation, communication, and power requirements.
- Further security and lifecycle evaluation.
- Final experimental analysis and documentation.

## 4. Hardware and Development Environment

### 4.1 PUF Characterization Hardware

| Component | Configuration |
|---|---|
| Development board | ESP32-WROOM-32 |
| SoC | ESP32-D0WD-V3 |
| Chip revision | 3.1 |
| USB-to-serial bridge | CP2102 |
| PUF memory region | RTC SLOW SRAM |
| Capture size | 256 bytes |
| Capture start address | `0x50000054` |
| Firmware framework | ESP-IDF v5.5.5 |

### 4.2 Software Environment

| Component | Configuration |
|---|---|
| Programming language | Python |
| Minimum Python version | 3.12 |
| Package management | Python virtual environment |
| Numerical processing | NumPy |
| Testing framework | pytest |
| Embedded development framework | ESP-IDF v5.5.5 |
| Embedded programming language | C |

The Python implementation is developed and tested in an Ubuntu environment. ESP32 acquisition firmware is maintained as an ESP-IDF project.

## 5. SRAM PUF Characterization

### 5.1 Characterization Methodology

The initial characterization was conducted using Board 1, an ESP32-WROOM-32 development board.

The experiment captures a 256-byte RTC SLOW SRAM memory region following a deep-sleep cycle in which RTC SLOW memory is powered off.

The collected observations are processed to evaluate:

- Bit-level startup stability.
- Byte-level stability.
- Spatial distribution of stable and variable bits.
- Intra-device Hamming distance.
- Stable-position selection.
- Reference-vector composition.

The initial Board 1 characterization dataset consists of 100 SRAM observations.

A separate set of ten fresh SRAM captures was used in the Phase 1 physical-PUF authentication experiment. These two datasets serve different experimental purposes and are not interchangeable.

### 5.2 Board 1 Characterization Results

| Metric | Result |
|---|---:|
| Number of observations | 100 |
| Raw capture size | 256 bytes |
| Total evaluated bits | 2,048 |
| Strictly stable bits | 1,536 |
| Variable bits | 512 |
| Strict bit stability | 75.00% |
| Strictly stable bytes | 26 |
| Strict byte stability | 10.16% |
| Mean majority bit stability | 95.8672% |
| Mean intra-device Hamming distance | 119.0574 bits |
| Mean intra-device Hamming distance (%) | 5.8133% |
| Number of pairwise comparisons | 4,950 |
| Selected logical PUF positions | 1,511 |

**Interpretation note:** Strict bit stability and mean majority bit stability are different measurements. The former identifies positions that remain unchanged across all observations; the latter represents average agreement with the majority value at each bit position.

The Hamming-distance measurements above are calculated using the complete 2,048-bit raw captures, rather than only the selected authentication response positions.

The 100 observations are used for initial characterization and reference-position selection. They do not constitute an independent validation dataset.

### 5.3 Reference Generation

The initial Board 1 reference-generation process selects 1,511 logical PUF positions.

The resulting reference vector contains:

- 1,511 bits.
- 787 zero-valued bits.
- 724 one-valued bits.

The Device-local mapping associates logical PUF positions with physical SRAM addresses. The mapping is retained locally and is not disclosed to the Verifier.

Reference information and mapping parameters are maintained as configurable experimental inputs rather than hardcoded protocol assumptions.

### 5.4 Characterization Visualizations

The Board 1 characterization visualization set contains eight principal plots:

1. Bit stability distribution.
2. Spatial bit stability map.
3. Byte stability analysis.
4. Stable versus variable bit distribution.
5. Spatial block analysis.
6. Intra-device Hamming-distance distribution.
7. Pairwise Hamming-distance matrix.
8. Reference-vector composition.

Corresponding PNG and PDF figures, CSV outputs, and a JSON summary are generated by the characterization visualization script.

The visualization script is located at:

`puf_characterization/scripts/visualize_board1.py`

Generated presentation outputs are maintained under the Board 1 analysis-results directory.

## 6. Phase 1 Software Implementation

### 6.1 Implementation Architecture

The Phase 1 implementation provides Python-based Device and Verifier entities.

The implementation is modular, separating:

- Cryptographic primitives.
- Device protocol and credential management.
- Verifier protocol and credential management.
- Protocol messages, payloads, serialization, and state definitions.
- PUF acquisition and response extraction.
- Logical-to-physical PUF mapping.
- Reference-vector generation and persistence.
- BCH-based response reconciliation.
- Experiment execution and logging.

### 6.2 Physical PUF Integration

The Phase 1 experiment uses physical SRAM observations acquired from the ESP32.

A file-based acquisition mechanism supplies the captured SRAM data to the Python Device implementation. The Device then performs logical response extraction and challenge-based response selection using its local mapping.

The Verifier maintains the reference information required for authentication and reconciliation.

**Important implementation boundary:** The ESP32 supplies physical SRAM capture data, but the authentication protocol itself currently executes in Python. The Phase 1 demonstration does not represent a complete embedded authentication implementation running on the ESP32.

### 6.3 Ten-Trial Authentication Experiment

The Phase 1 experiment executes ten consecutive authentication and credential-synchronization trials using ten separate fresh SRAM capture files.

Each trial evaluates:

- Authentication initiation and challenge processing.
- Physical PUF response acquisition.
- BCH response reconciliation.
- Mutual authentication.
- Session-key agreement.
- Credential-update authorization.
- Credential synchronization.
- Credential counter advancement.
- Endpoint state restoration.
- Clearing of transient session material.

**Recorded Phase 1 outcome:**

- Successful trials: 10/10.
- Failed trials: 0.
- Session-key agreement: successful in all trials.
- Credential synchronization: successful in all trials.
- Pending credentials: cleared after successful synchronization.
- Final endpoint states: both Device and Verifier returned to `AUTH_READY`.
- Credential counter: advanced from 0 to 10.

The measured execution times are Python in-process measurements. They must not be interpreted as ESP32 execution time, live communication latency, or complete embedded end-to-end authentication latency.

### 6.4 Automated Testing

The automated test suite covers protocol components, cryptographic operations, PUF processing, reference generation, reconciliation, credential management, and integration behavior.

The latest recorded test result is:

- Passed: 571
- Skipped: 1
- Failed: 0

These figures represent the recorded test run and should be updated when subsequent implementation changes are validated.

## 7. Repository Structure

```text
sram-puf-auth-project/
│
├── config/
│   └── Non-sensitive configuration templates
│
├── docs/
│   └── Technical documentation
│
├── experiments/
│   └── phase_1/
│       ├── physical_authentication_runner.py
│       └── trial_logger.py
│
├── firmware/
│   └── esp32/
│       └── rtc_deepsleep_test/
│           ├── main/
│           │   ├── rtc_deepsleep_test.c
│           │   └── rtc_wake_stub.c
│           ├── CMakeLists.txt
│           ├── sdkconfig
│           └── README.md
│
├── puf_characterization/
│   ├── data/
│   │   └── Local experimental datasets and analysis outputs
│   ├── docs/
│   └── scripts/
│       └── visualize_board1.py
│
├── src/
│   └── puf_auth/
│       ├── crypto/
│       ├── device/
│       ├── protocol_common/
│       ├── puf/
│       │   ├── acquisition/
│       │   ├── extraction/
│       │   ├── mapping/
│       │   └── reference/
│       ├── reconciliation/
│       ├── transport/
│       └── verifier/
│
├── tests/
│   └── Characterization and protocol tests
│
├── logs/
│   └── Local experimental logs
│
├── pyproject.toml
├── README.md
└── .gitignore
```

The directory structure may evolve as the embedded implementation and additional characterization experiments are added.

## 8. Development Setup

### 8.1 Clone the Repository

```bash
git clone https://github.com/razilientbee/sram-puf-auth-project.git
cd sram-puf-auth-project
```

### 8.2 Create and Activate a Virtual Environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 8.3 Install the Project

Install the package and development dependencies:

```bash
pip install -e ".[dev]"
```

### 8.4 Run Automated Tests

```bash
pytest
```

## 9. Running the Phase 1 Physical-PUF Authentication Experiment

The Phase 1 experiment requires locally available experimental inputs that are intentionally excluded from the public repository.

The required inputs are:

- Board 1 reference vector.
- Device-local logical-to-physical mapping.
- Ten separate fresh SRAM capture files used for the authentication trials.

The expected local input organization is:

```text
puf_characterization/
└── data/
    ├── raw/
    │   └── test_acquisition_phase_1_board_01/
    │       └── Ten authentication capture files
    │
    └── reference_vectors/
        └── board_01/
            ├── reference_vector.json
            └── device_logical_to_physical_mapping.csv
```

Once the required files are available in the expected local locations, execute the experiment from the repository root:

```bash
python -m experiments.phase_1.physical_authentication_runner
```

The runner executes the ten trials sequentially and terminates if a trial fails.

Experiment logs are generated locally under:

`logs/phase_1_physical_authentication/`

The runner uses temporary credential stores for the experiment so that trial credentials do not modify retained project credentials.

**Data availability:** The required reference vector, mapping, and raw SRAM capture files are not included in the public repository. Consequently, cloning the repository alone is insufficient to reproduce the physical-PUF experiment.

## 10. ESP32 SRAM Capture Firmware

The existing ESP-IDF application is maintained under:

`firmware/esp32/rtc_deepsleep_test/`

It provides the baseline RTC SLOW SRAM acquisition procedure.

The firmware:

1. Configures a five-second timer wake-up.
2. Keeps RTC FAST memory powered during deep sleep.
3. Powers off RTC SLOW memory during deep sleep.
4. Executes a custom wake stub following timer wake-up.
5. Captures 256 bytes from the configured RTC SLOW SRAM region.
6. Temporarily stores the captured bytes in RTC FAST memory.
7. Transmits the capture through UART.

The UART capture is enclosed by:

- `RTC_SLOW_CAPTURE_START`
- `RTC_SLOW_CAPTURE_END`

This firmware is the baseline PUF acquisition implementation. It is not the embedded V1.6 authentication implementation.

Changes to the baseline acquisition procedure require separate experimental justification and validation.

Refer to the firmware-specific README for its configuration and capture details.

## 11. Experimental Data and Security Policy

The repository intentionally excludes sensitive and board-specific experimental artifacts.

The following information is maintained locally and must not be committed to the public repository:

- Raw SRAM PUF captures.
- Processed experimental datasets containing sensitive or board-specific information.
- Reference vectors.
- Device-local logical-to-physical PUF mappings.
- Device and Verifier credentials.
- Cryptographic secrets and private key material.
- Private experimental logs.
- Other artifacts that could expose device-specific PUF information.

The `.gitignore` configuration should be maintained to prevent accidental publication of these artifacts.

Only non-sensitive source code, documentation, reproducible analysis scripts, and approved presentation outputs should be considered for publication.

## 12. Known Scope and Limitations

The current implementation and experimental results should be interpreted within their demonstrated scope.

- The initial PUF characterization covers Board 1; multi-board characterization remains pending.
- Reference-position selection and initial characterization use the same 100-observation dataset.
- The Phase 1 authentication implementation is Python-based and uses file-based physical SRAM acquisition.
- The ESP32 currently executes the SRAM capture firmware, not the complete authentication protocol.
- The Phase 1 experiment uses in-process message handoffs rather than live Device-to-Verifier communication.
- Embedded execution cost, live communication overhead, and power consumption have not yet been established.
- Protocol-level limitations and unresolved implementation details must be evaluated and documented during subsequent implementation and security analysis.

Successful Phase 1 trials demonstrate the operation of the implemented Python protocol workflow with physical SRAM-derived responses. They do not independently establish formal security, resistance to all attack classes, or embedded deployment feasibility.

## 13. Next Development Milestone

The next milestone is the **final embedded implementation and evaluation of V1.6**.

The planned development activities are:

1. Inspect and finalize the current ESP-IDF development environment.
2. Implement Device-side V1.6 protocol functionality in embedded C.
3. Preserve the existing SRAM acquisition baseline unless an approved change is necessary.
4. Integrate the embedded Device with the host-side Python Verifier.
5. Establish physical message exchange and validate the M1–M8 workflow.
6. Evaluate credential synchronization and state transitions under the embedded deployment.
7. Measure memory, storage, computation, communication, and power requirements.
8. Conduct further security and lifecycle evaluation.
9. Consolidate experimental results for the final report and research paper.

The existing Python implementation will serve as a behavioral reference for embedded development wherever its implementation is consistent with the finalized V1.6 specification.

---

## Project Repository

GitHub: https://github.com/razilientbee/sram-puf-auth-project

**Project status:** Phase 1 software implementation and initial Board 1 PUF characterization completed. Embedded V1.6 implementation and comprehensive experimental evaluation are ongoing.
