# SRAM PUF-Based Authentication Project

## Overview
* This repository keeps track of the implementation and experimental evaluation of a lightweight PUF-based mutual authentication and key establishment protocol for resource-constrained IoT devices.
* The project uses SRAM Physical Unclonable Functions (PUFs) as a hardware-rooted source of device-specific responses.


## Implementation Roadmap

### Phase 1: Protocol Implementation

- Python-based Device and Verifier implementations.
- Physical SRAM PUF readings obtained from an ESP32 board named as Board 1.
- Implementation of the finalized V1.6 authentication protocol.
- End-to-end authentication and synchronization testing.

### Phase 2: PUF Characterization

- Characterization of five ESP32 boards.
- Collection of 100 SRAM observations per board.
- Reference-position selection and validation.
- Board-specific PUF mapping and reference generation.

### Phase 3: Embedded Implementation

- Device-side protocol implementation using ESP-IDF and C.
- Python-based Verifier implementation.
- Physical-board authentication experiments.
- Measurement of memory, storage, computation, communication, and power requirements.

## Repository Organization

- `puf_characterization/`: PUF processing, validation, and analysis scripts.
- `src/`: Protocol implementation.
- `firmware/`: Embedded firmware.
- `config/`: Non-sensitive configuration templates.
- `tests/`: Unit and integration tests.
- `docs/`: Technical documentation.

## Experimental Data Policy

Raw SRAM captures, processed experimental datasets, reference vectors, board-specific mappings, credentials, and cryptographic secrets are maintained locally and are not published in this repository.

## Protocol Specification

Implementation follows the finalized V1.6 protocol specification.

## Project Status

Initial repository setup. Protocol implementation and experimental validation are pending.