# BCH Error Reconciliation — V1.6 Implementation Audit

## 1. Purpose

The BCH reconciliation component is used to recover the Device's challenge-selected PUF response at the Verifier.

The Device calculates a syndrome from its locally measured 256-bit PUF response and transmits the syndrome in M3. The Verifier uses its enrolled reference response and the received syndrome to reconstruct the Device response.

The reconstructed response is subsequently used in session-key derivation.

## 2. BCH Parameters

| Parameter | Value |
|---|---|
| Parent code | BCH [255, 191, 17] |
| Extended code length | 256 bits |
| Error-correction capability | t = 8 |
| Finite field | GF(256) |
| Primitive polynomial | 0x11D |
| Generator polynomial degree | 64 |
| Generator polynomial | 0x16CE707E26B6F9977 |
| Syndrome allocation | 9 bytes |
| Response bit ordering | MSB-first |
| Extension coordinate | 255 |

The extended code uses 256 response coordinates. Coordinates 0–254 correspond to the parent BCH code, while coordinate 255 represents the extension parity bit.

## 3. Syndrome Representation

The implementation calculates the eight odd syndromes:

S1, S3, S5, S7, S9, S11, S13 and S15.

These occupy eight bytes. The ninth byte contains the extension parity information in its most significant bit. Its remaining seven bits are reserved and must be zero.

The exact syndrome convention and serialization must remain identical between Device and Verifier implementations.

## 4. Decoding and Reconciliation

The implementation uses:

- GF(256) arithmetic.
- Berlekamp–Massey error-locator polynomial construction.
- Chien search for error-position identification.
- Extension parity validation.
- Syndrome reproduction checks.
- Error correction by XOR with the decoded error vector.

The Verifier reconciles its reference response with the received Device syndrome to reconstruct the challenge-selected Device response.

## 5. Verification Results

### Generator polynomial

The generated polynomial was compared against the V1.6 candidate.

Result: PASS.

### Deterministic tests

The following patterns were tested:

| Test | Error positions | Result |
|---|---|---|
| Single-bit error | 0 | PASS |
| Boundary bits | 0, 254 | PASS |
| Extension bit | 255 | PASS |
| Eight-bit errors | 0, 17, 48, 79, 110, 141, 202, 255 | PASS |

Result: 4/4 tests passed.

### Randomized tests

A deterministic random seed of 20261220 was used.

For each error weight from 1 through 8, 100 random error-position combinations were generated from the 256 response coordinates.

Total trials: 800.

Result: 800/800 tests passed.

All tested responses were successfully reconstructed.

## 6. Limitations

The available tests establish successful reconciliation for the tested patterns. They do not establish exhaustive decoder correctness.

In particular:

- BCH decoding may miscorrect some inputs.
- Successful syndrome reproduction does not prove that the physical response differed from the reference by at most eight bits.
- The tests do not establish PUF response reliability under environmental variation.
- Integration with the actual M3 wire format remains to be validated.

## 7. V1.6 Integration Requirements

The following requirements apply to the Device and Verifier implementations:

1. Both implementations must use the same BCH parameters and coordinate conventions.
2. Device response bits must be processed in MSB-first order.
3. M3 must carry the nine-byte syndrome using the specified representation.
4. Reserved syndrome bits must be validated.
5. Invalid syndromes and decoding failures must result in reconciliation failure.
6. The reconstructed Device response must be used consistently in session-key derivation.
7. End-to-end tests must verify that Device and Verifier derive identical session keys.

## 8. Audit Decision

The existing BCH implementation is accepted as the candidate reconciliation component for V1.6 integration.

The generator polynomial, deterministic tests and 800 randomized reconciliation tests provide preliminary implementation evidence.

Final acceptance remains subject to syndrome-format validation, protocol integration testing and independent verification of the implementation.
