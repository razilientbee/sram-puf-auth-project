
"""BCH(256, 191) syndrome generation and response reconciliation.

Parent code:
    Binary primitive narrow-sense BCH(255, 191), designed distance 17.

Extended code:
    BCH(256, 191), minimum distance at least 18.

Parameters:
    GF(2^8), primitive polynomial 0x11D, t=8.

Response coordinate convention:
    256 bits, MSB-first.
    Coordinates 0-254 belong to the parent BCH code.
    Coordinate 255 is the overall extension-parity bit.

Syndrome format (9 bytes):
    Bytes 0-7: S1, S3, S5, ..., S15.
    Byte 8: overall parity in bit 7; bits 6-0 are reserved zero.
"""

from typing import Sequence


# ---------------------------------------------------------------------
# BCH parameters
# ---------------------------------------------------------------------

FIELD_DEGREE = 8
FIELD_SIZE = 1 << FIELD_DEGREE
FIELD_ORDER = FIELD_SIZE - 1

PRIMITIVE_POLYNOMIAL = 0x11D

PARENT_CODE_LENGTH = 255
CODE_LENGTH = 256
CORRECTION_CAPABILITY = 8

SYNDROME_SIZE = 9
ODD_SYNDROME_INDICES = (1, 3, 5, 7, 9, 11, 13, 15)

RESPONSE_SIZE = 32


# ---------------------------------------------------------------------
# GF(256) arithmetic
# ---------------------------------------------------------------------

def _build_gf_tables():
    """Build exponent and logarithm tables for GF(256)."""

    exp_table = [0] * (2 * FIELD_ORDER)
    log_table = [-1] * FIELD_SIZE

    value = 1

    for exponent in range(FIELD_ORDER):
        exp_table[exponent] = value
        log_table[value] = exponent

        value <<= 1

        if value & FIELD_SIZE:
            value ^= PRIMITIVE_POLYNOMIAL

    for exponent in range(FIELD_ORDER, 2 * FIELD_ORDER):
        exp_table[exponent] = exp_table[exponent - FIELD_ORDER]

    return exp_table, log_table


_GF_EXP, _GF_LOG = _build_gf_tables()


def _gf_mul(a: int, b: int) -> int:
    """Multiply two GF(256) elements."""

    if a == 0 or b == 0:
        return 0

    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _gf_div(a: int, b: int) -> int:
    """Divide two GF(256) elements."""

    if b == 0:
        raise ZeroDivisionError("Division by zero in GF(256)")

    if a == 0:
        return 0

    exponent = (_GF_LOG[a] - _GF_LOG[b]) % FIELD_ORDER
    return _GF_EXP[exponent]


def _alpha_power(power: int) -> int:
    """Return alpha raised to the supplied integer power."""

    return _GF_EXP[power % FIELD_ORDER]


# ---------------------------------------------------------------------
# Generator polynomial
# ---------------------------------------------------------------------

def _poly_mul_gf(left: Sequence[int], right: Sequence[int]) -> list[int]:
    """Multiply polynomials over GF(256), low-degree coefficient first."""

    result = [0] * (len(left) + len(right) - 1)

    for i, a in enumerate(left):
        for j, b in enumerate(right):
            result[i + j] ^= _gf_mul(a, b)

    return result


def generator_polynomial() -> int:
    """
    Construct the binary BCH generator polynomial.

    Uses the complete cyclotomic cosets modulo 255 for roots
    alpha^1 through alpha^16.

    Returns an integer whose binary representation contains the
    polynomial coefficients, with bit i representing x^i.
    """

    root_exponents = set()

    for root in range(1, 17):
        exponent = root

        while exponent not in root_exponents:
            root_exponents.add(exponent)
            exponent = (2 * exponent) % FIELD_ORDER

    if len(root_exponents) != 64:
        raise RuntimeError(
            f"Expected 64 distinct root exponents; "
            f"found {len(root_exponents)}"
        )

    polynomial = [1]

    for exponent in sorted(root_exponents):
        factor = [_alpha_power(exponent), 1]
        polynomial = _poly_mul_gf(polynomial, factor)

    if len(polynomial) != 65:
        raise RuntimeError(
            f"Unexpected generator degree: {len(polynomial) - 1}"
        )

    if any(coefficient not in (0, 1) for coefficient in polynomial):
        raise RuntimeError(
            "Generator polynomial coefficients are not binary"
        )

    result = 0

    for degree, coefficient in enumerate(polynomial):
        if coefficient:
            result |= 1 << degree

    return result


# ---------------------------------------------------------------------
# Response and syndrome utilities
# ---------------------------------------------------------------------

def _response_to_bits(response: bytes) -> list[int]:
    """Convert a 32-byte response into 256 MSB-first bits."""

    if not isinstance(response, bytes):
        raise TypeError("Response must be bytes")

    if len(response) != RESPONSE_SIZE:
        raise ValueError(
            f"Expected a {RESPONSE_SIZE}-byte response; "
            f"received {len(response)}"
        )

    return [
        (byte >> bit_position) & 1
        for byte in response
        for bit_position in range(7, -1, -1)
    ]


def _bits_to_response(bits: Sequence[int]) -> bytes:
    """Pack 256 bits into 32 bytes using MSB-first ordering."""

    if len(bits) != CODE_LENGTH:
        raise ValueError(f"Expected exactly {CODE_LENGTH} bits")

    packed = bytearray()

    for start in range(0, CODE_LENGTH, 8):
        value = 0

        for bit in bits[start:start + 8]:
            if bit not in (0, 1):
                raise ValueError(f"Invalid bit value: {bit!r}")

            value = (value << 1) | bit

        packed.append(value)

    return bytes(packed)


def compute_syndrome(response: bytes) -> bytes:
    """
    Compute the compressed syndrome of a 256-bit response.

    The first 255 coordinates produce BCH syndromes S1 through S16.
    Only odd-indexed syndromes are serialized because the even
    syndromes can be reconstructed using the Frobenius property.

    The final coordinate participates in the overall parity check.
    """

    bits = _response_to_bits(response)

    odd_syndromes = []

    for syndrome_index in ODD_SYNDROME_INDICES:
        syndrome_value = 0

        for coordinate in range(PARENT_CODE_LENGTH):
            if bits[coordinate]:
                syndrome_value ^= _alpha_power(
                    syndrome_index * coordinate
                )

        odd_syndromes.append(syndrome_value)

    overall_parity = 0

    for bit in bits:
        overall_parity ^= bit

    return bytes(odd_syndromes) + bytes([overall_parity << 7])


# ---------------------------------------------------------------------
# Syndrome decoding
# ---------------------------------------------------------------------

def _reconstruct_syndromes(compressed: bytes) -> list[int]:
    """Reconstruct S1 through S16 from the eight odd syndromes."""

    syndromes = [0] * 17

    for index, value in zip(
        ODD_SYNDROME_INDICES,
        compressed[:8],
    ):
        syndromes[index] = value

    for index in range(2, 17, 2):
        half_index = index // 2
        value = syndromes[half_index]
        syndromes[index] = _gf_mul(value, value)

    return syndromes


def _berlekamp_massey(sequence: Sequence[int]) -> list[int]:
    """
    Calculate the error-locator polynomial over GF(256).

    Polynomial coefficients are returned in ascending degree order.
    """

    count = len(sequence)

    locator = [0] * (count + 1)
    previous = [0] * (count + 1)

    locator[0] = 1
    previous[0] = 1

    degree = 0
    shift = 1
    previous_discrepancy = 1

    for n in range(count):
        discrepancy = sequence[n]

        for i in range(1, degree + 1):
            discrepancy ^= _gf_mul(
                locator[i],
                sequence[n - i],
            )

        if discrepancy == 0:
            shift += 1
            continue

        saved_locator = locator.copy()

        scale = _gf_div(
            discrepancy,
            previous_discrepancy,
        )

        for i in range(count + 1 - shift):
            if previous[i]:
                locator[i + shift] ^= _gf_mul(
                    scale,
                    previous[i],
                )

        if 2 * degree <= n:
            degree = n + 1 - degree
            previous = saved_locator
            previous_discrepancy = discrepancy
            shift = 1
        else:
            shift += 1

    locator = locator[:degree + 1]

    while len(locator) > 1 and locator[-1] == 0:
        locator.pop()

    return locator


def _evaluate_polynomial(
    polynomial: Sequence[int],
    value: int,
) -> int:
    """Evaluate a GF(256) polynomial using Horner's method."""

    result = 0

    for coefficient in reversed(polynomial):
        result = _gf_mul(result, value) ^ coefficient

    return result


def _chien_search(locator: Sequence[int]) -> list[int]:
    """Find parent-code error coordinates using Chien search."""

    error_positions = []

    for coordinate in range(PARENT_CODE_LENGTH):
        inverse_location = _alpha_power(-coordinate)

        if _evaluate_polynomial(locator, inverse_location) == 0:
            error_positions.append(coordinate)

    return error_positions


def decode_syndrome(syndrome: bytes) -> list[int]:
    """
    Decode a 9-byte syndrome into error coordinates.

    Returned coordinates range from 0 to 255.

    The decoder rejects:
      - malformed syndrome lengths;
      - non-zero reserved bits;
      - locator polynomials with too many errors;
      - locator polynomials without the expected number of roots;
      - error patterns that do not reproduce the supplied syndrome.
    """

    if not isinstance(syndrome, bytes):
        raise TypeError("Syndrome must be bytes")

    if len(syndrome) != SYNDROME_SIZE:
        raise ValueError(
            f"Expected a {SYNDROME_SIZE}-byte syndrome; "
            f"received {len(syndrome)}"
        )

    if syndrome[8] & 0x7F:
        raise ValueError("Reserved syndrome bits must be zero")

    syndromes = _reconstruct_syndromes(syndrome)

    sequence = syndromes[1:17]

    if not any(sequence):
        parent_errors = []
    else:
        locator = _berlekamp_massey(sequence)

        locator_degree = len(locator) - 1

        if locator_degree > CORRECTION_CAPABILITY:
            raise ValueError(
                "Syndrome exceeds the BCH error-correction capability"
            )

        parent_errors = _chien_search(locator)

        if len(parent_errors) != locator_degree:
            raise ValueError(
                "Could not locate a consistent set of BCH error positions"
            )

    # Recover the extension-bit error from the overall parity syndrome.
    overall_parity = (syndrome[8] >> 7) & 1
    parent_error_parity = len(parent_errors) & 1

    extension_error = overall_parity ^ parent_error_parity

    error_positions = list(parent_errors)

    if extension_error:
        error_positions.append(PARENT_CODE_LENGTH)

    if len(error_positions) > CORRECTION_CAPABILITY:
        raise ValueError(
            "Decoded error count exceeds the correction capability"
        )

    # Verify that the recovered error pattern reproduces the syndrome.
    error_bits = [0] * CODE_LENGTH

    for position in error_positions:
        error_bits[position] = 1

    error_response = _bits_to_response(error_bits)

    if compute_syndrome(error_response) != syndrome:
        raise ValueError(
            "Decoded error pattern does not reproduce the supplied syndrome"
        )

    return sorted(error_positions)


# ---------------------------------------------------------------------
# Reference-response reconciliation
# ---------------------------------------------------------------------

def reconcile_response(
    reference_response: bytes,
    device_syndrome: bytes,
) -> bytes:
    """
    Reconcile a verifier reference response against a Device syndrome.

    The Device sends the syndrome of its PUF response.
    The Verifier computes the syndrome of its reference response.

    Their XOR gives the syndrome of the difference/error vector.
    The decoded error positions are applied to the reference response.

    Returns the corrected reference response.
    """

    reference_bits = _response_to_bits(reference_response)

    if not isinstance(device_syndrome, bytes):
        raise TypeError("Device syndrome must be bytes")

    if len(device_syndrome) != SYNDROME_SIZE:
        raise ValueError(
            f"Expected a {SYNDROME_SIZE}-byte Device syndrome"
        )

    reference_syndrome = compute_syndrome(reference_response)

    difference_syndrome = bytes(
        reference_syndrome[i] ^ device_syndrome[i]
        for i in range(SYNDROME_SIZE)
    )

    error_positions = decode_syndrome(difference_syndrome)

    for position in error_positions:
        reference_bits[position] ^= 1

    corrected_response = _bits_to_response(reference_bits)

    if compute_syndrome(corrected_response) != device_syndrome:
        raise ValueError(
            "Reconciled response does not match the Device syndrome"
        )

    return corrected_response
