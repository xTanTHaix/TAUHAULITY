"""Zero-error GF(2) linear algebra and Boolean algebraic degeneracy auditor.

Why this belongs in the defense layer:
Memory XOR masks, key schedules, and entropy pools with hidden linear dependencies
over GF(2) collapse in O(m^3) classical polynomial time via Gaussian elimination
even before any BQP computer is needed. All computations here operate strictly over
Python integer bitvectors and fractions.Fraction rationals (zero floats).
"""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
from typing import Iterable, Sequence


def rref_gf2(rows: Iterable[int], ncols: int) -> tuple[list[int], list[int]]:
    """Compute reduced row echelon form of integer bitmask rows over GF(2)."""
    if ncols < 1:
        raise ValueError("ncols must be positive")
    mask = (1 << ncols) - 1
    work = [int(r) & mask for r in rows]
    pivots: list[int] = []
    r = 0
    for col in range(ncols):
        bit = 1 << col
        sel = None
        for idx in range(r, len(work)):
            if work[idx] & bit:
                sel = idx
                break
        if sel is None:
            continue
        work[r], work[sel] = work[sel], work[r]
        pivot_row = work[r]
        for idx in range(len(work)):
            if idx != r and (work[idx] & bit):
                work[idx] ^= pivot_row
        pivots.append(col)
        r += 1
        if r == len(work):
            break
    return work[:r], pivots


def rank_gf2(rows: Iterable[int], ncols: int) -> int:
    """Exact rank over GF(2) of integer bit-vector rows."""
    return len(rref_gf2(rows, ncols)[1])


def solve_affine_gf2(
    equations: Iterable[tuple[int, int]],
    ncols: int,
) -> tuple[int, list[int]] | None:
    """Solve <mask_i, x> = rhs_i (mod 2) over GF(2), returning (x0, nullspace_basis) or None."""
    if ncols < 1:
        raise ValueError("ncols must be positive")
    mask = (1 << ncols) - 1
    rows = [(int(mk) & mask, int(rb) & 1) for mk, rb in equations]
    pivots: list[int] = []
    r = 0
    for col in range(ncols):
        bit = 1 << col
        sel = None
        for idx in range(r, len(rows)):
            if rows[idx][0] & bit:
                sel = idx
                break
        if sel is None:
            continue
        rows[r], rows[sel] = rows[sel], rows[r]
        piv_mk, piv_rb = rows[r]
        for idx in range(len(rows)):
            if idx != r and (rows[idx][0] & bit):
                rows[idx] = (rows[idx][0] ^ piv_mk, rows[idx][1] ^ piv_rb)
        pivots.append(col)
        r += 1
        if r == len(rows):
            break

    for mk, rb in rows:
        if mk == 0 and rb == 1:
            return None

    x0 = 0
    for row_idx, col in enumerate(pivots):
        if rows[row_idx][1]:
            x0 |= 1 << col

    pivot_set = set(pivots)
    basis: list[int] = []
    for free_col in range(ncols):
        if free_col in pivot_set:
            continue
        vec = 1 << free_col
        for row_idx, col in enumerate(pivots):
            if rows[row_idx][0] & (1 << free_col):
                vec |= 1 << col
        basis.append(vec)
    return x0, basis


def anf_gf2(truth_table: int, n_bits: int) -> list[int]:
    """Return exact GF(2) Mobius Algebraic Normal Form (ANF) coefficients."""
    if not (1 <= n_bits <= 12):
        raise ValueError("n_bits must be between 1 and 12")
    size = 1 << n_bits
    if truth_table < 0 or truth_table >> size:
        raise ValueError("truth_table out of range for n_bits")
    coeffs = [(truth_table >> x) & 1 for x in range(size)]
    for bit in range(n_bits):
        stride = 1 << bit
        for pos in range(size):
            if pos & stride:
                coeffs[pos] ^= coeffs[pos ^ stride]
    return coeffs


def algebraic_degree_gf2(truth_table: int, n_bits: int) -> int:
    """Return exact algebraic degree deg_2(f) over GF(2)."""
    coeffs = anf_gf2(truth_table, n_bits)
    return max((idx.bit_count() for idx, val in enumerate(coeffs) if val), default=0)


def walsh_hadamard_exact(truth_table: int, n_bits: int) -> list[int]:
    """Compute exact integer Walsh-Hadamard spectrum W_f(w) for all w in {0,1}^n."""
    if not (1 <= n_bits <= 12):
        raise ValueError("n_bits must be between 1 and 12")
    size = 1 << n_bits
    if truth_table < 0 or truth_table >> size:
        raise ValueError("truth_table out of range for n_bits")
    vec = [1 if ((truth_table >> x) & 1) == 0 else -1 for x in range(size)]
    step = 1
    while step < size:
        for base in range(0, size, step << 1):
            for offset in range(step):
                a = vec[base + offset]
                b = vec[base + offset + step]
                vec[base + offset] = a + b
                vec[base + offset + step] = a - b
        step <<= 1
    return vec


@dataclass(frozen=True, slots=True)
class BooleanAudit:
    """Exact rational/integer algebraic strength report of an n-bit Boolean map."""

    n_bits: int
    weight: int
    balanced: bool
    algebraic_degree: int
    nonlinearity: int
    max_walsh_abs: int
    bias_fraction: Fraction
    is_linear_or_affine: bool


def audit_boolean_function(truth_table: int, n_bits: int) -> BooleanAudit:
    """Audit a packed truth table over {0,1}^n with zero floating-point arithmetic."""
    spec = walsh_hadamard_exact(truth_table, n_bits)
    deg = algebraic_degree_gf2(truth_table, n_bits)
    max_abs = max(abs(v) for v in spec)
    size = 1 << n_bits
    nl = (size - max_abs) // 2
    wt = truth_table.bit_count()
    bias = Fraction(abs(wt - (size // 2)), size)
    return BooleanAudit(
        n_bits=n_bits,
        weight=wt,
        balanced=(wt * 2 == size),
        algebraic_degree=deg,
        nonlinearity=nl,
        max_walsh_abs=max_abs,
        bias_fraction=bias,
        is_linear_or_affine=(nl == 0),
    )


@dataclass(frozen=True, slots=True)
class MaskAuditReport:
    """GF(2) rank & transition-linearity report for a sequence of mask samples."""

    sample_count: int
    width_bits: int
    observed_rank: int
    full_rank: bool
    rank_ratio: Fraction
    zero_count: int
    duplicate_count: int
    adjacent_linear_collisions: int
    healthy: bool
    reason: str


def audit_mask_stream(
    samples: Sequence[bytes],
    *,
    width_bits: int = 64,
) -> MaskAuditReport:
    """Audit mask samples for GF(2) rank collapse, reuse, or constant-shift linearity."""
    if width_bits not in (32, 64, 128, 256):
        raise ValueError("width_bits must be one of 32, 64, 128, 256")
    byte_width = width_bits // 8
    rows: list[int] = []
    seen: set[int] = set()
    zeros = 0
    dups = 0
    for buf in samples:
        if len(buf) < byte_width:
            raise ValueError(f"sample length {len(buf)} < required {byte_width} bytes")
        val = int.from_bytes(buf[:byte_width], "big")
        if val == 0:
            zeros += 1
        if val in seen:
            dups += 1
        seen.add(val)
        rows.append(val)

    target_rank = min(len(rows), width_bits)
    obs_rank = rank_gf2(rows, width_bits) if rows else 0
    linear_deltas = 0
    if len(rows) >= 3:
        deltas = [rows[i] ^ rows[i - 1] for i in range(1, len(rows))]
        if len(set(deltas)) < len(deltas):
            linear_deltas = len(deltas) - len(set(deltas))

    full = bool(rows) and obs_rank == target_rank
    ratio = Fraction(obs_rank, target_rank) if target_rank else Fraction(0, 1)
    healthy = bool(rows) and zeros == 0 and dups == 0 and full and linear_deltas == 0
    if not rows:
        reason = "no samples supplied"
    elif zeros:
        reason = f"degenerate all-zero mask observed ({zeros} time(s))"
    elif dups:
        reason = f"reused mask observed ({dups} duplicate(s))"
    elif not full:
        reason = f"GF(2) rank deficiency: {obs_rank}/{target_rank}"
    elif linear_deltas:
        reason = f"repeated XOR delta pattern detected ({linear_deltas} collision(s))"
    else:
        reason = f"full GF(2) rank {obs_rank}/{target_rank} verified"

    return MaskAuditReport(
        sample_count=len(rows),
        width_bits=width_bits,
        observed_rank=obs_rank,
        full_rank=full,
        rank_ratio=ratio,
        zero_count=zeros,
        duplicate_count=dups,
        adjacent_linear_collisions=linear_deltas,
        healthy=healthy,
        reason=reason,
    )
