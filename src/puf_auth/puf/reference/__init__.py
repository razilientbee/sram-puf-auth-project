"""PUF reference selection, generation, and persistence."""

from puf_auth.puf.reference.generator import (
    ReferenceGenerationError,
    ReferenceGenerationResult,
    generate_reference,
)
from puf_auth.puf.reference.persistence import (
    ReferencePersistenceError,
    load_reference_vector,
    save_reference_vector,
)
from puf_auth.puf.reference.selection import (
    ReferenceSelection,
    ReferenceSelectionError,
    select_stable_positions,
)

__all__ = [
    "ReferenceGenerationError",
    "ReferenceGenerationResult",
    "ReferencePersistenceError",
    "ReferenceSelection",
    "ReferenceSelectionError",
    "generate_reference",
    "load_reference_vector",
    "save_reference_vector",
    "select_stable_positions",
]