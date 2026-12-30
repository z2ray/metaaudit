"""MetaAudit: evidence-first auditing of package registry metadata.

MetaAudit reads the metadata a registry publishes (license, repository,
version, provenance attestation), checks each claim against an upstream
source, and emits one *evidence record* per claim. Records are either a
``match``, a ``mismatch`` or ``unavailable``; missing evidence is never
reported as a mismatch.
"""

from __future__ import annotations

__version__ = "0.2.0"

__all__ = ["__version__"]
