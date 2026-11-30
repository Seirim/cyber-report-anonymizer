"""Inventory ingest: turn any of the common inventory export formats into the
one thing Cyber Report needs — product, vendor, version, how many — and
nothing else.

Stephen's design (2026-11-30, approved): "we need to build an anonymization
step so we do not hold their sensitive info, we only hold what is needed to
generate trackers, and probably after that delete the uploaded scan", and an
offline tool users run locally to strip their data themselves.

ONE implementation serves both: the alert service (in memory — the upload is
never written to disk) and the offline anonymizer (tools/anonymizer/). Pure
standard library on purpose: no dependency to install, trivially auditable.

    from backend.inventory_ingest import ingest_bytes
    inv = ingest_bytes(data, file_name="scan.nessus", redact_terms=["Acme Corp"])
    inv.products      # [Product(name, vendor, version, count, cpe, purl), ...]
    inv.receipt       # what was read, kept and dropped (shown to the user)

Every parser reports how much sensitive material it discarded, so the
receipt the user sees is measured, not decorative.
"""
from .core import (MAX_BYTES, Inventory, Product, Receipt, Aggregator, IngestError, detect_format,
                   ingest_bytes, ingest_path, FORMAT_LABELS, looks_sensitive, to_dict)

__all__ = ["MAX_BYTES", "Inventory", "Product", "Receipt", "Aggregator", "IngestError", "detect_format",
           "ingest_bytes", "ingest_path", "FORMAT_LABELS", "looks_sensitive", "to_dict"]
