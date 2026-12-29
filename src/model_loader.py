"""Flaw 1 Remediation (CWE-502): Safe ML Model Loader (Rejects Pickle, Enforces SafeTensors)."""

from __future__ import annotations

import json
import struct
from dataclasses import dataclass
from typing import Any, Dict

MAX_MODEL_BYTES = 50 * 1024 * 1024  # 50 MB upper bound
MAX_HEADER_BYTES = 1024 * 1024      # 1 MB JSON header upper bound
ALLOWED_DTYPES = {"F64", "F32", "F16", "BF16", "I64", "I32", "I16", "I8", "U8", "BOOL"}
BLOCKED_EXTENSIONS = (".pkl", ".pickle", ".pt", ".pth", ".bin", ".joblib", ".dill")


class ModelValidationError(Exception):
    """Raised when an uploaded model violates format, header, or safety constraints."""

    def __init__(self, message: str, status_code: int = 415) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


@dataclass(frozen=True)
class ValidatedModelMetadata:
    filename: str
    format_name: str
    tensor_count: int
    tensors: Dict[str, Any]


def load_safe_model(filename: str, payload: bytes) -> ValidatedModelMetadata:
    """Validate a data-only .safetensors payload without deserializing executable objects.

    Controls applied:
    - Rejects empty payloads (400) and oversized uploads > 50 MB (413).
    - Blocks unsafe serialization extensions (.pkl, .pickle, .pt, .pth, .bin, .joblib, .dill).
    - Inspects raw leading byte for Python pickle protocol marker (0x80) even if renamed.
    - Parses the uint64 little-endian header length and JSON tensor metadata strictly.
    - Validates tensor dtypes against an explicit allowlist, non-negative shape ints,
      and bounded data_offsets inside the payload length.
    """
    if not isinstance(filename, str) or not filename.strip():
        raise ModelValidationError("Invalid model filename.", status_code=400)
    if not isinstance(payload, (bytes, bytearray)) or len(payload) == 0:
        raise ModelValidationError("Empty model payload rejected.", status_code=400)
    if len(payload) > MAX_MODEL_BYTES:
        raise ModelValidationError("Model file exceeds 50 MB limit.", status_code=413)

    lower_name = filename.strip().lower()
    if lower_name.endswith(BLOCKED_EXTENSIONS):
        raise ModelValidationError(
            "Unsafe serialization format blocked; only .safetensors is permitted.",
            status_code=415,
        )
    if not lower_name.endswith(".safetensors"):
        raise ModelValidationError(
            "Unsupported model extension; expected .safetensors.",
            status_code=415,
        )

    # Detect Python pickle protocol header magic byte (0x80) even when renamed to .safetensors
    if payload[0] == 0x80:
        raise ModelValidationError(
            "Pickle opcode stream detected and rejected before deserialization.",
            status_code=415,
        )
    if len(payload) < 8:
        raise ModelValidationError("Truncated safetensors header.", status_code=415)

    (header_len,) = struct.unpack("<Q", payload[:8])
    if header_len == 0 or header_len > MAX_HEADER_BYTES or (8 + header_len) > len(payload):
        raise ModelValidationError("Invalid safetensors header length.", status_code=415)

    try:
        header_raw = bytes(payload[8 : 8 + header_len]).decode("utf-8")
        header_obj = json.loads(header_raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ModelValidationError("Malformed safetensors JSON metadata.", status_code=415) from exc

    if not isinstance(header_obj, dict) or not header_obj:
        raise ModelValidationError("Safetensors metadata must be a non-empty JSON object.", status_code=415)

    data_section_len = len(payload) - (8 + header_len)
    tensor_entries: Dict[str, Any] = {}
    for key, spec in header_obj.items():
        if key == "__metadata__":
            if not isinstance(spec, dict):
                raise ModelValidationError("Invalid '__metadata__' object.", status_code=415)
            continue
        if not isinstance(spec, dict):
            raise ModelValidationError(f"Invalid tensor entry for '{key}'.", status_code=415)

        dtype = spec.get("dtype")
        shape = spec.get("shape")
        offsets = spec.get("data_offsets")

        if dtype not in ALLOWED_DTYPES:
            raise ModelValidationError(f"Disallowed dtype '{dtype}' in tensor '{key}'.", status_code=415)
        if not isinstance(shape, list) or not all(isinstance(d, int) and not isinstance(d, bool) and d >= 0 for d in shape):
            raise ModelValidationError(f"Invalid shape specification in tensor '{key}'.", status_code=415)
        if (
            not isinstance(offsets, list)
            or len(offsets) != 2
            or not all(isinstance(o, int) and not isinstance(o, bool) for o in offsets)
            or not (0 <= offsets[0] <= offsets[1] <= data_section_len)
        ):
            raise ModelValidationError(f"Out-of-bounds data_offsets in tensor '{key}'.", status_code=415)

        tensor_entries[key] = {"dtype": dtype, "shape": shape}

    if not tensor_entries:
        raise ModelValidationError("No valid tensors found in safetensors archive.", status_code=415)

    return ValidatedModelMetadata(
        filename=filename.strip(),
        format_name="safetensors",
        tensor_count=len(tensor_entries),
        tensors=tensor_entries,
    )
