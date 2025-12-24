# Copyright (c) OpenMMLab. All rights reserved.
import copy
import dataclasses
import hashlib
import json
import os
import platform
import shutil
from typing import Any, Dict, List, Optional, Union

from lmdeploy.version import __version__

RUNTIME_MANIFEST_SCHEMA_VERSION = "0.1"


def _redact_value(key: str, value: Any) -> Any:
    """Sanitize a single value based on key name or value pattern."""
    if not isinstance(key, str):
        return value

    key_lower = key.lower()
    # Keys that often contain secrets
    sensitive_substrings = [
        "key", "token", "secret", "password", "passwd", "authorization",
        "cookie", "session"
    ]

    # Check key name
    for s in sensitive_substrings:
        if s in key_lower:
            return "REDACTED"

    # Check value if it's a string (heuristic and parsing for URLs with creds)
    if isinstance(value, str) and "://" in value:
        try:
            from urllib.parse import urlparse, urlunparse
            parsed = urlparse(value)
            if parsed.password:
                # Reconstruct with redacted password
                netloc = parsed.netloc.replace(f":{parsed.password}@", ":REDACTED@")
                parsed = parsed._replace(netloc=netloc)
                return urlunparse(parsed)
        except Exception:
            # Fallback to simple string check if parsing fails
            pass
            
        if "@" in value and "://" in value:
             # simple naive check
             try:
                scheme_rest = value.split("://", 1)
                if len(scheme_rest) == 2:
                    scheme, rest = scheme_rest
                    if "@" in rest:
                        _, host_path = rest.split("@", 1)
                        return f"{scheme}://REDACTED@{host_path}"
             except Exception:
                pass

    return value


def sanitize_config(obj: Any) -> Any:
    """Recursively sanitize a config object (dict, list, dataclass, or primitive)."""
    if dataclasses.is_dataclass(obj):
        return sanitize_config(dataclasses.asdict(obj))

    if isinstance(obj, dict):
        new_dict = {}
        for k, v in obj.items():
            # If the value is a complex object, recurse.
            # If it's a primitive, _redact_value might replace it.
            # We first sanitize the value structure, then potentially redact the result if the key is sensitive.
            sanitized_v = sanitize_config(v)
            new_dict[k] = _redact_value(k, sanitized_v)
        return new_dict

    if isinstance(obj, (list, tuple)):
        return [sanitize_config(x) for x in obj]

    return obj


def get_canonical_json(obj: Any) -> str:
    """Produce stable JSON string."""
    # default=str handles objects like PosixPath or enums roughly
    return json.dumps(obj,
                      sort_keys=True,
                      separators=(",", ":"),
                      ensure_ascii=False,
                      default=str)


def compute_config_digest(config_obj: Any) -> str:
    """Compute sha256 digest of the canonical JSON representation."""
    json_str = get_canonical_json(config_obj)
    return hashlib.sha256(json_str.encode("utf-8")).hexdigest()


def build_runtime_metadata(args: Any, **kwargs) -> Dict[str, Any]:
    """
    Construct the runtime manifest dictionary.
    
    Args:
        args: The parsed CLI arguments (Namespace).
        **kwargs: Additional configuration objects (e.g., backend_config).
    """

    # Gather sanitized args
    # args is an argparse.Namespace usually
    args_dict = vars(args) if hasattr(args, "__dict__") else {}
    sanitized_args = sanitize_config(args_dict)

    # Gather effective config (args + resolved configs)
    # This is what we hash for the config_digest
    effective_config = {"args": sanitized_args}

    for k, v in kwargs.items():
        if v is not None:
            effective_config[k] = sanitize_config(v)

    config_digest = compute_config_digest(effective_config)


    # Platform info
    platform_info = {
        "os": platform.system(),
        "release": platform.release(),
        "arch": platform.machine(),
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
    }

    # Model info (best effort)
    model_info = {}
    if hasattr(args, "model_path") and args.model_path:
        model_info["identifier"] = str(args.model_path)
    if hasattr(args, "model_name") and args.model_name:
        model_info["name"] = args.model_name

    # GPU info (best effort)
    gpus = []
    try:
        # Import accessible only if installed
        import torch
        if torch.cuda.is_available():
            for i in range(torch.cuda.device_count()):
                gpus.append({
                    "name": torch.cuda.get_device_name(i),
                    "count": 1
                })
    except ImportError:
        pass

    metadata = {
        "schema_version": RUNTIME_MANIFEST_SCHEMA_VERSION,
        "producer": "lmdeploy",
        "producer_version": __version__,
        "python": {
            "version": platform_info["python_version"],
            "implementation": platform_info["python_implementation"],
        },
        "platform": {
            "os": platform_info["os"],
            "arch": platform_info["arch"],
            "machine": platform_info["arch"]
        },
        "engine": {
            "name": "lmdeploy",
            "version": __version__
        },
        "config": {
            "args": sanitized_args,
            "config_digest": config_digest
        },
        "model": model_info,
        "gpus": gpus,
    }
    
    # Add extra configs to output
    for k, v in kwargs.items():
        if v is not None:
            metadata["config"][k] = sanitize_config(v)
    
    return metadata


def write_json_atomic(path: str, data: Dict[str, Any]) -> None:
    """Write JSON data to path atomically."""
    # Ensure parent directory exists
    dirname = os.path.dirname(os.path.abspath(path))
    if dirname and not os.path.exists(dirname):
        raise FileNotFoundError(
            f"Parent directory does not exist: {dirname}. "
            "Please create it before writing runtime metadata.")

    tmp_path = path + ".tmp"
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())

        os.replace(tmp_path, path)
    except Exception as e:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise e
