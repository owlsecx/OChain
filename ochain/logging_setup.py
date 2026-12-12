from __future__ import annotations

import json
import logging
from typing import Optional

_file_logger: Optional[logging.Logger] = None


def setup_file_logger(log_path: str) -> logging.Logger:
    global _file_logger
    lgr = logging.getLogger("ochain")
    lgr.setLevel(logging.DEBUG)
    if not lgr.handlers:
        fh = logging.FileHandler(log_path, encoding="utf-8")
        fh.setFormatter(logging.Formatter(
            "%(asctime)s [%(levelname)s] %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%SZ"
        ))
        lgr.addHandler(fh)
    _file_logger = lgr
    return lgr


def _flog(level: str, msg: str, **kwargs):
    if _file_logger:
        extra = " | " + json.dumps(kwargs, ensure_ascii=False) if kwargs else ""
        getattr(_file_logger, level.lower(), _file_logger.info)(msg + extra)
