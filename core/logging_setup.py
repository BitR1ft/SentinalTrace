# core/logging_setup.py
import logging
import logging.handlers
import os
from core.config import ConfigManager


def setup_logging():
    cfg      = ConfigManager.instance()
    level    = getattr(logging, cfg.get("logging", "level", "INFO"))
    log_file = cfg.get("logging", "file", "logs/sentineltrace.log")
    max_bytes   = cfg.get("logging", "max_bytes",    10_485_760)
    backup_count = cfg.get("logging", "backup_count", 5)

    os.makedirs(os.path.dirname(log_file), exist_ok=True)

    fmt = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s — %(message)s"
    )

    # Rotating file handler
    fh = logging.handlers.RotatingFileHandler(
        log_file, maxBytes=max_bytes, backupCount=backup_count
    )
    fh.setFormatter(fmt)
    fh.setLevel(level)

    # Console handler
    ch = logging.StreamHandler()
    ch.setFormatter(fmt)
    ch.setLevel(level)

    root = logging.getLogger()
    root.setLevel(level)
    root.addHandler(fh)
    root.addHandler(ch)

    logging.info("Logging initialised — level=%s file=%s", 
                 cfg.get("logging", "level"), log_file)
