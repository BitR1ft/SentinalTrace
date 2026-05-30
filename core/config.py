# core/config.py
import yaml
import logging
import os
from pathlib import Path

logger = logging.getLogger(__name__)

DEFAULTS = {
    "monitor":   {"poll_interval": 1.0, "max_processes": 500},
    "tracer":    {"max_queue_size": 50000, "sampling_rate": 1},
    "database":  {"path": "sentineltrace.db", "max_size_mb": 500, "retention_days": 7},
    "logging":   {"level": "INFO", "file": "logs/sentineltrace.log",
                  "max_bytes": 10485760, "backup_count": 5},
    "detection": {"score_decay_per_minute": 5.0, "cooldown_seconds": 30,
                  "alert_threshold": 10},
    "gui":       {"refresh_interval_ms": 1000, "max_event_stream_lines": 10000,
                  "dark_theme": True},
}


class ConfigManager:
    _instance = None

    def __init__(self, config_path: str = "config/config.yaml"):
        self._path = config_path
        self._data = {}
        self._load()

    @classmethod
    def instance(cls, config_path: str = "config/config.yaml"):
        if cls._instance is None:
            cls._instance = cls(config_path)
        return cls._instance

    def _load(self):
        self._data = dict(DEFAULTS)
        if not os.path.exists(self._path):
            logger.warning("Config file not found at %s — using defaults", self._path)
            return
        try:
            with open(self._path) as f:
                loaded = yaml.safe_load(f) or {}
            for section, values in loaded.items():
                if section in self._data and isinstance(values, dict):
                    self._data[section].update(values)
                else:
                    self._data[section] = values
            logger.info("Config loaded from %s", self._path)
        except Exception as e:
            logger.error("Failed to load config: %s — using defaults", e)

    def get(self, section: str, key: str, fallback=None):
        return self._data.get(section, {}).get(key, fallback)

    def reload(self):
        self._load()
        logger.info("Config reloaded")
