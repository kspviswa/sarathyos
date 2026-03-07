"""Configuration management for Sarathyos."""

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass
class ServerConfig:
    """Server configuration."""

    host: str = "0.0.0.0"
    port: int = 18791


@dataclass
class PathsConfig:
    """Paths configuration."""

    whisper_cli: str = "whisper-cli"
    whisper_model: str = ""
    tts_model_dir: str = "./indic-models"


@dataclass
class ServiceConfig:
    """Individual service configuration."""

    enabled: bool = True


@dataclass
class LoggingConfig:
    """Logging configuration."""

    level: str = "INFO"
    file: str = "~/.sarathyos/logs/sarathyos.log"


@dataclass
class Config:
    """Main configuration."""

    server: ServerConfig = field(default_factory=ServerConfig)
    paths: PathsConfig = field(default_factory=PathsConfig)
    services: dict[str, ServiceConfig] = field(default_factory=dict)
    logging: LoggingConfig = field(default_factory=LoggingConfig)

    @classmethod
    def from_file(cls, path: str | Path) -> "Config":
        """Load configuration from YAML file."""
        with open(path) as f:
            data = yaml.safe_load(f)

        config = cls()

        if "server" in data:
            config.server = ServerConfig(**data["server"])

        if "paths" in data:
            config.paths = PathsConfig(**data["paths"])

        if "services" in data:
            config.services = {
                name: ServiceConfig(**svc) for name, svc in data["services"].items()
            }

        if "logging" in data:
            config.logging = LoggingConfig(**data["logging"])

        return config

    @classmethod
    def from_env(cls) -> "Config":
        """Load configuration from environment variables."""
        config = cls()

        if host := os.getenv("SARATHYOS_HOST"):
            config.server.host = host
        if port := os.getenv("SARATHYOS_PORT"):
            config.server.port = int(port)
        if whisper_cli := os.getenv("SARATHYOS_WHISPER_CLI"):
            config.paths.whisper_cli = whisper_cli
        if models_dir := os.getenv("SARATHYOS_MODELS_DIR"):
            config.paths.tts_model_dir = models_dir
        if tts_model_dir := os.getenv("SARATHYOS_TTS_MODEL_DIR"):
            config.paths.tts_model_dir = tts_model_dir
        if log_level := os.getenv("SARATHYOS_LOG_LEVEL"):
            config.logging.level = log_level

        return config

    def to_dict(self) -> dict[str, Any]:
        """Convert config to dictionary."""
        return {
            "server": {"host": self.server.host, "port": self.server.port},
            "paths": {
                "whisper_cli": self.paths.whisper_cli,
                "whisper_model": self.paths.whisper_model,
                "tts_model_dir": self.paths.tts_model_dir,
            },
            "services": {
                name: {"enabled": svc.enabled}
                for name, svc in self.services.items()
            },
            "logging": {
                "level": self.logging.level,
                "file": self.logging.file,
            },
        }


def get_config(config_path: str | None = None) -> Config:
    """Get configuration from ~/.sarathyos/config.yaml."""
    # Determine config file path
    if config_path:
        config_file = Path(config_path)
    else:
        config_file = Path("~/.sarathyos/config.yaml").expanduser()

    if not config_file.exists():
        raise FileNotFoundError(
            f"Config file not found: {config_file}. "
            "Please create ~/.sarathyos/config.yaml"
        )

    return Config.from_file(config_file)


def get_data_dir() -> Path:
    """Get Sarathyos data directory."""
    return Path.home() / ".sarathyos"


def get_pidfile_path() -> Path:
    """Get path to pidfile."""
    return get_data_dir() / "sarathyos.pid"


def get_token_path() -> Path:
    """Get path to token file."""
    return get_data_dir() / "token"


def get_log_path() -> Path:
    """Get path to log file."""
    return Path("~/.sarathyos/logs/sarathyos.log").expanduser()
