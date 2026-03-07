"""Logging utilities for Sarathyos."""

import logging
import sys
from pathlib import Path
from typing import Optional


def setup_logger(
    name: str = "sarathyos",
    level: str = "INFO",
    log_file: Optional[str] = None,
) -> logging.Logger:
    """Setup logger with console and optional file handler."""

    # Suppress noisy third-party loggers
    suppress_loggers = [
        "urllib3",
        "urllib3.connectionpool",
        "transformers",
        "transformers.modeling_utils",
        "transformers.tokenization_utils",
        "huggingface_hub",
        "httpstream",
        "requests",
        "parler_tts",
        "parler_tts.modeling_parler_tts",
    ]
    for logger_name in suppress_loggers:
        logging.getLogger(logger_name).setLevel(logging.WARNING)

    logger = logging.getLogger(name)
    logger.setLevel(getattr(logging, level.upper()))

    # Enable propagation to parent loggers (for uvicorn)
    logger.propagate = False

    # Remove existing handlers
    logger.handlers.clear()

    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(getattr(logging, level.upper()))
    console_formatter = logging.Formatter(
        "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    console_handler.setFormatter(console_formatter)
    logger.addHandler(console_handler)

    # File handler
    if log_file:
        log_path = Path(log_file).expanduser()
        log_path.parent.mkdir(parents=True, exist_ok=True)

        file_handler = logging.FileHandler(log_path)
        file_handler.setLevel(getattr(logging, level.upper()))
        file_formatter = logging.Formatter(
            "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        file_handler.setFormatter(file_formatter)
        logger.addHandler(file_handler)

    # Configure root logger to capture all logs
    root_logger = logging.getLogger()
    root_logger.setLevel(getattr(logging, level.upper()))

    # Remove default handlers from root logger
    root_logger.handlers.clear()

    # Add file handler to root logger
    if log_file:
        root_handler = logging.FileHandler(log_path)
        root_handler.setLevel(getattr(logging, level.upper()))
        root_handler.setFormatter(file_formatter)
        root_logger.addHandler(root_handler)

    # Also add console handler to root for important messages
    root_console_handler = logging.StreamHandler(sys.stdout)
    root_console_handler.setLevel(getattr(logging, level.upper()))
    root_console_handler.setFormatter(console_formatter)
    root_logger.addHandler(root_console_handler)

    return logger


def get_logger(name: str = "sarathyos") -> logging.Logger:
    """Get existing logger."""
    return logging.getLogger(name)
