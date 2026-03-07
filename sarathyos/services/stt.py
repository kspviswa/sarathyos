"""STT Service using whisper-cpp."""

import json
import os
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from fastapi import UploadFile

from sarathyos.base import HostService


class STTService(HostService):
    """Speech-to-Text service using whisper-cli."""

    def __init__(self, whisper_cli: str = "whisper-cli", model_path: str = "", model: str = "base"):
        super().__init__(
            name="stt",
            version="0.1.0",
            description="Speech-to-Text service using whisper-cpp",
        )
        self.whisper_cli = whisper_cli
        self.model_path = model_path
        self.model = model
        self._model_loaded = False

    def _get_endpoints(self) -> list[str]:
        return ["/api/v1/stt"]

    def start(self) -> None:
        """Start the STT service."""
        self._running = True
        # Check if whisper-cli is available
        try:
            result = subprocess.run(
                [self.whisper_cli, "--help"],
                capture_output=True,
                timeout=5,
            )
            if result.returncode == 0:
                self._model_loaded = True
        except (FileNotFoundError, subprocess.TimeoutExpired):
            self._model_loaded = False
        self._running = True

    def stop(self) -> None:
        """Stop the STT service."""
        self._running = False

    def health_check(self) -> dict[str, Any]:
        """Check STT service health."""
        whisper_available = self._check_whisper_available()
        return {
            "healthy": whisper_available,
            "service": self.name,
            "model": self.model,
            "model_path": self.model_path,
            "whisper_available": whisper_available,
        }

    def _check_whisper_available(self) -> bool:
        """Check if whisper-cli is available."""
        try:
            result = subprocess.run(
                [self.whisper_cli, "--help"],
                capture_output=True,
                timeout=5,
            )
            return result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False

    async def process_request(self, audio: UploadFile) -> dict[str, Any]:
        """Process STT request."""
        start_time = time.time()

        try:
            # Save uploaded audio to temp file
            with tempfile.NamedTemporaryFile(delete=False, suffix=".wav") as tmp:
                content = await audio.read()
                tmp.write(content)
                tmp_path = tmp.name

            try:
                # Build whisper-cli command
                cmd = [
                    self.whisper_cli,
                    "-f", tmp_path,
                    "-l", "auto",
                    "-t", "8",
                ]

                # Add model path if provided
                if self.model_path:
                    cmd.extend(["-m", self.model_path])

                cmd.append("--output-json")

                # Run whisper-cli
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )

                if result.returncode != 0:
                    raise RuntimeError(f"whisper-cli failed: {result.stderr}")

                # Parse output - extract text from timestamp format
                # Format: [00:00:00.000 --> 00:00:05.440]   Transcribed text
                lines = result.stdout.strip().split("\n")
                text_parts = []
                for line in lines:
                    # Find closing bracket and extract text after it
                    idx = line.find("]")
                    if idx != -1 and "-->" in line:
                        text = line[idx+1:].strip()
                        if text:
                            text_parts.append(text)
                text = " ".join(text_parts)

                latency_ms = (time.time() - start_time) * 1000
                self.update_stats(latency_ms, error=False)

                return {
                    "text": text,
                    "language": "auto",
                    "duration": latency_ms / 1000.0,
                }

            finally:
                # Clean up temp file
                os.unlink(tmp_path)

        except Exception as e:
            latency_ms = (time.time() - start_time) * 1000
            self.update_stats(latency_ms, error=True)
            raise RuntimeError(f"STT processing failed: {str(e)}")
