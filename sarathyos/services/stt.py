"""STT Service using whisper-cpp."""

import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from fastapi import UploadFile

from sarathyos.base import HostService
from sarathyos.utils.logger import get_logger


class STTService(HostService):
    """Speech-to-Text service using whisper-cli."""

    def __init__(self, whisper_cli: str = "whisper-cli", model_path: str = ""):
        super().__init__(
            name="stt",
            version="0.1.0",
            description="Speech-to-Text service using whisper-cpp",
        )
        self.whisper_cli = whisper_cli
        self.model_path = model_path
        self._model_loaded = False
        self._logger = get_logger("sarathyos.stt")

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

    def _get_env_with_ggml_path(self) -> dict[str, Any]:
        """Get environment variables with GGML_METAL_PATH_RESOURCES set."""
        env = os.environ.copy()
        whisper_cpp_path = shutil.which("whisper-cpp")
        if whisper_cpp_path:
            try:
                result_brew = subprocess.run(
                    ["brew", "--prefix", "whisper-cpp"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if result_brew.returncode == 0:
                    brew_prefix = result_brew.stdout.strip()
                    env["GGML_METAL_PATH_RESOURCES"] = f"{brew_prefix}/share/whisper-cpp"
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass
        return env

    def _convert_to_wav(self, input_path: str, output_path: str) -> bool:
        """Convert audio file to WAV using ffmpeg. Returns True if successful."""
        try:
            result = subprocess.run(
                ["ffmpeg", "-y", "-i", input_path, "-ar", "16000", "-ac", "1", output_path],
                capture_output=True,
                timeout=60,
            )
            return result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False

    def _run_whisper(self, audio_path: str) -> subprocess.CompletedProcess:
        """Run whisper-cli on the given audio file."""
        cmd = [
            self.whisper_cli,
            "-f", audio_path,
            "-l", "auto",
            "-t", "8",
        ]

        # Add model path if provided
        if self.model_path:
            cmd.extend(["-m", self.model_path])

        cmd.append("--output-json")

        env = self._get_env_with_ggml_path()

        return subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    async def process_request(self, audio: UploadFile) -> dict[str, Any]:
        """Process STT request."""
        start_time = time.time()

        # Get original filename to detect format
        original_filename = audio.filename or "audio"
        self._logger.info(f"STT request received: file='{original_filename}'")

        # Extract extension (with or without dot)
        ext = os.path.splitext(original_filename)[1].lstrip(".").lower() if "." in original_filename else "wav"

        # Supported formats by whisper-cli: flac, mp3, ogg, wav
        supported_formats = {"flac", "mp3", "ogg", "wav"}
        needs_conversion = ext not in supported_formats

        try:
            # Save uploaded audio to temp file with appropriate extension
            with tempfile.NamedTemporaryFile(delete=False, suffix=f".{ext}") as tmp:
                content = await audio.read()
                tmp.write(content)
                tmp_path = tmp.name

            wav_path = None

            try:
                # First attempt: try whisper-cli directly
                result = self._run_whisper(tmp_path)

                # Second attempt: if whisper-cli failed and format is not supported, try converting with ffmpeg
                if result.returncode != 0 and needs_conversion:
                    # Try ffmpeg conversion
                    with tempfile.NamedTemporaryFile(delete=False, suffix=".wav") as wav_tmp:
                        wav_path = wav_tmp.name

                    if self._convert_to_wav(tmp_path, wav_path):
                        result = self._run_whisper(wav_path)
                    else:
                        # ffmpeg conversion failed, try original file anyway
                        result = self._run_whisper(tmp_path)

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
                self._logger.info(f"STT request completed: text='{text[:50]}...' latency={latency_ms:.0f}ms")

                return {
                    "text": text,
                    "language": "auto",
                    "duration": latency_ms / 1000.0,
                }

            finally:
                # Clean up temp files
                os.unlink(tmp_path)
                if wav_path and os.path.exists(wav_path):
                    os.unlink(wav_path)

        except Exception as e:
            latency_ms = (time.time() - start_time) * 1000
            self.update_stats(latency_ms, error=True)
            self._logger.error(f"STT request failed: {str(e)}")
            raise RuntimeError(f"STT processing failed: {str(e)}")
            latency_ms = (time.time() - start_time) * 1000
            self.update_stats(latency_ms, error=True)
            raise RuntimeError(f"STT processing failed: {str(e)}")
