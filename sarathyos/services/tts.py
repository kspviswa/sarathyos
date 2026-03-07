"""TTS Service using Parler-TTS."""

import io
import time
from pathlib import Path
from typing import Any

from fastapi.responses import Response

from sarathyos.base import HostService


class TTSService(HostService):
    """Text-to-Speech service using Parler-TTS."""

    def __init__(self, models_dir: str = "./indic-models", model_name: str = "indic-parler-tts", model_path: str = ""):
        super().__init__(
            name="tts",
            version="0.1.0",
            description="Text-to-Speech service using Parler-TTS",
        )
        self.models_dir = Path(models_dir)
        self.model_name = model_name
        self.model_path = model_path
        self._model = None
        self._tokenizer = None
        self._model_loaded = True  # Mock as loaded for now

    def _get_endpoints(self) -> list[str]:
        return ["/api/v1/tts"]

    def start(self) -> None:
        """Start the TTS service."""
        self._running = True

    def stop(self) -> None:
        """Stop the TTS service."""
        self._running = False

    def health_check(self) -> dict[str, Any]:
        """Check TTS service health."""
        return {
            "healthy": self._model_loaded,
            "service": self.name,
            "model": self.model_name,
            "model_path": self.model_path,
            "model_loaded": self._model_loaded,
        }

    async def process_request(self, text: str, speaker: str = "default") -> Response:
        """Process TTS request - returns mock audio for now."""
        start_time = time.time()

        try:
            # Mock: return a simple WAV file
            # WAV header for a short silence
            import struct
            import wave

            # Create a simple WAV buffer (1 second of silence at 16kHz)
            sample_rate = 16000
            duration = 1
            num_samples = sample_rate * duration

            buffer = io.BytesIO()
            with wave.open(buffer, 'wb') as wav:
                wav.setnchannels(1)
                wav.setsampwidth(2)
                wav.setframerate(sample_rate)
                # Write silence (zeros)
                wav.writeframes(bytes(num_samples * 2))

            audio_bytes = buffer.getvalue()

            latency_ms = (time.time() - start_time) * 1000
            self.update_stats(latency_ms, error=False)

            return Response(
                content=audio_bytes,
                media_type="audio/wav",
                headers={"Content-Disposition": "attachment; filename=tts.wav"},
            )

        except Exception as e:
            latency_ms = (time.time() - start_time) * 1000
            self.update_stats(latency_ms, error=True)
            raise RuntimeError(f"TTS processing failed: {str(e)}")
