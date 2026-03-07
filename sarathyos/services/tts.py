"""TTS Service using Parler-TTS."""

import io
import time
from pathlib import Path
from typing import Any

import torch
from fastapi.responses import Response
from transformers import AutoTokenizer

from sarathyos.base import HostService
from sarathyos.utils.logger import get_logger

try:
    from parler_tts import ParlerTTSForConditionalGeneration
    PARLER_TTS_AVAILABLE = True
except ImportError:
    PARLER_TTS_AVAILABLE = False


class TTSService(HostService):
    """Text-to-Speech service using Parler-TTS."""

    def __init__(self, models_dir: str = "./indic-models"):
        super().__init__(
            name="tts",
            version="0.1.0",
            description="Text-to-Speech service using Parler-TTS",
        )
        self.models_dir = Path(models_dir)
        self._model = None
        self._tokenizer = None
        self._description_tokenizer = None
        self._model_loaded = False
        self._device = "cpu"
        self._logger = get_logger("sarathyos.tts")

    def _get_endpoints(self) -> list[str]:
        return ["/api/v1/tts"]

    def start(self) -> None:
        """Start the TTS service and load the model."""
        self._running = True
        self._logger.info(f"Starting TTS service with model dir: {self.models_dir}")

        if not PARLER_TTS_AVAILABLE:
            self._logger.warning("Parler-TTS not installed. TTS will not work.")
            return

        try:
            # Determine device
            if torch.cuda.is_available():
                self._device = "cuda:0"
            elif torch.backends.mps.is_available():
                self._device = "mps"
            else:
                self._device = "cpu"

            self._logger.info(f"Loading Parler-TTS model on {self._device}...")

            # Load model from models_dir
            self._model = ParlerTTSForConditionalGeneration.from_pretrained(
                str(self.models_dir)
            ).to(self._device)

            # Load tokenizers
            self._tokenizer = AutoTokenizer.from_pretrained(str(self.models_dir))
            self._description_tokenizer = AutoTokenizer.from_pretrained(
                self._model.config.text_encoder._name_or_path
            )

            self._model_loaded = True
            self._logger.info(f"Parler-TTS model loaded successfully from {self.models_dir}")

        except Exception as e:
            self._logger.error(f"Failed to load Parler-TTS model: {e}")
            self._model_loaded = False

    def stop(self) -> None:
        """Stop the TTS service."""
        self._running = False
        # Clean up model from GPU/MPS if loaded
        if self._model is not None:
            del self._model
            self._model = None
        if torch.cuda.is_available():
            torch.cuda.empty_cache()

    def health_check(self) -> dict[str, Any]:
        """Check TTS service health."""
        return {
            "healthy": self._model_loaded,
            "service": self.name,
            "model_dir": str(self.models_dir),
            "model_loaded": self._model_loaded,
            "device": self._device,
        }

    async def process_request(self, text: str, speaker: str = "Raghav", description: str = None) -> Response:
        """Process TTS request using Parler-TTS."""
        start_time = time.time()
        self._logger.info(f"TTS request received: text='{text[:50]}...' speaker='{speaker}'")

        try:
            if not self._model_loaded:
                raise RuntimeError("Parler-TTS model not loaded")

            # Default description if not provided
            if description is None:
                description = (
                    f"{speaker} speaks with a serene, spiritually resonant voice — unhurried, "
                    "deliberate, and profoundly calm. The tone carries quiet authority without aggression, "
                    "like someone who already knows the answer but lets you arrive at it. Moderate pace with "
                    "a warm, deep Indic timbre. The recording is of very high quality, with "
                    f"{speaker}'s voice sounding clear, close, and transcendent."
                )

            # Tokenize description (prompt for the speaker characteristics)
            description_input = self._description_tokenizer(
                description,
                return_tensors="pt",
                padding=True,
            ).to(self._device)

            # Tokenize text to synthesize
            text_input = self._tokenizer(
                text,
                return_tensors="pt",
                padding=True,
            ).to(self._device)

            # Generate audio
            with torch.no_grad():
                generation = self._model.generate(
                    input_ids=text_input.input_ids,
                    attention_mask=text_input.attention_mask,
                    prompt_input_ids=description_input.input_ids,
                    prompt_attention_mask=description_input.attention_mask,
                )

            # Get audio array (model outputs)
            audio = generation.cpu().numpy().squeeze()

            # Convert to WAV format
            import wave

            sample_rate = self._model.config.sampling_rate
            buffer = io.BytesIO()
            with wave.open(buffer, 'wb') as wav:
                wav.setnchannels(1)
                wav.setsampwidth(2)  # 16-bit
                wav.setframerate(sample_rate)
                # Convert float32 audio to int16
                audio_int16 = (audio * 32767).astype('int16')
                wav.writeframes(audio_int16.tobytes())

            audio_bytes = buffer.getvalue()

            latency_ms = (time.time() - start_time) * 1000
            self.update_stats(latency_ms, error=False)
            self._logger.info(f"TTS request completed: {len(audio_bytes)} bytes, latency={latency_ms:.0f}ms")

            return Response(
                content=audio_bytes,
                media_type="audio/wav",
                headers={"Content-Disposition": "attachment; filename=tts.wav"},
            )

        except Exception as e:
            latency_ms = (time.time() - start_time) * 1000
            self.update_stats(latency_ms, error=True)
            self._logger.error(f"TTS request failed: {str(e)}")
            raise RuntimeError(f"TTS processing failed: {str(e)}")
