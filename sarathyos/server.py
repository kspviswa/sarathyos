"""FastAPI server for Sarathyos."""

import time
from contextlib import asynccontextmanager
from typing import Annotated, Any

import uvicorn
from fastapi import FastAPI, Header, HTTPException, UploadFile, File, Form
from fastapi.responses import JSONResponse, Response

from sarathyos import __version__
from sarathyos.config import Config, get_config
from sarathyos.service_manager import get_service_manager


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan context manager for startup/shutdown."""
    config: Config = app.state.config
    manager = get_service_manager()

    # Save API key to file
    from sarathyos.config import get_token_path
    token_path = get_token_path()
    token_path.parent.mkdir(parents=True, exist_ok=True)
    token_path.write_text(manager.api_key)

    manager.start_all()

    yield

    manager.stop_all()


def create_app(config: Config | None = None) -> FastAPI:
    """Create FastAPI application."""
    if config is None:
        config = get_config()

    app = FastAPI(
        title="Sarathyos API",
        description="Host Service Framework for Sarathy - Exposes STT/TTS capabilities to Docker",
        version=__version__,
        lifespan=lifespan,
    )
    app.state.config = config

    def validate_api_key(x_api_key: Annotated[str | None, Header()] = None) -> str:
        """Validate API key."""
        if x_api_key is None:
            raise HTTPException(status_code=401, detail="Missing X-API-Key header")
        manager = get_service_manager()
        if not manager.validate_api_key(x_api_key):
            raise HTTPException(status_code=401, detail="Invalid API key")
        return x_api_key

    @app.middleware("http")
    async def add_process_time_header(request, call_next):
        start_time = time.time()
        response = await call_next(request)
        process_time = time.time() - start_time
        response.headers["X-Process-Time"] = str(process_time)
        return response

    @app.get("/health")
    async def health():
        """Health check endpoint."""
        manager = get_service_manager()
        return manager.health_check()

    @app.get("/capabilities")
    async def capabilities(x_api_key: Annotated[str, Header()] = None):
        """List available services."""
        if x_api_key:
            validate_api_key(x_api_key)
        manager = get_service_manager()
        return {"capabilities": manager.get_capabilities()}

    @app.get("/stats")
    async def stats(x_api_key: Annotated[str, Header()] = None):
        """Service statistics."""
        validate_api_key(x_api_key)
        manager = get_service_manager()
        return {"stats": manager.get_all_stats()}

    @app.get("/api/docs")
    async def get_docs():
        """Full API documentation for agent discovery."""
        manager = get_service_manager()
        capabilities = manager.get_capabilities()

        docs = {
            "title": "Sarathyos API Documentation",
            "version": __version__,
            "description": "Host Service Framework for Sarathy. Exposes STT (Speech-to-Text) and TTS (Text-to-Speech) capabilities to Docker containers.",
            "authentication": {
                "type": "API Key",
                "header": "X-API-Key",
                "info": "Token is generated on service start and stored in ~/.sarathyos/token",
                "cli_command": "sarathyos auth info",
            },
            "services": {},
        }

        for cap in capabilities:
            service_name = cap["name"]
            docs["services"][service_name] = {
                "description": cap["description"],
                "version": cap["version"],
                "endpoints": [],
            }

            if service_name == "stt":
                docs["services"][service_name]["endpoints"] = [
                    {
                        "path": "/api/v1/stt",
                        "method": "POST",
                        "description": "Transcribe audio to text",
                        "headers": {
                            "X-API-Key": "Your API key (required)",
                            "Content-Type": "multipart/form-data",
                        },
                        "request": {
                            "type": "multipart/form-data",
                            "fields": [
                                {
                                    "name": "audio",
                                    "type": "file",
                                    "description": "Audio file to transcribe (wav, mp3, etc.)",
                                    "required": True,
                                }
                            ],
                        },
                        "response": {
                            "type": "application/json",
                            "schema": {
                                "text": "transcribed text",
                                "language": "detected language code",
                                "duration": "audio duration in seconds",
                            },
                            "example": {"text": "Hello world", "language": "en", "duration": 1.2},
                        },
                        "errors": {
                            "400": "Invalid audio file",
                            "500": "Transcription failed",
                        },
                        "curl_example": 'curl -X POST -H "X-API-Key: <token>" -F "audio=@audio.wav" http://localhost:18791/api/v1/stt',
                    }
                ]
            elif service_name == "tts":
                docs["services"][service_name]["endpoints"] = [
                    {
                        "path": "/api/v1/tts",
                        "method": "POST",
                        "description": "Convert text to speech",
                        "headers": {
                            "X-API-Key": "Your API key (required)",
                            "Content-Type": "application/json",
                        },
                        "request": {
                            "type": "application/json",
                            "schema": {
                                "text": {"type": "string", "description": "Text to convert to speech"},
                                "speaker": {"type": "string", "description": "Speaker voice identifier", "default": "default"},
                            },
                            "example": {"text": "Hello world", "speaker": "default"},
                        },
                        "response": {
                            "type": "audio/wav",
                            "description": "WAV audio file",
                        },
                        "errors": {
                            "400": "Invalid request body",
                            "500": "TTS generation failed",
                        },
                        "curl_example": 'curl -X POST -H "X-API-Key: <token>" -H "Content-Type: application/json" -d \'{"text":"Hello world","speaker":"default"}\' http://localhost:18791/api/v1/tts -o output.wav',
                    }
                ]

        return docs

    # Service-specific endpoints
    @app.post("/api/v1/stt")
    async def stt_endpoint(
        audio: UploadFile = File(...),
        x_api_key: Annotated[str, Header()] = None,
    ):
        """STT endpoint - transcribe audio to text."""
        validate_api_key(x_api_key)
        manager = get_service_manager()
        stt_service = manager.get("stt")
        if not stt_service:
            raise HTTPException(status_code=404, detail="STT service not available")
        return await stt_service.process_request(audio)

    @app.post("/api/v1/tts")
    async def tts_endpoint(
        text: str = Form(...),
        speaker: str = Form("default"),
        x_api_key: Annotated[str, Header()] = None,
    ):
        """TTS endpoint - convert text to speech."""
        validate_api_key(x_api_key)
        manager = get_service_manager()
        tts_service = manager.get("tts")
        if not tts_service:
            raise HTTPException(status_code=404, detail="TTS service not available")
        return await tts_service.process_request(text, speaker)

    return app


def run_server(config: Config) -> None:
    """Run the server."""
    app = create_app(config)
    uvicorn.run(
        app,
        host=config.server.host,
        port=config.server.port,
        log_level=config.logging.level.lower(),
    )


if __name__ == "__main__":
    config = get_config()
    run_server(config)
