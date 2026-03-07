"""FastAPI server for Sarathyos."""

import base64
import io
import logging
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

import uvicorn
from fastapi import FastAPI, Header, HTTPException, UploadFile, File, Form
from fastapi.middleware.cors import CORSMiddleware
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


def validate_api_key(x_api_key: str | None) -> str:
    """Validate API key."""
    if x_api_key is None:
        raise HTTPException(status_code=401, detail="Missing X-API-Key header")
    manager = get_service_manager()
    if not manager.validate_api_key(x_api_key):
        raise HTTPException(status_code=401, detail="Invalid API key")
    return x_api_key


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

    # Add CORS middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.state.config = config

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
                            "Content-Type": "multipart/form-data",
                        },
                        "request": {
                            "type": "multipart/form-data",
                            "fields": [
                                {"name": "text", "type": "string", "description": "Text to convert to speech", "required": True},
                                {"name": "speaker", "type": "string", "description": "Speaker voice identifier", "default": "default"},
                                {"name": "description", "type": "string", "description": "Optional voice description/prompt", "required": False},
                            ],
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
        description: str = Form(None),
        x_api_key: Annotated[str, Header()] = None,
    ):
        """TTS endpoint - convert text to speech."""
        validate_api_key(x_api_key)
        manager = get_service_manager()
        tts_service = manager.get("tts")
        if not tts_service:
            raise HTTPException(status_code=404, detail="TTS service not available")
        return await tts_service.process_request(text, speaker, description)

    # ===== MCP Support =====
    # MCP (Model Context Protocol) endpoints

    def get_api_key_from_auth(authorization: str = None) -> str:
        """Extract API key from Authorization header."""
        if authorization and authorization.startswith("Bearer "):
            return authorization[7:]
        return None

    @app.get("/mcp")
    async def mcp_endpoint(
        authorization: str = Header(None, alias="Authorization"),
    ):
        """MCP protocol endpoint - handle JSON-RPC requests."""
        return {"jsonrpc": "2.0", "error": {"code": -32001, "message": "Method not found"}}

    @app.post("/mcp")
    async def mcp_post_endpoint(
        authorization: str = Header(None, alias="Authorization"),
        request: dict = None,
    ):
        """MCP protocol POST endpoint - handle JSON-RPC requests."""
        api_key = get_api_key_from_auth(authorization)

        if not api_key:
            return JSONResponse(
                status_code=401,
                content={"jsonrpc": "2.0", "error": {"code": -32600, "message": "Unauthorized - provide API key"}}
            )

        validate_api_key(api_key)

        if not request:
            return {"jsonrpc": "2.0", "error": {"code": -32600, "message": "Invalid Request"}}

        method = request.get("method", "")
        request_id = request.get("id", 1)

        # Handle MCP methods
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "sarathyos",
                        "version": __version__
                    }
                }
            }

        # Handle notification (no response needed)
        if method == "initialized":
            return None

        elif method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "tools": [
                        {
                            "name": "stt_transcribe",
                            "description": "Transcribe audio to text using speech-to-text",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "audio_data": {
                                        "type": "string",
                                        "description": "Base64 encoded audio file"
                                    },
                                    "api_key": {
                                        "type": "string",
                                        "description": "API key for authentication (optional if using Authorization header)"
                                    }
                                },
                                "required": ["audio_data"]
                            }
                        },
                        {
                            "name": "tts_speak",
                            "description": "Convert text to speech using text-to-speech",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "text": {
                                        "type": "string",
                                        "description": "Text to convert to speech"
                                    },
                                    "speaker": {
                                        "type": "string",
                                        "description": "Speaker voice identifier",
                                        "default": "default"
                                    },
                                    "description": {
                                        "type": "string",
                                        "description": "Optional voice description/prompt for the speaker characteristics"
                                    },
                                    "api_key": {
                                        "type": "string",
                                        "description": "API key for authentication (optional if using Authorization header)"
                                    }
                                },
                                "required": ["text"]
                            }
                        },
                        {
                            "name": "health_check",
                            "description": "Check health status of Sarathyos services",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "api_key": {
                                        "type": "string",
                                        "description": "API key for authentication (optional if using Authorization header)"
                                    }
                                }
                            }
                        }
                    ]
                }
            }

        elif method == "tools/call":
            tool_name = request.get("params", {}).get("name", "")
            tool_args = request.get("params", {}).get("arguments", {})

            try:
                if tool_name == "stt_transcribe":
                    return await handle_mcp_stt(tool_args, request_id)
                elif tool_name == "tts_speak":
                    return await handle_mcp_tts(tool_args, request_id)
                elif tool_name == "health_check":
                    return handle_mcp_health(tool_args, request_id)
                else:
                    return {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"}
                    }
            except Exception as e:
                return {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {"code": -32603, "message": str(e)}
                }

        else:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32601, "message": f"Unknown method: {method}"}
            }

    async def handle_mcp_stt(args: dict, request_id: int) -> dict:
        """Handle MCP stt_transcribe tool call."""
        audio_data = args.get("audio_data")

        if not audio_data:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32602, "message": "audio_data is required"}
            }

        manager = get_service_manager()
        stt_service = manager.get("stt")
        if not stt_service:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32603, "message": "STT service not available"}
            }

        # Decode base64 audio
        import tempfile
        audio_bytes = base64.b64decode(audio_data)
        with tempfile.NamedTemporaryFile(delete=False, suffix=".wav") as tmp:
            tmp.write(audio_bytes)
            tmp_path = tmp.name

        try:
            # Create a mock UploadFile
            class MockUploadFile(UploadFile):
                def __init__(self, filename: str, content: bytes):
                    super().__init__(filename)
                    self._content = content

                async def read(self, n: int = -1) -> bytes:
                    if n == -1:
                        return self._content
                    return self._content[:n]

                async def seek(self, offset: int) -> None:
                    pass

                async def tell(self) -> int:
                    return len(self._content)

            mock_file = MockUploadFile("audio.wav", audio_bytes)
            result = await stt_service.process_request(mock_file)

            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": str(result)
                        }
                    ]
                }
            }
        finally:
            import os
            os.unlink(tmp_path)

    async def handle_mcp_tts(args: dict, request_id: int) -> dict:
        """Handle MCP tts_speak tool call."""
        text = args.get("text", "")
        speaker = args.get("speaker", "default")
        description = args.get("description", None)

        if not text:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32602, "message": "text is required"}
            }

        manager = get_service_manager()
        tts_service = manager.get("tts")
        if not tts_service:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32603, "message": "TTS service not available"}
            }

        # Generate TTS
        response = await tts_service.process_request(text, speaker, description)

        # Read the audio data and return as base64
        audio_bytes = response.body
        audio_b64 = base64.b64encode(audio_bytes).decode("utf-8")

        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "content": [
                    {
                        "type": "audio",
                        "data": audio_b64,
                        "mimeType": "audio/wav"
                    }
                ]
            }
        }

    def handle_mcp_health(args: dict, request_id: int) -> dict:
        """Handle MCP health_check tool call."""
        manager = get_service_manager()
        health = manager.health_check()

        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": str(health)
                    }
                ]
            }
        }

    return app


def run_server(config: Config) -> None:
    """Run the server."""
    # Get the log path for uvicorn
    log_path = Path(config.logging.file).expanduser()
    log_path.parent.mkdir(parents=True, exist_ok=True)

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
        "python_multipart",
        "python_multipart.multipart",
    ]
    for logger_name in suppress_loggers:
        logging.getLogger(logger_name).setLevel(logging.WARNING)

    # Configure uvicorn logging - output to both console and file
    log_config = {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {
            "default": {
                "format": "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
                "datefmt": "%Y-%m-%d %H:%M:%S",
            },
        },
        "handlers": {
            "console": {
                "class": "logging.StreamHandler",
                "formatter": "default",
                "stream": "ext://sys.stdout",
            },
            "file": {
                "class": "logging.FileHandler",
                "formatter": "default",
                "filename": str(log_path),
                "mode": "a",
            },
        },
        "loggers": {
            "sarathyos": {
                "level": config.logging.level.upper(),
                "handlers": ["console", "file"],
                "propagate": False,
            },
            "uvicorn": {
                "level": config.logging.level.upper(),
                "handlers": ["console", "file"],
                "propagate": False,
            },
            "uvicorn.access": {
                "level": "WARNING",
                "handlers": ["console", "file"],
                "propagate": False,
            },
            "parler_tts": {
                "level": "ERROR",
                "handlers": ["console", "file"],
                "propagate": False,
            },
        },
        "root": {
            "level": config.logging.level.upper(),
            "handlers": ["console", "file"],
        },
    }

    app = create_app(config)
    uvicorn.run(
        app,
        host=config.server.host,
        port=config.server.port,
        log_config=log_config,
    )


if __name__ == "__main__":
    config = get_config()
    run_server(config)
