# Sarathyos

Host Service Framework for Sarathy - exposes STT/TTS capabilities to Docker containers.

## Features

- **STT (Speech-to-Text)**: Transcribe audio using whisper-cpp
- **TTS (Text-to-Speech)**: Convert text to speech (Parler-TTS placeholder)
- **MCP Support**: Exposes services as MCP tools for AI agents
- **API Key Authentication**: Secure access with auto-generated tokens
- **CLI Management**: Easy start/stop/status commands

## Quick Start

### Start the Service

```bash
# Install dependencies
uv pip install -e .

# Start in foreground (for testing)
sarathyos start --foreground

# Or start in background
sarathyos start --background
```

### Get API Token

```bash
sarathyos auth info
```

### HTTP API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/health` | GET | Service health check |
| `/capabilities` | GET | List available services |
| `/stats` | GET | Service statistics |
| `/api/docs` | GET | API documentation |
| `/api/v1/stt` | POST | Transcribe audio |
| `/api/v1/tts` | POST | Text to speech |

### Example Usage

```bash
# Get API token
TOKEN=$(cat ~/.sarathyos/token)

# Health check
curl http://localhost:18791/health

# Transcribe audio
curl -X POST http://localhost:18791/api/v1/stt \
  -H "X-API-Key: $TOKEN" \
  -F "audio=@audio.wav"

# Text to speech
curl -X POST http://localhost:18791/api/v1/tts \
  -H "X-API-Key: $TOKEN" \
  -F "text=Hello world" \
  -o output.wav
```

## MCP (Model Context Protocol)

Sarathyos exposes STT and TTS as MCP tools at `/mcp` endpoint.

### MCP Endpoint

```
http://localhost:18791/mcp
```

### Authentication

MCP uses Bearer token authentication. Pass the API token via:
- `Authorization: Bearer <token>` header
- Or `api_key` parameter in tool arguments

### Available MCP Tools

| Tool | Description |
|------|-------------|
| `stt_transcribe` | Transcribe audio (base64 encoded) to text |
| `tts_speak` | Convert text to speech |
| `health_check` | Check service health status |

## MCP Configuration for AI Agents

### Sarathy Agent

Add to your Sarathy configuration:

```yaml
mcp_servers:
  sarathyos:
    url: "http://host.docker.internal:18791/mcp"
    auth:
      type: "bearer"
      token: "${SARATHYOS_TOKEN}"
```

Set environment variable:
```bash
export SARATHYOS_TOKEN=$(cat ~/.sarathyos/token)
```

### Nanobot

Add to nanobot config:

```json
{
  "mcp": {
    "sarathyos": {
      "url": "http://host.docker.internal:18791/mcp",
      "auth": {
        "type": "bearer",
        "token": "${SARATHYOS_TOKEN}"
      }
    }
  }
}
```

### OpenClaw

Add to OpenClaw configuration:

```yaml
mcp_servers:
  - name: sarathyos
    url: http://host.docker.internal:18791/mcp
    auth:
      type: bearer
      token: ${SARATHYOS_TOKEN}
```

### Using MCP Tools

Once configured, agents can use the tools directly:

```
# STT - Transcribe audio
Use tool: stt_transcribe
Arguments: {"audio_data": "<base64 audio>"}

# TTS - Generate speech
Use tool: tts_speak
Arguments: {"text": "Hello world", "speaker": "default"}

# Health check
Use tool: health_check
Arguments: {}
```

## CLI Commands

```bash
sarathyos start          # Start the service
sarathyos stop           # Stop the service
sarathyos status         # Check if running
sarathyos restart        # Restart service
sarathyos capabilities   # List available services
sarathyos stats         # Show statistics
sarathyos logs          # Show logs
sarathyos auth-info     # Show API token
sarathyos version       # Show version
```

## Configuration

Default `config.yaml`:

```yaml
server:
  host: "0.0.0.0"
  port: 18791

paths:
  whisper_cli: "whisper-cli"
  whisper_model: "/path/to/ggml-base.bin"
  models_dir: "./indic-models"
  tts_model: "/path/to/parler-tts-model"

services:
  stt:
    enabled: true
    model: "base"
  tts:
    enabled: true
    model: "indic-parler-tts"

logging:
  level: "INFO"
  file: "~/.sarathyos/logs/sarathyos.log"
```

## Access from Docker

Use `host.docker.internal` to access the service from Docker:

```bash
# From inside a Docker container
curl -X POST http://host.docker.internal:18791/api/v1/stt \
  -H "X-API-Key: <token>" \
  -F "audio=@audio.wav"
```

For MCP from Docker, use:
```
http://host.docker.internal:18791/mcp
```
