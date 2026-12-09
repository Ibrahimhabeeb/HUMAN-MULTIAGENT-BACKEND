# Secure Coding Room — Backend

This repository contains the FastAPI service for the Secure Coding Room study. The frontend and backend run in separate terminals during local development. Start the backend first, then the frontend.

## Start the project locally (Windows)

### Prerequisites

- Python 3.13
- [uv](https://docs.astral.sh/uv/getting-started/installation/)
- Node.js 24 (needed for the frontend)
- An API key for the model provider, if you want to use the AI chat features

Docker and PostgreSQL are not needed for a local demonstration. The backend uses a local SQLite database by default.

### 1. Install backend dependencies

Open PowerShell in this repository (`code/backend`) and run:

```powershell
uv sync
```

### 2. Configure the AI provider

Create a file named `.env` in this folder and add your provider's model name and API key. For example:

```dotenv
LLM_MODEL=openai:gpt-4.1-mini
LLM_API_KEY=replace-this-with-your-provider-key
```

Replace the example key with an active key before starting the app. Keep `.env` private; it is excluded from Git. The web app can open without a key, but AI replies will not work.

### 3. Start the backend

In this PowerShell window, run:

```powershell
uv run python main.py
```

Leave this window running. The API is available at `http://127.0.0.1:8000`; its readiness check is `http://127.0.0.1:8000/ready`, and its development API documentation is `http://127.0.0.1:8000/docs`.

The local database is created automatically at `backend/data/app.db` the first time the service starts. Do not delete this file if you need to retain local study data.

## Start the frontend

In a **second** PowerShell window, go to the sibling frontend repository (`code/human-agent-frontend`) and follow its [README](../human-agent-frontend/README.md). Open the local site at `http://127.0.0.1:5001`.

## Stop

Press `Ctrl+C` in each terminal. The local SQLite database and participant workspace files remain on disk between runs.

## Hosted deployment

For the DigitalOcean deployment, domain, HTTPS, production environment variables, backups and Docker Compose instructions, see [DEPLOYMENT.md](DEPLOYMENT.md). The hosted setup is separate from the local two-terminal development setup.
