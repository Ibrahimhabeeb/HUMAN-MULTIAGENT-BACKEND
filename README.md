# Secure Coding Room — Backend

## Participate in the study

To take part in the study, open the [Secure Coding Room](https://securecoding.greengamingexchange.se/).

The backend provides the study API and stores participant sessions. To run the full application, start this service first, then start the frontend in a second terminal using the [frontend README](../human-agent-frontend/README.md).

## Requirements

- Python 3.13
- [uv](https://docs.astral.sh/uv/getting-started/installation/)
- A model-provider API key for AI chat (the app can start without one, but AI replies will not work)

## Install and start (Windows)

Open PowerShell in this repository (`code/backend`) and install the dependencies:

```powershell
uv sync
```

Create a `.env` file in this folder with your model provider settings. For example:

```dotenv
LLM_MODEL=openai:gpt-4.1-mini
LLM_API_KEY=your-provider-api-key
```

Keep `.env` private; Git excludes it. Then start the API:

```powershell
uv run python main.py
```

Leave this terminal running. The API listens at `http://127.0.0.1:8000`. Check that it is ready at `http://127.0.0.1:8000/ready`.

## Data and stopping

The local SQLite database and participant files are stored under this backend folder. Keep them if you need the local study data. Press `Ctrl+C` in the terminal to stop the backend.