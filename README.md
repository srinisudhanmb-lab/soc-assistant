# AI SOC Assistant

Check a public IP, domain or URL against seven threat intel sources and get a
risk score, an AI analyst summary and an MCP tool that AI agents can call.

## Features
- VirusTotal, AbuseIPDB, GreyNoise, Shodan InternetDB, ThreatFox, URLhaus, AlienVault OTX
- Heuristic 0-100 risk score with reasons, plus domain age (RDAP)
- AI summary with Gemini
- Bulk check with CSV report
- MCP server, plus an "Ask AI Agent" tab showing each MCP step live

## Architecture
```mermaid
flowchart LR
    U[Analyst] --> UI[Gradio dashboard]
    C[MCP client + Gemini] --> M[MCP server]
    UI --> E[investigate]
    M --> E
    E --> S[7 threat intel sources + RDAP]
    E --> R[Risk score]
    UI --> G[Gemini summary]
```

## Setup
Set these environment variables (or add them in your shell). Never commit keys.

`VT_API_KEY`, `ABUSEIPDB_API_KEY`, `ABUSECH_AUTH_KEY`, `OTX_API_KEY`, `GEMINI_API_KEY`

    pip install -r requirements.txt
    python soc_app.py

## MCP client
With the app running:

    python -c "import asyncio; from mcp_client import ask; asyncio.run(ask('http://127.0.0.1:7860/gradio_api/mcp/', 'Is 8.8.8.8 safe?'))"

## Limitations
- Learning project. The score is a simple heuristic; "LOW RISK" does not mean safe.
- Free API tiers have rate limits and usage terms (some are non-commercial).
- Indicators are sent to third-party services. Do not submit confidential data.
