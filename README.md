# PatchPilot

PatchPilot is an AI-assisted cybersecurity platform for vulnerability detection and analysis, designed to run efficiently on lightweight hardware such as a Raspberry Pi.

It supports multiple security workflows inside one platform, including:

- Web / HTML / ZIP vulnerability scanning
- Android APK decoding and static security analysis
- Agent-based pipeline execution
- Real-time dashboard with live progress
- AI-assisted classification and remediation guidance
- Cloud deployment through Cloudflare Tunnel
- Health monitoring with Uptime Kuma

## Features

- Multi-agent scanning pipeline
- Real-time dashboard with agent status
- Progress tracking and event console
- HTML / ZIP artifact scanning
- APK decode and Android security analysis
- Findings before / after tracking
- Risk score and prediction display
- HTML report generation
- JSON result export
- Raspberry Pi deployment support
- sujitverse.io public deployment

## Architecture

PatchPilot uses a staged agent pipeline. Depending on the uploaded artifact type, the platform adjusts its workflow.

### Web flow
- Intake Agent
- Web Scanner Agent
- Normalizer Agent
- Classifier Agent
- Retriever / Guidance Agent
- Patch Strategy Agent
- Patch Agent
- Validator Agent
- Report Agent

### APK flow
- Intake Agent
- APK Decoder Agent
- APK Scanner Agent
- Normalizer Agent
- Classifier Agent
- Retriever / Guidance Agent
- Validator Agent
- Report Agent

## UI

The platform includes a dark hacker-style dashboard with:

- live agent status
- progress bar
- findings cards
- risk score
- confidence / prediction card
- decode status pill for APK runs
- live events console
- artifact/report links

## Running locally

### Create environment

```bash
python3 -m venv venv
source venv/bin/activate

##install dependancies
pip install -r requirements_rpi.txt

##start the app
uvicorn api.main:app --host 0.0.0.0 --port 8090

##deployment "PatchPilot is deployed on a Raspberry Pi and exposed securely using Cloudflare Tunnel."
https://patchpilot.sujitverse.io


Monitoring

The deployment can be monitored using Uptime Kuma for:

uptime checks

latency checks

endpoint monitoring

SSL monitoring

alerts

##Future Improvements

- SSE live event streaming

- run history

- diff viewer

- donut severity charts

- stronger APK decoding pipeline

- finding drawer

- authentication

- database-backed scan history

- Docker deployment

## Author

Sujit Rayaprolu

MSc Cybersecurity Technology
Northumbria University London, UK
