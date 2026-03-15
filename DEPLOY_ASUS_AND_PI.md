# PatchPilot v3.1 Deployment Guide

## 1. Test on Asus ROG Strix G16

```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python scripts/prepare_training_data.py --config config/hf_sources.yaml
python scripts/train_vuln_classifier.py --input data/processed/patchpilot_train.jsonl --output-dir models/vuln_classifier
uvicorn api.main:app --host 0.0.0.0 --port 8090
```

Open `http://localhost:8090`.

### Optional dataset flow
```bash
python scripts/fetch_hf_datasets.py --config config/hf_sources.yaml
python scripts/prepare_training_data.py --config config/hf_sources.yaml
python scripts/train_vuln_classifier.py --input data/processed/patchpilot_train.jsonl --output-dir models/vuln_classifier
```

## 2. Move to Raspberry Pi

Copy the project folder to the Pi.

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements_rpi.txt
uvicorn api.main:app --host 0.0.0.0 --port 8090
```

## 3. Stable first deployment

Start with Ollama disabled in the UI.

## 4. Enable service on boot

```bash
sudo cp deploy/patchpilot.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable patchpilot
sudo systemctl start patchpilot
sudo systemctl status patchpilot
```

## 5. Cloudflare Tunnel

Point tunnel ingress to:

```yaml
ingress:
  - hostname: patchpilot.sujitverse.io
    service: http://localhost:8090
  - service: http_status:404
```
