# Stateless Remote Scanner Pilot

Minimal Python 3 stdlib stateless HTTP probe and catalogue parser designed for Render Free Web Service.

- `GET /health`: liveness check
- `POST /v1/probe`: Bearer-authenticated (`SCANNER_TOKEN`) stateless batch probe restricted by `ALLOWED_HOSTS`.
