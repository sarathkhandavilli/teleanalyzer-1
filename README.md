# Tele__Analyzer Docker Quickstart

This repository is configured to run the Tele Analyzer backend and its MySQL database using Docker.

What you get
- Python 3.11 application with Wireshark/TShark 4.4.7 built-in
- MySQL 8.0 database
- Automatic DB schema initialization from `Call_failure_detection/src/db_schema`
- Persisted data volumes for DB and uploads

Prerequisites
- Docker Desktop (macOS)

One command to build and start everything
- From the repository root:
  - docker compose up -d --build

Verify it’s up
- API health: curl http://127.0.0.1:9001/health  -> {"msg":"Server up!"}
- Containers: docker ps
- Logs: docker logs -f tele_analyzer and docker logs -f tele_mysql

Services
- tele_analyzer (app)
  - Flask API at http://127.0.0.1:9001
  - Starts PCAP and log schedulers automatically
  - Uses Python 3.11 and TShark 4.4.7
- tele_mysql (database)
  - MySQL 8.0 on port 3306
  - Default DB: cfd_veltris_ai (root / Veltris@123456789)

Data & schema
- DB schema SQL files: Call_failure_detection/src/db_schema/*.sql
  - Applied automatically on first DB initialization via MySQL’s /docker-entrypoint-initdb.d
  - Also applied idempotently by the app at startup as a safety net
- Persisted volumes
  - MySQL data: mysql_data
  - Application data (uploads, generated files): tele_data mapped to /src/transactional_logs_analysis

Useful commands
- Stop: docker compose down
- Rebuild: docker compose up -d --build
- Follow logs: docker logs -f tele_analyzer
- Reset DB (WARNING: destroys data):
  - docker compose down -v
  - docker compose up -d --build

Apple Silicon note (M1/M2/M3)
- The app image builds for linux/amd64 to use compatible TensorFlow wheels. Docker Desktop transparently emulates this; performance is typically fine for development.

Security
- These defaults are for local development only. Do not use the provided DB credentials in production.

Troubleshooting
- Port already in use: stop any other process using port 9001 or 3306, or edit docker-compose.yml to change ports.
- Schema not present after startup: ensure your SQL files are in Call_failure_detection/src/db_schema and re-run the build/start command, or reset the DB (see above).
