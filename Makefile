# Makefile for Tele__Analyzer

DC := docker compose

.PHONY: help up down rebuild ps logs logs-db health reset-db clean purge nuke

help:
	@echo "Available targets:"
	@echo "  make up         - Build and start all services in the background"
	@echo "  make down       - Stop all services"
	@echo "  make rebuild    - Rebuild images and start services"
	@echo "  make ps         - Show running containers in this project"
	@echo "  make logs       - Follow application logs (tele_analyzer)"
	@echo "  make logs-db    - Follow database logs (tele_mysql)"
	@echo "  make health     - Check API health endpoint"
	@echo "  make db-wipe    - Drop and recreate the MYSQL_DATABASE inside the mysql container"
	@echo "  make reset-db   - WARNING: Destroy DB data volume and rebuild/start"
	@echo "  make clean      - Stop and remove containers + project volumes"
	@echo "  make purge      - Wipe containers, images, and project volumes"
	@echo "  make nuke       - EXTREME: purge + prune build cache (interactive)"

up:
	$(DC) up -d --build

down:
	$(DC) down

rebuild:
	$(DC) up -d --build

ps:
	$(DC) ps

logs:
	$(DC) logs -f tele_analyzer

logs-db:
	$(DC) logs -f tele_mysql

health:
	curl -sS http://127.0.0.1:9001/health || true

# Wipe database schema by dropping and recreating the database inside the mysql container.
# Note: This does NOT re-run docker-entrypoint init scripts. Use `make reset-db` to fully re-init the datadir.
# Requires MYSQL_ROOT_PASSWORD and MYSQL_DATABASE env to be set on the mysql service (they are in docker-compose.yml).
.db-wipe-check:
	@$(DC) ps --services | grep -q '^mysql$$' || (echo "mysql service not running. Run 'make up' first." && exit 1)

.PHONY: db-wipe
db-wipe: .db-wipe-check
	@echo "Wiping all data from tables (preserving schema) in '$${MYSQL_DATABASE}'..."
	$(DC) exec -T mysql sh -lc '
		SQL_STMTS=$$(mysql -uroot -p"$$MYSQL_ROOT_PASSWORD" "$$MYSQL_DATABASE" -N -e "SELECT CONCAT(''TRUNCATE TABLE \\`'', table_name, ''\\`;'' ) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name NOT IN (''config_variables'');"); \
		mysql -uroot -p"$$MYSQL_ROOT_PASSWORD" "$$MYSQL_DATABASE" -e "SET FOREIGN_KEY_CHECKS=0; $$SQL_STMTS SET FOREIGN_KEY_CHECKS=1;"
	'
	@echo "All table data wiped (schema preserved)."

reset-db:
	@echo "WARNING: This will remove the MySQL data volume (mysql_data)."
	@read -p "Type 'yes' to continue: " ans; \
	if [ "$$ans" = "yes" ]; then \
		$(DC) down -v; \
		$(DC) up -d --build; \
	else \
		echo "Aborted"; \
	fi

clean:
	@echo "Stopping and removing containers + project volumes..."
	$(DC) down -v --remove-orphans

purge:
	@echo "WARNING: This will remove containers, images, and project volumes for this repo."
	@read -p "Type 'yes' to continue: " ans; \
	if [ "$$ans" = "yes" ]; then \
		$(DC) down -v --rmi all --remove-orphans; \
	else \
		echo "Aborted"; \
	fi

nuke:
	@echo "EXTREME: This will PURGE containers, images, volumes (for this project) and prune build cache."
	@read -p "Type 'yes' to continue: " ans; \
	if [ "$$ans" = "yes" ]; then \
		$(DC) down -v --rmi all --remove-orphans; \
		docker builder prune -f; \
	else \
		echo "Aborted"; \
	fi