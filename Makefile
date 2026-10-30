.PHONY: install up down logs test test-all lint schemas lab-setup watch demo-attack sensor-add sensor-revoke engine-rollout policy-reload attack quality demo audit-verify db-migrate

install:
	pip install -e ".[dev]" -e ./shared -e ./engine

up:
	docker compose up -d --build

down:
	docker compose down -v

logs:
	docker compose logs -f $(SERVICE)

test:
	pytest tests/unit tests/contract

test-all:
	pytest tests

lint:
	ruff check . && black --check . && mypy shared engine

lab-setup:             ## Broker users + approved lab sensors (after `docker compose up -d rabbitmq redis`)
	python tools/lab_setup.py

watch:                 ## Live decisions and alerts
	python tools/watch_decisions.py

demo-attack:           ## Brute force on three DMZ sensors + an insider contact
	python attack-sim/demo_bruteforce.py --insider

schemas:               ## Regenerate shared/threatnet_shared/json_schema/ after a schemas.py change
	python tools/gen_json_schema.py

sensor-add:            ## make sensor-add NAME=ssh-04 TYPE=honeypot_ssh ZONE=dmz
	python tools/sensor_admin.py add --name $(NAME) --type $(TYPE) --zone $(ZONE)

sensor-revoke:
	python tools/sensor_admin.py revoke --name $(NAME)

engine-rollout:         ## Section 18.3: update one at a time, wait for health check at each step
	docker compose up -d --no-deps --build engine-a
	bash tools/wait_healthy.sh engine-a
	docker compose up -d --no-deps --build engine-b
	bash tools/wait_healthy.sh engine-b

policy-reload:
	python tools/policy_reload.py

attack:                ## make attack SCENARIO=bruteforce
	bash attack-sim/$(SCENARIO).sh

quality:
	bash attack-sim/run_quality_scenarios.sh

demo:
	$(MAKE) down && $(MAKE) up && bash attack-sim/prepare_demo.sh

audit-verify:
	python tools/verify_audit_chain.py

db-migrate:            ## Section 15: additive Alembic migrations, DATABASE_URL from .env
	alembic -c engine/threatnet_engine/persistence/alembic.ini upgrade head
