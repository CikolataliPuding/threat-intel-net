.PHONY: install up down logs test test-all lint sensor-add sensor-revoke engine-rollout policy-reload attack quality demo audit-verify

install:
	pip install -e ".[dev]" -e ./shared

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

sensor-add:            ## make sensor-add NAME=ssh-04 TYPE=honeypot_ssh ZONE=dmz
	python tools/sensor_admin.py add --name $(NAME) --type $(TYPE) --zone $(ZONE)

sensor-revoke:
	python tools/sensor_admin.py revoke --name $(NAME)

engine-rollout:
	docker compose up -d --no-deps --build engine-a && sleep 10 && \
	docker compose up -d --no-deps --build engine-b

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
