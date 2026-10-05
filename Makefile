.PHONY: install up down logs test test-all lint sensor-add sensor-revoke engine-rollout policy-reload attack quality demo audit-verify db-migrate replay replay-ips

install:
	pip install -e ".[dev]" -e ./shared -e ./engine -e ./action-agent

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
	ruff check . && black --check . && mypy shared engine action-agent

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

replay:                ## FR-18: synthetic events for public IPs (REPLAY_MODE=true, replay sensor credentials)
	python attack-sim/replay.py --ips attack-sim/replay_ips.txt

replay-ips:            ## refresh the replay IP list shortly before the demo (decision #13)
	python tools/refresh_replay_ips.py
