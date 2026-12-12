.PHONY: up down logs test lint build seed demo

up:
	docker compose up -d --build

down:
	docker compose down

logs:
	docker compose logs -f api

test:
	cd backend && python -m pytest -q

lint:
	cd backend && ruff check app tests

build:
	cd frontend && npm run build

demo:
	cd backend && python ../scripts/seed_demo.py

seed:
	cd backend && python ../scripts/seed_iocs.py
