.PHONY: install dev test lint scan sample docker clean

install:
	python -m pip install -r requirements-dev.txt

dev:
	PYTHONPATH=src uvicorn iac_auditor.main:app --reload --port 8000

test:
	PYTHONPATH=src python -m pytest tests -q

cov:
	PYTHONPATH=src python -m pytest tests --cov=iac_auditor --cov-report=term-missing

lint:
	python -m ruff check src tests

scan:
	PYTHONPATH=src python -m iac_auditor.cli scan src/iac_auditor/samples/corpus

sample:
	PYTHONPATH=src python -m iac_auditor.cli scan src/iac_auditor/samples/corpus --format markdown --output reports/sample.md

docker:
	docker compose build

clean:
	rm -rf .pytest_cache .ruff_cache data reports htmlcov .coverage
	find . -name "__pycache__" -type d -prune -exec rm -rf {} +
