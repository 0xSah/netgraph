.PHONY: run install clean test

VENV = .venv
PYTHON = $(VENV)/bin/python

# Default target: install deps then run
run: install
	cd backend && $(PYTHON) server.py

install: $(VENV)
	$(VENV)/bin/pip install -q -r backend/requirements.txt

$(VENV):
	python3 -m venv $(VENV)

test: install
	cd backend && $(PYTHON) -c "import server, scanner, classifier, arp_reader; print('All imports OK')"

clean:
	rm -rf $(VENV)
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true
