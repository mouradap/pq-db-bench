# One command: make all   (~25 min on 8 vCPUs; needs sudo for tcpdump on loopback)
PY      := venv/bin/python
export PYTHONPATH := $(CURDIR)

.PHONY: all deps postgres bins cluster env evidence wire connect pgbench kem demo analyze quick clean stop

all: deps postgres bins cluster env evidence wire connect pgbench kem analyze demo

deps: venv/.ok
venv/.ok: requirements.txt
	python3 -m venv venv
	venv/bin/pip install -q -r requirements.txt
	touch $@

postgres:
	bash scripts/build_postgres.sh

bins: bin/connbench bin/kembench
bin/connbench: src/connbench.c
	mkdir -p bin && gcc -O2 -Wall -o $@ $< -Ibuild/pg18/include -Lbuild/pg18/lib -lpq -Wl,-rpath,$(CURDIR)/build/pg18/lib
bin/kembench: src/kembench.c
	mkdir -p bin && gcc -O2 -Wall -o $@ $< -lcrypto

cluster:
	bash scripts/cluster.sh init

env:
	$(PY) -m pqdb.env > /dev/null

evidence:
	$(PY) -m pqdb.tls_bench evidence
wire:
	$(PY) -m pqdb.tls_bench wire
connect:
	$(PY) -m pqdb.tls_bench connect
pgbench:
	$(PY) -m pqdb.tls_bench pgbench
kem:
	$(PY) -m pqdb.kem
analyze:
	$(PY) -m pqdb.analyze > results/summary_terminal.txt && cat results/summary_terminal.txt
demo:
	$(PY) demo/envelope_demo.py | tee results/demo_output.txt

# smoke test (~2 min): tiny versions of every step. Writes to results/raw, so run 'make all' afterwards.
quick: deps postgres bins cluster env
	$(PY) -m pqdb.tls_bench evidence && $(PY) -m pqdb.tls_bench wire --quick && $(PY) -m pqdb.tls_bench connect --quick
	$(PY) -m pqdb.tls_bench pgbench --quick && $(PY) -m pqdb.kem --quick && $(PY) -m pqdb.analyze > /dev/null && $(PY) demo/envelope_demo.py

stop:
	bash scripts/cluster.sh stop

clean: stop
	rm -rf build/data build/certs build/pcap bin
