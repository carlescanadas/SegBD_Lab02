SHELL := /bin/bash
.DEFAULT_GOAL := demo
.PHONY: help doctor setup demo vulnerable secure unit test-vulnerable test-secure backup certs check-repo package down report
help:
	@printf '%s\n' 'make: prepara, compara ambos escenarios y verifica backups' 'make doctor: comprueba Docker, Python y OpenSSL' 'make setup: genera secretos y PKI local' 'make vulnerable / make secure: arranca el escenario solicitado' 'make backup: copia y restaura en destinos temporales' 'make report: verifica y resume evidencias reales' 'make check-repo: revisa rutas privadas y secretos conocidos' 'make package: crea ZIP de fuentes sin secretos' 'make down: detiene este laboratorio (preserva volúmenes)'
doctor:
	@bash scripts/doctor.sh
setup:
	@bash scripts/setup.sh
unit:
	@python3 -m unittest discover -s tests -v
demo:
	@bash scripts/full_demo.sh
vulnerable:
	@bash scripts/up.sh vulnerable
secure:
	@bash scripts/up.sh secure
test-vulnerable:
	@bash scripts/test.sh vulnerable
test-secure:
	@bash scripts/test.sh secure
report:
	@python3 scripts/report.py
backup:
	@bash scripts/backup_restore.sh
certs:
	@openssl x509 -in certs/ca.crt -noout -subject -dates -fingerprint -sha256
	@openssl x509 -in certs/postgres/server.crt -noout -subject -dates -fingerprint -sha256
check-repo:
	@python3 scripts/check_repo.py
package: check-repo
	@python3 scripts/package.py
down:
	@bash scripts/stop.sh vulnerable
	@bash scripts/stop.sh secure
