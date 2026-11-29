#!/usr/bin/env bash
# Gemeinsame Testumgebung fuer verify.sh und check-coverage.sh (wird per source eingebunden):
# baut die Test-Extensions und startet eine Wegwerf-PostgreSQL, die beim Beenden des
# aufrufenden Skripts wieder gestoppt wird.

prepare_test_env() {
  scripts/build-test-extensions.sh
  export BASTION_TEST_EXTENSIONS="$PWD/target/test-extensions"

  eval "$(scripts/test-db.sh start)"
  # shellcheck disable=SC2064 # Container-Name bewusst jetzt einsetzen
  trap "scripts/test-db.sh stop '$BASTION_TEST_DB_CONTAINER' >/dev/null 2>&1 || true" EXIT
  echo "Test-Datenbank laeuft (${DATABASE_URL##*@})."
}
