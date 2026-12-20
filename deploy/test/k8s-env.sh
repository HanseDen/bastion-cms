#!/usr/bin/env bash
# Lokale Kubernetes-Umgebung (P0-16) auf dem k3d-Cluster bastion-test:
#
#   deploy/test/k8s-env.sh up     Images importieren, Namespace (Pod Security "restricted"),
#                                 Chart mit CloudNativePG-Cluster, Migration und Einrichtung
#                                 als Mason-Jobs, Demo-Site, Gatehouse ready
#   deploy/test/k8s-env.sh down   Namespace loeschen
#
# Voraussetzungen: k3d-Cluster bastion-test, CloudNativePG-Operator in cnpg-system, Images
# bastioncms/gatehouse:dev und bastioncms/mason:dev (scripts/build-gatehouse-image.sh,
# deploy/test/build-mason-image.sh). Zugangsdaten zufaellig unter target/k8s-env/ (0700),
# im Cluster nur als Secrets.
set -euo pipefail
cd "$(dirname "$0")/../.."

cluster=bastion-test
context=k3d-$cluster
ns=${BASTION_K8S_NAMESPACE:-bastioncms}
dir=target/k8s-env
k() { kubectl --context "$context" -n "$ns" "$@"; }
die() { echo "FEHLER: $*" >&2; exit 1; }
random_hex() { head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
write_file() { ( umask 077 && printf '%s' "$2" >"$1" ); }
db_host="bastioncms-db-rw.$ns.svc"

# Ein Mason-Lauf als Job: $1 Name, $2 Secret mit der URL, Rest die Argumente nach der URL.
# Eingabedateien liegen in der ConfigMap mason-input unter /input.
mason_job() {
  local name=$1 secret=$2
  shift 2
  local args='"--database-ca", "/secrets/db-ca/ca.crt"'
  local first=1 arg
  for arg in "$@"; do
    if ((first)); then
      args+=", \"$arg\", \"/secrets/db/url\""
      first=0
    else
      args+=", \"$arg\""
    fi
  done
  k delete job "$name" --ignore-not-found >/dev/null
  k apply -f - >/dev/null <<YAML
apiVersion: batch/v1
kind: Job
metadata:
  name: $name
spec:
  # kube-router setzt die NetworkPolicy fuer einen neuen Pod mit kurzer Verzoegerung; bis dahin
  # wird abgewiesen. Mason wiederholt nicht selbst, der Job startet neu (Laufprotokoll E7).
  backoffLimit: 3
  ttlSecondsAfterFinished: 600
  template:
    metadata:
      labels:
        app.kubernetes.io/name: mason
    spec:
      restartPolicy: Never
      automountServiceAccountToken: false
      enableServiceLinks: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
        seccompProfile: { type: RuntimeDefault }
      containers:
        - name: mason
          image: bastioncms/mason:dev
          imagePullPolicy: Never
          args: [$args]
          env:
            - { name: SSL_CERT_FILE, value: /secrets/db-ca/ca.crt }
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            privileged: false
            capabilities: { drop: [ALL] }
          resources:
            requests: { cpu: 50m, memory: 32Mi }
            limits: { cpu: 500m, memory: 128Mi }
          volumeMounts:
            - { name: db, mountPath: /secrets/db, readOnly: true }
            - { name: db-ca, mountPath: /secrets/db-ca, readOnly: true }
            - { name: input, mountPath: /input, readOnly: true }
      volumes:
        - name: db
          secret: { secretName: $secret, defaultMode: 0440, items: [{ key: url, path: url }] }
        - name: db-ca
          secret: { secretName: bastioncms-db-ca, defaultMode: 0444, items: [{ key: ca.crt, path: ca.crt }] }
        - name: input
          configMap: { name: mason-input, defaultMode: 0444 }
YAML
  if ! k wait --for=condition=complete "job/$name" --timeout=180s >/dev/null 2>&1; then
    k logs "job/$name" >&2 || true
    return 1
  fi
  k logs "job/$name" | tail -1
}

# psql im Datenbank-Pod ueber den lokalen Socket (Peer-Authentifizierung als postgres);
# Skript von stdin, Passwoerter nie in der Kommandozeile.
psql_db() {
  k exec -i bastioncms-db-1 -c postgres -- psql -v ON_ERROR_STOP=1 -q -d bastion
}

secret_from_file() {
  k delete secret "$1" --ignore-not-found >/dev/null
  k create secret generic "$1" --from-file="url=$2" >/dev/null
}

up() {
  command -v k3d >/dev/null && command -v kubectl >/dev/null && command -v helm >/dev/null \
    || die "k3d, kubectl und helm noetig."
  mkdir -p "$dir"
  chmod 0700 "$dir"
  echo "== Images"
  k3d image import -c "$cluster" bastioncms/gatehouse:dev bastioncms/mason:dev busybox:1.37.0 >/dev/null

  echo "== Namespace $ns (Pod Security restricted)"
  kubectl --context "$context" create namespace "$ns" --dry-run=client -o yaml \
    | kubectl --context "$context" apply -f - >/dev/null
  kubectl --context "$context" label --overwrite namespace "$ns" \
    pod-security.kubernetes.io/enforce=restricted \
    pod-security.kubernetes.io/enforce-version=latest \
    pod-security.kubernetes.io/audit=restricted \
    pod-security.kubernetes.io/warn=restricted >/dev/null
  kubectl --context "$context" create namespace bastion-client --dry-run=client -o yaml \
    | kubectl --context "$context" apply -f - >/dev/null
  kubectl --context "$context" label --overwrite namespace bastion-client \
    pod-security.kubernetes.io/enforce=restricted bastioncms.test/client=allowed >/dev/null

  local api
  api=$(kubectl --context "$context" get endpointslices -n default \
    -l kubernetes.io/service-name=kubernetes -o jsonpath='{.items[0].endpoints[0].addresses[0]}')
  [[ -n "$api" ]] || die "Adresse des API-Servers nicht ermittelbar."

  # $1: Superuser-Zugang (true nur fuer die Migration)
  chart() {
    helm --kube-context "$context" upgrade --install bastioncms deploy/helm/bastioncms -n "$ns" \
      --set "database.cluster.apiServer.cidr=$api/32" \
      --set "database.cluster.superuserAccess=$1" \
      --set-json 'gatehouse.ingressFromNamespaces=[{"bastioncms.test/client":"allowed"}]' \
      >/dev/null
  }
  echo "== Chart (Superuser-Zugang fuer die Migration)"
  chart true
  # Auch wenn die Einrichtung abbricht: Superuser-Zugang aus, URL weg (Re-Review E11, L1).
  superuser_off() {
    k delete secret bastioncms-migrate-db --ignore-not-found >/dev/null || true
    rm -f "$dir/migrate-url"
    chart false || true
  }
  trap superuser_off EXIT
  echo "== Datenbank (CloudNativePG)"
  for _ in $(seq 1 60); do
    k get cluster bastioncms-db >/dev/null 2>&1 && break
    sleep 2
  done
  k wait --for=condition=Ready cluster/bastioncms-db --timeout=400s >/dev/null \
    || die "Datenbank-Cluster nicht bereit."

  local superuser
  for _ in $(seq 1 60); do
    k get secret bastioncms-db-superuser >/dev/null 2>&1 && break
    sleep 2
  done
  superuser=$(k get secret bastioncms-db-superuser -o jsonpath='{.data.password}' | base64 -d)
  write_file "$dir/migrate-url" "postgres://postgres:$superuser@$db_host:5432/bastion"
  secret_from_file bastioncms-migrate-db "$dir/migrate-url"
  k create configmap mason-input --from-literal=placeholder= --dry-run=client -o yaml \
    | k apply -f - >/dev/null

  echo "== Eigentuemer und Initialrolle"
  # Die Initialrolle von CNPG (owner) meldet sich nie an; die Datenbank gehoert postgres.
  psql_db <<'SQL'
ALTER DATABASE bastion OWNER TO postgres;
ALTER ROLE bastion_owner NOLOGIN;
SQL

  echo "== Migration (Mason-Job, TLS gegen die CA von CNPG)"
  mason_job mason-migrate bastioncms-migrate-db migrate

  echo "== Superuser-Zugang wieder aus"
  # Review P0-16 Cluster, M1: ohne Superuser ueber das Netz; die URL verschwindet ueberall.
  superuser_off
  trap - EXIT
  for _ in $(seq 1 60); do
    k get secret bastioncms-db-superuser >/dev/null 2>&1 || break
    sleep 2
  done
  k get secret bastioncms-db-superuser >/dev/null 2>&1 && die "Superuser-Secret besteht noch."

  echo "== Rollen-Logins"
  local role password
  for role in bastion_setup bastion_backend bastion_delivery; do
    if [[ ! -f "$dir/$role-url" ]] || ! k get secret "${role#bastion_}-db-url" >/dev/null 2>&1; then
      password=$(random_hex)
      # Die Anweisung mit dem Passwort nie ins Log des Servers (Review P0-16 Cluster, L4).
      printf "SET log_statement = 'none';\nSET log_min_error_statement = 'panic';\nSET log_min_duration_statement = -1;\n\\\\set pw '%s'\nALTER ROLE %s LOGIN PASSWORD :'pw';\n" \
        "$password" "$role" | psql_db
      write_file "$dir/$role-url" "postgres://$role:$password@$db_host:5432/bastion"
    fi
  done
  secret_from_file bastioncms-setup-db "$dir/bastion_setup-url"
  secret_from_file bastioncms-backend-db "$dir/bastion_backend-url"
  secret_from_file bastioncms-delivery-db "$dir/bastion_delivery-url"
  for role in setup backend delivery; do
    k create secret generic "$role-db-url" --from-literal=marker=1 --dry-run=client -o yaml \
      | k apply -f - >/dev/null
  done

  echo "== Demo-Site"
  local operator=4611686018427387904
  k create configmap mason-input \
    --from-literal=start.json='{"title":"Willkommen bei BastionCMS","slug":"start","teaser":"Demo-Site im lokalen Cluster.","link":null,"layout":"standard"}' \
    --dry-run=client -o yaml | k apply -f - >/dev/null
  if mason_job mason-create-site bastioncms-setup-db create-site "$operator" 1 1; then
    mason_job mason-save-page bastioncms-backend-db save-page "$operator" 1 1 new /input/start.json
  else
    echo "(Site 1 besteht schon)"
  fi

  echo "== Gatehouse"
  k rollout restart deployment/gatehouse >/dev/null
  k rollout status deployment/gatehouse --timeout=180s >/dev/null || die "Gatehouse nicht ready."
  k get pods -o wide
  echo "Bereit."
}

down() {
  kubectl --context "$context" delete namespace "$ns" bastion-client --ignore-not-found --wait=true
  rm -rf "$dir"
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  *) die "Aufruf: deploy/test/k8s-env.sh up|down" ;;
esac
