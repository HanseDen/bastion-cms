#!/usr/bin/env bash
# Abnahmetests von P0-16 im lokalen Cluster (nach deploy/test/k8s-env.sh up):
#   1. Gatehouse liefert die Demo-Seite an einen Client aus einem freigegebenen Namespace,
#   2. aus anderen Namespaces und aus dem eigenen Namespace kommt niemand hinein, auch nicht an
#      den Health-Port,
#   3. hinaus erreicht Gatehouse nur DNS und PostgreSQL, nichts sonst (API-Server, andere
#      Ports der Datenbank, Internet),
#   4. mit ungueltiger Konfiguration wird der Pod nicht ready,
#   5. der Namespace erzwingt Pod Security "restricted",
#   6. die laufenden Gatehouse-Pods haben die zugesagten Sicherheitseinstellungen.
#
# Proben laufen als busybox-Pods; eine Probe mit dem Label von Gatehouse bekommt dessen
# NetworkPolicy. kube-router setzt die Regeln eines neuen Pods mit kurzer Verzoegerung,
# daher wartet jede Probe zuerst 3 s.
set -euo pipefail
cd "$(dirname "$0")/../.."

context=k3d-bastion-test
ns=${BASTION_K8S_NAMESPACE:-bastioncms}
failures=0
die() { echo "FEHLER: $*" >&2; exit 1; }
ok() { echo "OK: $*"; }
bad() { echo "FEHLER: $*" >&2; failures=$((failures + 1)); }

# Probe-Pod: $1 Namespace, $2 Name, $3 Wert des Labels app.kubernetes.io/name, $4 Befehl.
# Gibt die Ausgabe aus.
probe() {
  local namespace=$1 name=$2 label=$3 command=$4
  kubectl --context "$context" -n "$namespace" delete pod "$name" --ignore-not-found --wait=true >/dev/null
  kubectl --context "$context" -n "$namespace" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: $name
  labels: { app.kubernetes.io/name: $label }
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  enableServiceLinks: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    seccompProfile: { type: RuntimeDefault }
  containers:
    - name: probe
      image: busybox:1.37.0
      imagePullPolicy: Never
      command: ["sh", "-c", "sleep 3; $command"]
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: { drop: [ALL] }
      resources: { limits: { cpu: 100m, memory: 32Mi } }
YAML
  kubectl --context "$context" -n "$namespace" wait "pod/$name" --timeout=90s \
    --for=jsonpath='{.status.phase}'=Succeeded >/dev/null 2>&1 || true
  kubectl --context "$context" -n "$namespace" logs "$name" 2>/dev/null || true
  kubectl --context "$context" -n "$namespace" delete pod "$name" --wait=false >/dev/null
}

# "OK" oder "FAIL" fuer eine TCP-Verbindung mit 2 s Frist.
tcp() { echo "nc -z -w 2 $1 $2 && echo $3=OK || echo $3=FAIL"; }

kubectl --context "$context" -n "$ns" get deployment gatehouse >/dev/null 2>&1 \
  || die "keine Umgebung (deploy/test/k8s-env.sh up)."
service="gatehouse.$ns.svc"
db="bastioncms-db-rw.$ns.svc"
gatehouse_ip=$(kubectl --context "$context" -n "$ns" get pods -l app.kubernetes.io/name=gatehouse \
  -o jsonpath='{.items[0].status.podIP}')
db_pod_ip=$(kubectl --context "$context" -n "$ns" get pod bastioncms-db-1 -o jsonpath='{.status.podIP}')
api=$(kubectl --context "$context" get endpointslices -n default \
  -l kubernetes.io/service-name=kubernetes -o jsonpath='{.items[0].endpoints[0].addresses[0]}')

echo "== 1. Seite an einen freigegebenen Client"
out=$(probe bastion-client client-allowed client \
  "wget -q -T 5 -O - --header 'Host: demo.localhost' http://$service/ || echo WGET-FAIL")
if grep -q "Willkommen bei BastionCMS" <<<"$out"; then ok "Demo-Seite ausgeliefert"; else bad "keine Seite: $out"; fi

echo "== 2. Niemand sonst kommt hinein"
kubectl --context "$context" create namespace bastion-other --dry-run=client -o yaml \
  | kubectl --context "$context" apply -f - >/dev/null
kubectl --context "$context" label --overwrite namespace bastion-other \
  pod-security.kubernetes.io/enforce=restricted >/dev/null
out=$(probe bastion-other client-other client \
  "$(tcp "$service" 80 page); $(tcp "$gatehouse_ip" 8080 pod); $(tcp "$gatehouse_ip" 8081 health)")
for check in page=FAIL pod=FAIL health=FAIL; do
  grep -q "$check" <<<"$out" && ok "anderer Namespace: $check" || bad "anderer Namespace: $out"
done
out=$(probe bastion-client client-health client "$(tcp "$gatehouse_ip" 8081 health)")
grep -q "health=FAIL" <<<"$out" && ok "Health-Port auch fuer freigegebene Clients zu" || bad "Health-Port offen: $out"
# Ein Pod ohne eigene Policy im Namespace: sein eigener Egress ist gesperrt (Default-Deny).
out=$(probe "$ns" neighbour neighbour "$(tcp "$service" 80 page); $(tcp "$db" 5432 db)")
for check in page=FAIL db=FAIL; do
  grep -q "$check" <<<"$out" && ok "Nachbar ohne Policy kommt nicht hinaus: $check" || bad "Nachbar im Namespace: $out"
done
# Die Datenbank selbst: aus Namespaces ohne Egress-Sperre kommt niemand an 5432 oder 8000
# (Review P0-16 Cluster, M2; das ist der eigentliche Test der Ingress-Policy der Datenbank).
for namespace in bastion-other bastion-client; do
  out=$(probe "$namespace" "db-$namespace" client \
    "$(tcp "$service" 80 control); $(tcp "$db_pod_ip" 5432 db); $(tcp "$db_pod_ip" 8000 db-status)")
  if [[ "$namespace" == bastion-client ]] && ! grep -q "control=OK" <<<"$out"; then
    bad "Kontrolle (Gatehouse aus bastion-client) gescheitert: $out"
  fi
  for check in db=FAIL db-status=FAIL; do
    grep -q "$check" <<<"$out" && ok "Datenbank aus $namespace: $check" || bad "Datenbank aus $namespace: $out"
  done
done
# Nur der Pod des Operators erreicht den Status-Port, nicht jeder Pod in dessen Namespace (L2).
out=$(probe cnpg-system db-from-operator-ns not-the-operator \
  "$(tcp "$db_pod_ip" 8000 db-status); $(tcp "$db_pod_ip" 5432 db)")
for check in db-status=FAIL db=FAIL; do
  grep -q "$check" <<<"$out" && ok "Datenbank aus cnpg-system ohne Operator-Label: $check" || bad "cnpg-system: $out"
done

echo "== 3. Gatehouse kommt nur zu DNS und PostgreSQL"
out=$(probe "$ns" egress-gatehouse gatehouse \
  "nslookup -type=a $db.cluster.local 2>/dev/null | grep -q 'Address: 10[.]' && echo dns=OK || echo dns=FAIL; \
   $(tcp 8.8.8.8 53 dns-external); \
   $(tcp "$db" 5432 db); $(tcp "$db_pod_ip" 8000 db-status); \
   $(tcp kubernetes.default.svc 443 api-service); $(tcp "$api" 6443 api-node); \
   $(tcp 1.1.1.1 443 internet); $(tcp "$gatehouse_ip" 8081 other-gatehouse)")
for check in dns=OK dns-external=FAIL db=OK db-status=FAIL api-service=FAIL api-node=FAIL internet=FAIL other-gatehouse=FAIL; do
  grep -q "$check" <<<"$out" && ok "Gatehouse: $check" || bad "Gatehouse: erwartet $check: $out"
done

echo "== 3b. Mason kommt nur zu DNS und PostgreSQL"
out=$(probe "$ns" egress-mason mason \
  "nslookup -type=a $db.cluster.local 2>/dev/null | grep -q 'Address: 10[.]' && echo dns=OK || echo dns=FAIL; \
   $(tcp "$db" 5432 db); $(tcp "$db_pod_ip" 8000 db-status); $(tcp "$gatehouse_ip" 8080 gatehouse); \
   $(tcp kubernetes.default.svc 443 api-service); $(tcp "$api" 6443 api-node); \
   $(tcp 1.1.1.1 443 internet)")
for check in dns=OK db=OK db-status=FAIL gatehouse=FAIL api-service=FAIL api-node=FAIL internet=FAIL; do
  grep -q "$check" <<<"$out" && ok "Mason: $check" || bad "Mason: erwartet $check: $out"
done

echo "== 3c. Kein Superuser ueber das Netz"
# Review P0-16 Cluster, M1: nach der Einrichtung ist der Zugang aus und die URL weg.
kubectl --context "$context" -n "$ns" get secret bastioncms-db-superuser >/dev/null 2>&1 \
  && bad "Superuser-Secret besteht" || ok "kein Superuser-Secret"
kubectl --context "$context" -n "$ns" get secret bastioncms-migrate-db >/dev/null 2>&1 \
  && bad "Migrations-URL besteht" || ok "keine Migrations-URL"
password=$(kubectl --context "$context" -n "$ns" exec -i bastioncms-db-1 -c postgres -- \
  psql -At -d bastion -c "SELECT rolpassword IS NULL FROM pg_authid WHERE rolname = 'postgres'")
[[ "$password" == t ]] && ok "postgres ohne Passwort" || bad "postgres hat ein Passwort"

echo "== 4. Ungueltige Konfiguration: nicht ready"
kubectl --context "$context" -n "$ns" delete pod gatehouse-bad-config --ignore-not-found --wait=true >/dev/null
kubectl --context "$context" -n "$ns" create configmap gatehouse-bad-config --dry-run=client -o yaml \
  --from-literal=gatehouse.json='{"listen": "0.0.0.0:8080", "health_listen": "0.0.0.0:8081", "database_url_file": "/secrets/db/url", "theme_dir": "/theme", "hosts": {"demo.localhost": 1}, "debug": true}' \
  | kubectl --context "$context" -n "$ns" apply -f - >/dev/null
kubectl --context "$context" -n "$ns" get deployment gatehouse -o json | python3 -I -c '
import json, sys
d = json.load(sys.stdin)
pod = d["spec"]["template"]
pod["metadata"] = {"name": "gatehouse-bad-config", "labels": {"app.kubernetes.io/name": "gatehouse-bad"}}
for v in pod["spec"]["volumes"]:
    if v["name"] == "config":
        v["configMap"]["name"] = "gatehouse-bad-config"
print(json.dumps({"apiVersion": "v1", "kind": "Pod", **pod}))
' | kubectl --context "$context" -n "$ns" apply -f - >/dev/null
sleep 25
ready=$(kubectl --context "$context" -n "$ns" get pod gatehouse-bad-config \
  -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}')
restarts=$(kubectl --context "$context" -n "$ns" get pod gatehouse-bad-config \
  -o jsonpath='{.status.containerStatuses[0].restartCount}')
if [[ "$ready" != "True" ]]; then ok "nicht ready (Neustarts: $restarts)"; else bad "mit ungueltiger Konfiguration ready"; fi
kubectl --context "$context" -n "$ns" delete pod gatehouse-bad-config --wait=false >/dev/null
kubectl --context "$context" -n "$ns" delete configmap gatehouse-bad-config >/dev/null

echo "== 5. Pod Security restricted"
labels=$(kubectl --context "$context" get namespace "$ns" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}')
[[ "$labels" == restricted ]] && ok "Namespace erzwingt restricted" || bad "Label: $labels"
if kubectl --context "$context" -n "$ns" run privileged-probe --image=busybox:1.37.0 \
    --image-pull-policy=Never --restart=Never \
    --overrides='{"spec":{"containers":[{"name":"p","image":"busybox:1.37.0","securityContext":{"privileged":true}}]}}' \
    >/dev/null 2>&1; then
  kubectl --context "$context" -n "$ns" delete pod privileged-probe --wait=false >/dev/null
  bad "privilegierter Pod angenommen"
else
  ok "privilegierter Pod abgelehnt"
fi

echo "== 6. Laufende Gatehouse-Pods"
kubectl --context "$context" -n "$ns" get pods -l app.kubernetes.io/name=gatehouse -o json | python3 -I -c '
import json, sys
errors = []
for pod in json.load(sys.stdin)["items"]:
    s = pod["spec"]
    name = pod["metadata"]["name"]
    if s.get("automountServiceAccountToken") is not False: errors.append(name + ": Token")
    for c in s["containers"]:
        sc = c.get("securityContext", {})
        if sc.get("readOnlyRootFilesystem") is not True: errors.append(name + ": Root beschreibbar")
        if sc.get("capabilities", {}).get("drop") != ["ALL"]: errors.append(name + ": Capabilities")
        for m in c.get("volumeMounts", []):
            if m["mountPath"].startswith("/var/run/secrets/kubernetes.io"): errors.append(name + ": Token gemountet")
            if not m.get("readOnly") and m["mountPath"] != "/tmp": errors.append(name + ": beschreibbar " + m["mountPath"])
    for v in s["volumes"]:
        if "emptyDir" in v and not v["emptyDir"].get("sizeLimit"): errors.append(name + ": emptyDir ohne Limit")
    if not pod["status"].get("containerStatuses", [{}])[0].get("ready"): errors.append(name + ": nicht ready")
print("\n".join(errors) if errors else "ok")
sys.exit(1 if errors else 0)
' && ok "nur /tmp beschreibbar, ohne Token und Capabilities, ready" || bad "Pod-Einstellungen"

kubectl --context "$context" delete namespace bastion-other --wait=false >/dev/null
if ((failures)); then
  echo "$failures Test(s) fehlgeschlagen." >&2
  exit 1
fi
echo "Alle Cluster-Tests bestanden."
