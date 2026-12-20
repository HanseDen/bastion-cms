#!/usr/bin/env bash
# Lasttest im lokalen Cluster (P0-17): oha als Pod im freigegebenen Client-Namespace gegen den
# Gatehouse-Service (Demo-Seite, ohne Cache, Datenbankabfrage je Anfrage), Stufen 1, 16, 64,
# 256 parallele Verbindungen. Ziel aus ADR 0002: p99 < 50 ms ohne Cache.
#
#   deploy/test/load-test-cluster.sh [sekunden]   Standard 15 s je Stufe; Ergebnisse target/load-k8s/
#
# Das Image des Lastgenerators enthaelt das lokale oha mit genau den Bibliotheken, die ldd
# nennt (nur fuer diesen Test, nicht fuer den Betrieb). Lastgenerator, Gatehouse und Datenbank
# teilen sich einen Rechner (k3d); die Zahlen sind ein Vergleich, keine Kapazitaetsaussage.
set -euo pipefail
cd "$(dirname "$0")/../.."

seconds=${1:-15}
[[ "$seconds" =~ ^[0-9]+$ ]] || { echo "FEHLER: Sekunden erwartet." >&2; exit 2; }
context=k3d-bastion-test
ns=${BASTION_K8S_NAMESPACE:-bastioncms}
out=target/load-k8s
image=bastioncms/load-oha:dev
for tool in oha jq ldd docker k3d kubectl; do
  command -v "$tool" >/dev/null 2>&1 || { echo "FEHLER: $tool fehlt." >&2; exit 1; }
done
mkdir -p "$out"

echo "== Image des Lastgenerators"
ctx=target/image/load-oha
[[ -d "$ctx" ]] && chmod -R u+w "$ctx"
rm -rf "$ctx"
mkdir -p "$ctx/root"
oha_bin=$(command -v oha)
install -D -m 0555 "$oha_bin" "$ctx/root/oha"
ldd "$oha_bin" | awk '/=> \//{print $3} /^\t\/lib/{print $1}' | while read -r lib; do
  install -D -m 0555 "$(readlink -f "$lib")" "$ctx/root$lib"
done
printf 'FROM scratch\nCOPY root/ /\nUSER 65532:65532\nENTRYPOINT ["/oha"]\n' >"$ctx/Dockerfile"
docker build --quiet --tag "$image" "$ctx" >/dev/null
k3d image import -c bastion-test "$image" >/dev/null

target=$(kubectl --context "$context" -n "$ns" get service gatehouse -o jsonpath='{.spec.clusterIP}')
[[ -n "$target" ]] || { echo "FEHLER: kein Gatehouse-Service (deploy/test/k8s-env.sh up)." >&2; exit 1; }
replicas=$(kubectl --context "$context" -n "$ns" get deployment gatehouse -o jsonpath='{.status.readyReplicas}')
limits=$(kubectl --context "$context" -n "$ns" get deployment gatehouse \
  -o jsonpath='{.spec.template.spec.containers[0].resources.limits}')
echo "Ziel http://$target/ ($replicas Replikate, Limits je Pod $limits)"

for concurrency in 1 16 64 256; do
  name=load-c$concurrency
  kubectl --context "$context" -n bastion-client delete pod "$name" --ignore-not-found --wait=true >/dev/null
  kubectl --context "$context" -n bastion-client apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: $name
  labels: { app.kubernetes.io/name: load }
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  enableServiceLinks: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    seccompProfile: { type: RuntimeDefault }
  # kube-router setzt die NetworkPolicy eines neuen Pods verzoegert (Laufprotokoll E7); der
  # Init-Container wartet, damit oha nicht in die ersten abgewiesenen Verbindungen misst.
  initContainers:
    - name: wait
      image: busybox:1.37.0
      imagePullPolicy: Never
      command: ["sleep", "3"]
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: { drop: [ALL] }
      resources: { limits: { cpu: 100m, memory: 16Mi } }
  containers:
    - name: oha
      image: $image
      imagePullPolicy: Never
      args: ["-z", "${seconds}s", "-c", "$concurrency", "--no-tui", "--output-format", "json",
             "--wait-ongoing-requests-after-deadline", "-H", "Host: demo.localhost",
             "http://$target/"]
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: { drop: [ALL] }
      resources:
        requests: { cpu: "2" }
        limits: { cpu: "4", memory: 256Mi }
YAML
  kubectl --context "$context" -n bastion-client wait "pod/$name" --timeout=$((seconds + 120))s \
    --for=jsonpath='{.status.phase}'=Succeeded >/dev/null
  kubectl --context "$context" -n bastion-client logs "$name" >"$out/c$concurrency.json"
  kubectl --context "$context" -n bastion-client delete pod "$name" --wait=false >/dev/null
  jq -r --arg c "$concurrency" \
    '"c=\($c): \(.summary.requestsPerSec | floor) req/s, p50 \(.latencyPercentiles.p50 * 1000 | . * 100 | floor / 100) ms, p99 \(.latencyPercentiles.p99 * 1000 | . * 100 | floor / 100) ms, Status \(.statusCodeDistribution | tojson), Fehler \(.errorDistribution | tojson)"' \
    "$out/c$concurrency.json" | tee -a "$out/summary.txt"
done
