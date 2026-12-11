#!/usr/bin/env bash
# Prueft das Helm-Chart (P0-16) offline: helm lint, dann die gerenderten Manifeste gegen die
# Regeln aus ADR 0006 (Pod Security "restricted", nur lesbares Root-Dateisystem, keine
# Capabilities, kein Service-Account-Token, begrenzte emptyDirs, NetworkPolicies standardmaessig
# verweigernd). Braucht helm und python3 mit PyYAML; kein Cluster.
set -euo pipefail
cd "$(dirname "$0")/.."

chart=deploy/helm/bastioncms
command -v helm >/dev/null 2>&1 || { echo "FEHLER: helm fehlt." >&2; exit 1; }

helm lint --quiet "$chart"

check() {
  local name=$1
  shift
  echo "== $name"
  helm template bastioncms "$chart" "$@" | python3 -I -c '
import json, sys, yaml

docs = [d for d in yaml.safe_load_all(sys.stdin) if d]
errors = []

def fail(kind, name, message):
    errors.append(f"{kind}/{name}: {message}")

for doc in docs:
    kind, name = doc["kind"], doc["metadata"]["name"]
    if kind == "Deployment":
        pod = doc["spec"]["template"]["spec"]
        security = pod.get("securityContext", {})
        if security.get("runAsNonRoot") is not True:
            fail(kind, name, "runAsNonRoot fehlt")
        if security.get("seccompProfile", {}).get("type") != "RuntimeDefault":
            fail(kind, name, "seccompProfile RuntimeDefault fehlt")
        if pod.get("automountServiceAccountToken") is not False:
            fail(kind, name, "Service-Account-Token wird eingehaengt")
        for key in ("hostNetwork", "hostPID", "hostIPC"):
            if pod.get(key):
                fail(kind, name, key)
        for volume in pod.get("volumes", []):
            if "hostPath" in volume:
                fail(kind, name, "hostPath " + volume["name"])
            if "emptyDir" in volume and not volume["emptyDir"].get("sizeLimit"):
                fail(kind, name, "emptyDir ohne sizeLimit " + volume["name"])
        for container in pod.get("containers", []) + pod.get("initContainers", []):
            c = container.get("securityContext", {})
            if c.get("readOnlyRootFilesystem") is not True:
                fail(kind, name, "readOnlyRootFilesystem fehlt")
            if c.get("allowPrivilegeEscalation") is not False:
                fail(kind, name, "allowPrivilegeEscalation nicht false")
            if c.get("privileged"):
                fail(kind, name, "privileged")
            if c.get("capabilities", {}).get("drop") != ["ALL"]:
                fail(kind, name, "Capabilities nicht vollstaendig entzogen")
            if c.get("capabilities", {}).get("add"):
                fail(kind, name, "Capabilities hinzugefuegt")
            if not container.get("resources", {}).get("limits"):
                fail(kind, name, "keine Limits")
            if container.get("env") and any("valueFrom" in e and "secretKeyRef" in e["valueFrom"] for e in container["env"]):
                fail(kind, name, "Secret in Umgebungsvariable statt Datei")
    if kind == "ServiceAccount" and doc.get("automountServiceAccountToken") is not False:
        fail(kind, name, "automountServiceAccountToken nicht false")
    if kind == "ConfigMap" and name == "gatehouse":
        config = json.loads(doc["data"]["gatehouse.json"])
        if config.get("database_url_file", "").startswith("/config"):
            fail(kind, name, "Datenbank-URL in der ConfigMap")

policies = {d["metadata"]["name"]: d for d in docs if d["kind"] == "NetworkPolicy"}
deny = policies.get("default-deny")
if not deny or deny["spec"]["podSelector"] != {} or sorted(deny["spec"]["policyTypes"]) != ["Egress", "Ingress"]:
    errors.append("NetworkPolicy default-deny fehlt oder ist unvollstaendig")
for pod_name in [d["metadata"]["name"] for d in docs if d["kind"] == "Deployment"]:
    if pod_name not in policies:
        errors.append(f"keine NetworkPolicy fuer {pod_name}")

expect_ingress = sys.argv[1] if len(sys.argv) > 1 else "none"
gatehouse = policies.get("gatehouse", {}).get("spec", {})
if expect_ingress == "none" and gatehouse.get("ingress"):
    errors.append("Gatehouse nimmt ohne Freigabe Verbindungen an")
if expect_ingress == "some" and not gatehouse.get("ingress"):
    errors.append("Gatehouse nimmt trotz Freigabe nichts an")
for rule in gatehouse.get("egress", []):
    for peer in rule.get("to", []):
        if "ipBlock" in peer or peer == {}:
            errors.append("Gatehouse darf ins offene Netz")

if errors:
    print("\n".join("FEHLER: " + e for e in errors), file=sys.stderr)
    sys.exit(1)
print(f"OK: {len(docs)} Manifeste")
' "${CHECK_INGRESS:-none}"
}

check "Standardwerte"
CHECK_INGRESS=some check "mit Ingress-Namespace" \
  --set-json 'gatehouse.ingressFromNamespaces=[{"kubernetes.io/metadata.name":"kube-system"}]'
check "ohne Valkey" --set valkey.enabled=false

echo "Helm-Chart geprueft."
