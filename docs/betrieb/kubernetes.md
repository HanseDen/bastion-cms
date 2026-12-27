# Betrieb auf Kubernetes

Diese Anleitung richtet sich an Betreiber des Helm-Charts `deploy/helm/bastioncms`. Sie
beschreibt den Stand nach Phase 0: Gatehouse liest Seiten noch direkt aus PostgreSQL (bis zu
den Snapshots nach ADR 0015). Die Testumgebung `deploy/test/k8s-env.sh` setzt alles hier
Beschriebene für einen lokalen k3d-Cluster um und dient als ausführbares Beispiel.

## Voraussetzungen

- **CloudNativePG** (Operator) ist im Cluster installiert, standardmäßig im Namespace
  `cnpg-system` (`database.cluster.operatorNamespace`). Dieser Namespace sollte nur den
  Operator enthalten: Die NetworkPolicy der Datenbank lässt Pods mit dem Label
  `app.kubernetes.io/name: cloudnative-pg` aus diesem Namespace an den Status-Port 8000.
- Ein **CNI mit NetworkPolicies** (z. B. Calico, Cilium, kube-router). Ohne Durchsetzung der
  Policies fehlt die zweite Linie aus Default-Deny für Ein- und Ausgang.
- Die Adresse des **API-Servers** als einzelne Adresse (`database.cluster.apiServer.cidr`,
  z. B. `172.19.0.2/32`); der Instanz-Manager von CloudNativePG braucht ihn.

## Pod Security (wichtig)

Das Chart legt keinen Namespace an und setzt keine Labels. Der Namespace, in den es installiert
wird, **muss** Pod Security `restricted` erzwingen; sonst ließe der Cluster dort auch
privilegierte Pods zu:

```sh
kubectl label --overwrite namespace bastioncms \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=latest \
  pod-security.kubernetes.io/audit=restricted \
  pod-security.kubernetes.io/warn=restricted
```

Alle Pods des Charts erfüllen `restricted` (ohne Root, ohne Capabilities, nur lesbares
Root-Dateisystem, Seccomp `RuntimeDefault`, ohne ServiceAccount-Token). Nach jeder Installation
erinnert die Ausgabe von Helm (`NOTES.txt`) daran. Prüfen:

```sh
kubectl get namespace bastioncms -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}'
```

## Einrichtung der Datenbank

1. Chart mit `database.cluster.superuserAccess=true` installieren. CloudNativePG legt dann das
   Secret `<cluster>-superuser` an.
2. Migration als Job mit Mason (`mason --database-ca /secrets/db-ca/ca.crt migrate <url-datei>`),
   mit der Superuser-URL.
3. Chart mit `database.cluster.superuserAccess=false` erneut anwenden. CloudNativePG entfernt das
   Passwort von `postgres`; jede Kopie der Superuser-URL (Secret, Datei) löschen.
4. Logins für `bastion_setup`, `bastion_backend` und `bastion_delivery` setzen und je ein
   Secret mit dem Schlüssel `url` anlegen (`gatehouse.databaseSecret` für Delivery). Beim Setzen
   der Passwörter in derselben Sitzung `log_statement`, `log_min_error_statement` und
   `log_min_duration_statement` abschalten, damit sie nicht ins Server-Log gelangen.

**Datenbank-URLs** beginnen mit `postgres://` oder `postgresql://`, enthalten ein Passwort und
als Parameter nur `host`, `port`, `dbname`, `user` und `password`. Jeder andere Parameter (auch
`sslmode`, `hostaddr`, `options`, `application_name`) und eine URL ohne Passwort brechen den
Start von Gatehouse und Mason ab; im Log steht dann `refused=Url`, nie die URL. TLS wird nur
über die CA-Datei eingeschaltet, nie über die URL.

**Keine `PG*`-Umgebungsvariablen.** Die Datenbankbibliothek liest beim Start `PGHOST`,
`PGHOSTADDR`, `PGPORT`, `PGUSER`, `PGPASSWORD`, `PGPASSFILE`, `PGDATABASE`, `PGSSLMODE`,
`PGSSLROOTCERT`, `PGSSLCERT`, `PGSSLKEY`, `PGAPPNAME` und `PGOPTIONS`; `PGHOSTADDR` würde
etwa eine lokale URL unbemerkt auf einen anderen Rechner umlenken. Ist eine davon gesetzt (auch
leer, z. B. durch einen Sidecar-Injector), starten Gatehouse und Mason nicht
(`refused=Environment`). Konfiguration kommt nur aus den Secret-Dateien.

## TLS zur Datenbank und Erneuerung der CA

- Gatehouse und Mason verbinden sich mit `verify-full` und vertrauen **nur** der CA aus
  `gatehouse.databaseCaSecret` (Schlüssel `ca.crt`; Standard: die CA, die CloudNativePG für den
  Cluster erzeugt). Die Images haben keinen System-Zertifikatsspeicher; ist doch einer sichtbar,
  verweigern beide TLS.
- Die CA wird **nur beim Start** gelesen. Eine neue CA wirkt erst nach einem Neustart der Pods:

  ```sh
  kubectl -n bastioncms rollout restart deployment/gatehouse
  ```

  `helm upgrade` allein startet die Pods dafür **nicht** neu: Die Prüfsumme im Deployment
  enthält den Namen des Secrets, nicht seinen Inhalt.
- CloudNativePG erneuert die selbst erzeugten Zertifikate selbsttätig (Laufzeiten und Fristen
  in der Dokumentation der eingesetzten Version prüfen). Wird dabei die CA ersetzt, scheitern
  neue Verbindungen der laufenden Pods an der Prüfung (fail closed, keine stille Annahme).
  Bestehende Verbindungen im Pool bleiben bis dahin bestehen, deshalb kann
  `/_health/status` noch eine Weile `pass` melden; `fail` für `database:responseTime` zeigt sich
  erst, wenn neue Verbindungen nötig werden (nach den Standardfristen der Bibliothek bis etwa
  30 Minuten). Darum die Pods **unmittelbar nach jeder Erneuerung der CA** neu starten und nicht
  auf das Monitoring warten; einen Reloader-Controller setzt das Chart bewusst nicht voraus.

## Health-Port und Monitoring

- Gatehouse beantwortet Seiten auf Port 8080 und die Health-Endpunkte nur auf Port 8081:
  `/_health/startup`, `/_health/live`, `/_health/ready` (für die Probes des Kubelets) und
  `/_health/status` (`application/health+json`, für Monitoring).
- `/_health/status` liefert feste Felder: `database:responseTime` (ms), `theme:loaded`,
  `connections:utilization` und `pages:utilization` (Prozent), `service:draining`. HTTP 503
  bei `fail`, sonst 200. Keine Version, keine Hostnamen, keine Inhalte.
- Die NetworkPolicy des Charts lässt **niemanden** an Port 8081; die Probes des Kubelets kommen
  vom Knoten. Wer `/_health/status` abfragen will, legt eine eigene, eng gefasste Policy an.
  NetworkPolicies addieren sich: Jede weitere Policy erweitert die Freigaben, deshalb nur
  diesen Port und nur den Monitoring-Pod freigeben:

  ```yaml
  apiVersion: networking.k8s.io/v1
  kind: NetworkPolicy
  metadata: { name: gatehouse-monitoring, namespace: bastioncms }
  spec:
    podSelector: { matchLabels: { app.kubernetes.io/name: gatehouse } }
    policyTypes: [Ingress]
    ingress:
      - from:
          - namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: monitoring } }
            podSelector: { matchLabels: { app.kubernetes.io/name: prometheus } }
        ports:
          - { protocol: TCP, port: 8081 }
  ```

- Auf CNIs mit Host-Firewall (z. B. Cilium) müssen die Probes vom Knoten an Port 8081
  erlaubt sein, sonst wird Gatehouse nie ready.

## Werte, die das Chart ablehnt

Werte, die eine Policy lockern würden, brechen das Rendern ab (I9; geprüft in
`deploy/test/helm-negative.sh`):

- `database.cluster.apiServer.cidr`, das keine einzelne Adresse ist (`/32` bzw. `/128`);
- leere `database.podLabels` (sonst wäre jeder Pod „die Datenbank“);
- `database.cluster.operatorNamespace` leer, gleich dem eigenen Namespace oder `kube-system`.

## Ressourcen

Bis zu den Snapshots liest jede Seitenanfrage aus der Datenbank. Im Lasttest (P0-17) war mit
1 CPU für PostgreSQL die Datenbank der Engpass (CFS-Drosselung, p99 um 80 ms); das Chart setzt
deshalb ein Limit von 4 CPUs für die Datenbank. Gatehouse selbst kommt mit 1 CPU je Pod aus.

## Valkey

Valkey ist standardmäßig aus (`valkey.enabled: false`); nach ADR 0015 hat es in der
Auslieferung keine Aufgabe mehr. Wird es eingeschaltet, bekommt es sein Passwort aus dem Secret
(`valkey.passwordSecret`, Schlüssel `password`) als Konfiguration über stdin, nie als Argument
in der Prozessliste. Das Passwort darf nur aus Buchstaben und Ziffern bestehen (z. B. 64
Hex-Zeichen); sonst startet Valkey nicht, weil ein Zeilenumbruch im Secret eine weitere
Konfigurationszeile wäre.
