{{- define "bastioncms.labels" -}}
app.kubernetes.io/part-of: bastioncms
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "bastioncms.gatehouseImage" -}}
{{- if .Values.gatehouse.image.digest -}}
{{ .Values.gatehouse.image.repository }}@{{ .Values.gatehouse.image.digest }}
{{- else -}}
{{ .Values.gatehouse.image.repository }}:{{ .Values.gatehouse.image.tag }}
{{- end -}}
{{- end -}}

{{/* Pod-Security "restricted", fest (nicht ueber values aenderbar). */}}
{{- define "bastioncms.podSecurity" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
fsGroup: 65532
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "bastioncms.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
privileged: false
capabilities:
  drop: [ALL]
{{- end -}}
