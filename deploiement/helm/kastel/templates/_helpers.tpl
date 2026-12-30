{{/* SPDX-License-Identifier: AGPL-3.0-or-later */}}
{{- define "kastel.nom" -}}
{{- default .Release.Name .Values.nomComplet | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "kastel.etiquettes" -}}
app.kubernetes.io/name: kastel
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ (default .Chart.AppVersion .Values.image.tag) | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "kastel.selecteur" -}}
app.kubernetes.io/name: kastel
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "kastel.image" -}}
{{- if .Values.image.digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" .Values.image.digest) -}}
{{- fail "image.digest : sha256:<64 caractères hexadécimaux> attendu" -}}
{{- end -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ default .Chart.AppVersion .Values.image.tag }}
{{- end -}}
{{- end -}}
