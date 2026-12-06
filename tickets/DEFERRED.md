# Deferred tools

Not rejected — each of these needs a decision this session can't make unilaterally
(new standalone infrastructure to deploy and operate, or confirmation this platform
runs on Kubernetes), or is redundant with an active ticket in a way that doesn't earn
a second implementation right away. Say the word on any of these and it becomes a
ticket.

## Redundant with an active ticket (same coverage, already represented)

- **OSV-Scanner** (Apache-2.0) — third independent SCA option alongside 0001/0002;
  genuinely valuable for needing no API key/rate limit, worth adding if scan volume
  on 0001/0002 ever hits a rate limit.
- **Betterleaks** (MIT) — Gitleaks' actively-developed successor; pure-Go and
  embeddable, a good second secrets scanner alongside 0003's TruffleHog if false
  negatives turn out to matter more than false positives.
- **Kingfisher** (Apache-2.0, MongoDB) — younger/smaller secrets scanner, also
  live-validates; redundant with 0003 for now.
- **detect-secrets** (Apache-2.0, Yelp) — no tagged release in 2.5 years despite
  ongoing commits; the baseline-diffing model is a genuinely different shape
  (guards new changes against a triaged baseline) but weigh that against its slower
  release cadence before picking it over 0003.
- **KICS** (Apache-2.0) — Go-native IaC scanner, toolchain-compatible with this
  repo's own go.mod; a cleaner "import as a library" alternative to 0004's Checkov
  if the Python runtime cost there turns out to be unwelcome.
- **Dockerfile/image CVE scanning via Grype** — already covered by ticket 0002;
  don't build a separate container-image-specific ticket for it.

## Needs a new standalone service deployed and operated — a bigger decision than "add a library"

- **OWASP Dependency-Track** (Apache-2.0) — Java platform + its own DB; distinct
  value is re-checking previously-uploaded SBOMs on its own schedule (new CVEs on
  old deps become new tickets without re-scanning). Worth it once 0001/0002 are
  proven out and continuous re-checking is actually wanted.
- **OWASP Dependency-Check** (Apache-2.0) — JVM + large NVD cache; mainly adds
  value for Java/.NET-heavy targets, which 0001/0002 already cover reasonably for
  everything else.
- **Greenbone Community Edition / OpenVAS** (AGPL-3.0 / GPL-2.0) — the heaviest
  infra of anything researched (needs a synced NVT feed), but the only pick that
  reaches network/OS/service-level CVEs rather than just the web-app layer. Real
  coverage Fixpoint's own engine doesn't have — reconsider if network-layer findings
  become a priority.
- **OWASP ZAP** (Apache-2.0) — needs a running Docker service with its API daemon
  exposed. More thorough spidering/active-scan than 0006's Nuclei for web-app DAST
  specifically, at the cost of standing up and operating the service.
- **DefectDojo** (BSD-3-Clause) — a whole separate vulnerability-management
  platform (Product → Engagement → Test → Finding); closest existing open-source
  analog to this project's own finding → ticket pipeline. More useful as a design
  reference for hardening `db/tickets.go`'s dedup logic than as a running
  dependency right now.
- **DFIR-IRIS** (LGPL-3.0) — self-hosted case-management; same "design reference,
  not running dependency" reasoning as DefectDojo, and a slower release cadence.
- **Shuffle** (AGPL-3.0) — self-hosted SOAR/workflow builder. The project's own
  not-yet-built "rescan until 0 vulnerabilities" orchestrator loop is exactly the
  shape of workflow Shuffle runs — worth prototyping as a Shuffle playbook once
  that loop is unblocked by an LLM key, rather than building it now.

## Kubernetes-specific — unconfirmed this platform deploys to Kubernetes

- **Argo CD** (Apache-2.0) — GitOps auto-deploy once a human merges a fix PR.
- **Flux CD** (Apache-2.0) — same job as Argo CD, pick one or the other, not both.
- **Argo Rollouts** (Apache-2.0) — progressive delivery + metric-based auto-rollback.
  Ships an actual Datadog `metricproviders/datadog` reference implementation worth
  reading even without adopting the whole controller, if real Datadog access is
  ever provided.
- **Kubescape** (Apache-2.0) — Kubernetes manifest/live-cluster security scanning,
  MITRE ATT&CK-mapped findings.

If this platform does deploy to Kubernetes, say so and the relevant ones above move
to active tickets.

## Redundant with ticket 0010 (same `MonitoringProvider` slot)

Only one implementation is needed for `deploymon.MonitoringProvider` to stop being a
mock; these are alternatives to 0010, not additions to it. Each needs its own
standalone service except where noted.

- **Uptime Kuma** (MIT) — simplest alternative to Gatus; standalone service though,
  where Gatus is vendorable in-process.
- **Netdata** (GPL-3.0 agent / separate dashboard license) — per-host/process
  metrics with built-in alarm rules, catches crash-loops directly; best fit when
  `target.Environment` maps to one host/VM Fixpoint already has the address of.
- **Prometheus + Alertmanager** (Apache-2.0) — the standard choice if this
  organization already runs Prometheus; PromQL-based error-rate/latency queries
  need the target app to actually export metrics, which it may not yet.
- **Grafana Unified Alerting** (AGPL-3.0 core) — reuses alert rules ops already
  maintain instead of hardcoding thresholds in Fixpoint; needs Prometheus/Loki (or
  similar) underneath it regardless.
- **SigNoz** (MIT core, `ee/` tree proprietary) — closest full open-source Datadog
  equivalent (metrics+traces+logs correlated); highest payoff if/when the deployed
  target is already OpenTelemetry-instrumented, also the heaviest to stand up
  (ClickHouse-backed).
