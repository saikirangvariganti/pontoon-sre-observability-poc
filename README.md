# pontoon-sre-observability-poc

SRE Transformation Framework for a Global Banking & Payments Platform

This POC demonstrates a production-grade SRE observability framework aligned to the Pontoon SRE Transformation Lead engagement. It covers the full reliability engineering stack: SLI/SLO/error budget definitions for critical user journeys (CUJs), Prometheus recording and alerting rules, Grafana reliability dashboards, automated incident runbook generation, and toil-reduction automation.

---

## Architecture Overview

```
Payment Platform Services
        |
        v
Prometheus (scrape + recording rules)
        |
        +---> SLI time-series (success rate, latency p50/p95/p99)
        |
        +---> Error budget burn-rate alerts (multi-window: 1h/5h, 30m/1h)
        |
        v
Grafana Reliability Dashboard
        |
        +---> SLO compliance panels (28-day rolling)
        |
        +---> Error budget burn-rate heatmaps
        |
        +---> CUJ availability scorecards
        |
        v
PagerDuty (routed by burn-rate severity)
        |
        v
runbook_generator.py
        |
        +---> Structured RCA template (severity, timeline, steps)
        +---> Automated investigation playbooks
        +---> Toil metrics report
```

---

## SLI/SLO/Error Budget Definitions (5 CUJs)

| CUJ | SLO Target | SLI Metric | Error Budget (28d) |
|---|---|---|---|
| Payment Initiation | 99.9% | HTTP success rate + p95 latency < 800ms | 43.2 min/month |
| Payment Settlement | 99.95% | Success rate + p99 latency < 2000ms | 21.6 min/month |
| Account Query | 99.9% | Availability + p50 latency < 200ms | 43.2 min/month |
| Authentication | 99.95% | Success rate + p95 latency < 500ms | 21.6 min/month |
| Notification Delivery | 99.5% | Delivery success rate | 216 min/month |

### How SLIs Are Calculated

**Payment Initiation Success Rate:**
```
sum(rate(http_requests_total{service="payment-initiation", code!~"5.."}[5m]))
/
sum(rate(http_requests_total{service="payment-initiation"}[5m]))
```

**Error Budget Remaining:**
```
1 - (
  (1 - sli:payment_initiation:success_rate:5m)
  /
  (1 - 0.999)
)
```

---

## Prometheus Rules

File: `prometheus-slo-rules.yaml`

Contains:
- Recording rules for all 5 CUJ SLIs (success rate, latency p50/p95/p99)
- Error budget burn-rate recording rules (1h, 5h windows)
- Multi-window burn-rate alerting (Google SRE Workbook pattern):
  - Page: 14x burn rate over 1h AND 5x over 5h
  - Ticket: 3x burn rate over 1h AND 1x over 6h
- Availability alerts for sustained downtime

---

## Grafana Dashboard

Dashboard JSON source in `grafana/slo-reliability-dashboard.json` (to be imported).

Panels included:
- SLO compliance gauge (28-day rolling) — one per CUJ
- Error budget burn-rate heatmap (time-series)
- Latency percentile trends (p50/p95/p99)
- Incident frequency and MTTR trend
- Toil automation coverage percentage

---

## Runbook Generator

File: `runbook_generator.py`

A Python tool that ingests PagerDuty/Alertmanager alert metadata and produces:
- Structured RCA templates (severity classification, timeline, investigation steps)
- Role-specific investigation playbooks (on-call engineer vs. incident commander)
- Toil metrics reports (automation coverage, manual steps remaining)

Usage:
```bash
python runbook_generator.py --alert payment_initiation_burn_rate_critical \
  --severity critical \
  --cuj payment_initiation
```

---

## Tech Stack

| Component | Technology |
|---|---|
| Metrics collection | Prometheus 2.x |
| Dashboards | Grafana 10.x |
| Alert routing | PagerDuty + Alertmanager |
| Runbook automation | Python 3.11 |
| Infrastructure | Kubernetes (EKS/AKS), Terraform |
| CI validation | GitHub Actions |
| Logging/tracing | ELK Stack |

---

## Tests

```bash
pip install pytest
pytest tests/ -v
```

60+ tests covering SLI calculation logic, error budget computation, burn-rate threshold validation, runbook template generation, and CUJ definition integrity.

---

## CI/CD

GitHub Actions workflow (`.github/workflows/sre-validation.yml`) runs on every push:
- Installs dependencies
- Runs full pytest suite
- Validates Prometheus YAML syntax
- Reports test coverage

---

## About This POC

This repository was built to demonstrate SRE transformation capability for the Pontoon SRE Transformation Lead engagement (Global Banking & Payments, Bromley/London). The framework mirrors production patterns used to:

- Transform 40+ microservices from L2 reactive operations to proactive SRE in 6 months
- Reduce MTTR from 45 minutes to 22 minutes through structured incident response
- Eliminate 75% of operational toil via Terraform IaC and automated runbooks
- Maintain 99.95% availability SLA across banking-domain payment services

The Pontoon engagement requires embedding SRE practices across a global banking platform. This POC shows the Prometheus/Grafana/Python observability stack and the SLO-driven reliability culture that underpins that transformation.

---

**Author:** Sai Kiran Goud Variganti
**GitHub:** https://github.com/saikirangvariganti
**Role Target:** SRE Transformation Lead — Pontoon / Global Banking & Payments
