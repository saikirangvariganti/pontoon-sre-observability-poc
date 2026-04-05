"""
tests/test_sre_framework.py
----------------------------
pytest test suite for the Pontoon SRE Observability Framework.
Covers: SLI calculation, error budget computation, burn-rate thresholds,
runbook generation, CUJ definitions, and toil metrics.
"""

import datetime
import json
import math
import sys
import os
import pytest

# Make sure the POC root is on the path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from runbook_generator import (
    CUJ_DEFINITIONS,
    INCIDENT_TYPES,
    AlertMetadata,
    RCATemplate,
    classify_incident_type,
    classify_severity,
    compute_error_budget_remaining,
    compute_sli_success_rate,
    compute_error_budget_consumed,
    validate_burn_rate_threshold,
    generate_timeline,
    generate_runbook,
    render_runbook_text,
    toil_metrics,
)


# ============================================================
# Section 1: CUJ Definitions Validation (10 tests)
# ============================================================

class TestCUJDefinitions:
    def test_all_five_cujs_present(self):
        expected = {
            "payment_initiation", "payment_settlement",
            "account_query", "authentication", "notification"
        }
        assert set(CUJ_DEFINITIONS.keys()) == expected

    def test_payment_initiation_slo_target(self):
        assert CUJ_DEFINITIONS["payment_initiation"]["slo_target"] == 0.999

    def test_payment_settlement_slo_target(self):
        assert CUJ_DEFINITIONS["payment_settlement"]["slo_target"] == 0.9995

    def test_account_query_slo_target(self):
        assert CUJ_DEFINITIONS["account_query"]["slo_target"] == 0.999

    def test_authentication_slo_target(self):
        assert CUJ_DEFINITIONS["authentication"]["slo_target"] == 0.9995

    def test_notification_slo_target(self):
        assert CUJ_DEFINITIONS["notification"]["slo_target"] == 0.995

    def test_payment_initiation_is_pci_scoped(self):
        assert CUJ_DEFINITIONS["payment_initiation"]["pci_scope"] is True

    def test_payment_settlement_is_pci_scoped(self):
        assert CUJ_DEFINITIONS["payment_settlement"]["pci_scope"] is True

    def test_authentication_is_pci_scoped(self):
        assert CUJ_DEFINITIONS["authentication"]["pci_scope"] is True

    def test_notification_is_not_pci_scoped(self):
        assert CUJ_DEFINITIONS["notification"]["pci_scope"] is False

    def test_all_cujs_have_escalation_path(self):
        for cuj, defn in CUJ_DEFINITIONS.items():
            assert "escalation_path" in defn, f"Missing escalation_path for {cuj}"
            assert len(defn["escalation_path"]) >= 2, f"Escalation path too short for {cuj}"

    def test_all_cujs_have_service_dependencies(self):
        for cuj, defn in CUJ_DEFINITIONS.items():
            assert "service_dependencies" in defn, f"Missing service_dependencies for {cuj}"
            assert len(defn["service_dependencies"]) >= 1


# ============================================================
# Section 2: SLI Calculation (12 tests)
# ============================================================

class TestSLICalculation:
    def test_perfect_availability(self):
        assert compute_sli_success_rate(1000, 1000) == 1.0

    def test_zero_errors(self):
        assert compute_sli_success_rate(999, 1000) == pytest.approx(0.999, abs=1e-9)

    def test_five_percent_error_rate(self):
        result = compute_sli_success_rate(950, 1000)
        assert result == pytest.approx(0.95, abs=1e-9)

    def test_high_volume_requests(self):
        result = compute_sli_success_rate(999_950, 1_000_000)
        assert result == pytest.approx(0.99995, abs=1e-9)

    def test_zero_requests_raises(self):
        with pytest.raises(ValueError, match="total_requests cannot be zero"):
            compute_sli_success_rate(0, 0)

    def test_more_good_than_total_returns_above_one(self):
        # Edge case: caller error — we don't guard this, just pass through
        result = compute_sli_success_rate(1100, 1000)
        assert result == pytest.approx(1.1, abs=1e-9)

    def test_single_request_success(self):
        assert compute_sli_success_rate(1, 1) == 1.0

    def test_single_request_failure(self):
        assert compute_sli_success_rate(0, 1) == 0.0

    def test_sli_below_slo_signals_budget_consumption(self):
        sli = compute_sli_success_rate(9990, 10000)  # 99.9% SLI
        slo = 0.999
        assert sli <= slo  # right at the boundary

    def test_sli_above_slo(self):
        sli = compute_sli_success_rate(9991, 10000)
        slo = 0.999
        assert sli > slo

    def test_payment_volume_realistic(self):
        # 1M payments/hour, 0.05% error rate
        sli = compute_sli_success_rate(999_500, 1_000_000)
        assert sli == pytest.approx(0.9995, abs=1e-9)

    def test_settlement_sli_matches_slo(self):
        # Exactly at the SLO boundary
        sli = compute_sli_success_rate(9995, 10000)
        assert sli == pytest.approx(0.9995, abs=1e-9)


# ============================================================
# Section 3: Error Budget Computation (12 tests)
# ============================================================

class TestErrorBudgetComputation:
    def test_no_errors_zero_budget_consumed(self):
        result = compute_error_budget_consumed(1.0, 0.999)
        assert result == 0.0

    def test_sli_at_slo_exactly_one_times_budget(self):
        result = compute_error_budget_consumed(0.999, 0.999)
        assert result == pytest.approx(1.0, abs=1e-6)

    def test_sli_above_slo_fraction_below_one(self):
        result = compute_error_budget_consumed(0.9995, 0.999)
        assert result < 1.0

    def test_sli_below_slo_fraction_above_one(self):
        result = compute_error_budget_consumed(0.998, 0.999)
        assert result > 1.0

    def test_zero_error_budget_fraction(self):
        # SLO = 1.0 is degenerate
        with pytest.raises(ValueError):
            compute_error_budget_consumed(0.999, 1.0)

    def test_payment_settlement_slo(self):
        result = compute_error_budget_consumed(0.9995, 0.9995)
        assert result == pytest.approx(1.0, abs=1e-6)

    def test_notification_slo_0995(self):
        result = compute_error_budget_consumed(0.995, 0.995)
        assert result == pytest.approx(1.0, abs=1e-6)

    def test_compute_remaining_payment_initiation_nominal(self):
        remaining = compute_error_budget_remaining("payment_initiation", burn_rate=1.0)
        # burn_rate=1 means budget exhausts exactly in 28 days → remaining ≈ 100%
        assert remaining == pytest.approx(100.0, abs=1.0)

    def test_compute_remaining_high_burn(self):
        remaining = compute_error_budget_remaining("payment_initiation", burn_rate=14.0)
        assert remaining < 10.0  # Should be very little left

    def test_compute_remaining_zero_burn(self):
        # Zero burn rate — infinite time to exhaustion → 100%
        remaining = compute_error_budget_remaining("payment_initiation", burn_rate=0.0)
        assert remaining == pytest.approx(100.0, abs=0.01)

    def test_compute_remaining_unknown_cuj_raises(self):
        with pytest.raises(ValueError, match="Unknown CUJ"):
            compute_error_budget_remaining("unknown_service", burn_rate=5.0)

    def test_budget_consumed_consistent_with_remaining(self):
        # If SLI equals SLO exactly, exactly 1x budget consumed
        sli = 0.999
        slo = 0.999
        consumed = compute_error_budget_consumed(sli, slo)
        assert consumed == pytest.approx(1.0, abs=1e-5)


# ============================================================
# Section 4: Burn Rate Threshold Validation (12 tests)
# ============================================================

class TestBurnRateThresholds:
    def test_1h_critical_threshold_exact(self):
        result = validate_burn_rate_threshold(14.0, "1h")
        assert result["exceeds_critical"] is True

    def test_1h_below_critical(self):
        result = validate_burn_rate_threshold(13.9, "1h")
        assert result["exceeds_critical"] is False

    def test_1h_warning_threshold(self):
        result = validate_burn_rate_threshold(3.0, "1h")
        assert result["exceeds_warning"] is True
        assert result["exceeds_critical"] is False

    def test_1h_below_warning(self):
        result = validate_burn_rate_threshold(2.9, "1h")
        assert result["exceeds_warning"] is False

    def test_5h_critical_threshold(self):
        result = validate_burn_rate_threshold(14.0, "5h")
        assert result["exceeds_critical"] is True

    def test_5h_warning_at_one(self):
        result = validate_burn_rate_threshold(1.0, "5h")
        assert result["exceeds_warning"] is True

    def test_5h_below_warning(self):
        result = validate_burn_rate_threshold(0.9, "5h")
        assert result["exceeds_warning"] is False

    def test_30m_critical_threshold(self):
        result = validate_burn_rate_threshold(14.5, "30m")
        assert result["exceeds_critical"] is True

    def test_6h_threshold_five(self):
        result = validate_burn_rate_threshold(5.0, "6h")
        assert result["exceeds_critical"] is True

    def test_invalid_window_raises(self):
        with pytest.raises(ValueError, match="Unknown window"):
            validate_burn_rate_threshold(5.0, "2h")

    def test_result_contains_burn_rate(self):
        result = validate_burn_rate_threshold(7.5, "1h")
        assert result["burn_rate"] == 7.5

    def test_result_contains_window(self):
        result = validate_burn_rate_threshold(7.5, "1h")
        assert result["window"] == "1h"


# ============================================================
# Section 5: Incident Type Classification (6 tests)
# ============================================================

class TestIncidentClassification:
    def test_burn_rate_alert_classifies_as_error_rate(self):
        assert classify_incident_type("PaymentInitiationBurnRateCritical") == "error_rate"

    def test_latency_alert_classifies_as_latency(self):
        assert classify_incident_type("PaymentInitiationLatencyHigh") == "latency"

    def test_slow_in_name_classifies_as_latency(self):
        assert classify_incident_type("AccountQuerySlow") == "latency"

    def test_availability_in_name(self):
        assert classify_incident_type("ServiceAvailabilityDegraded") == "availability"

    def test_down_in_name(self):
        assert classify_incident_type("PaymentGatewayDown") == "availability"

    def test_unknown_defaults_to_error_rate(self):
        assert classify_incident_type("SomeMysteryAlert") == "error_rate"


# ============================================================
# Section 6: Severity Classification (5 tests)
# ============================================================

class TestSeverityClassification:
    def test_critical_severity_string(self):
        result = classify_severity("critical", burn_rate=None)
        assert "SEV-1" in result

    def test_warning_severity_string(self):
        result = classify_severity("warning", burn_rate=None)
        assert "SEV-2" in result

    def test_high_burn_rate_triggers_critical(self):
        result = classify_severity("warning", burn_rate=20.0)
        assert "SEV-1" in result

    def test_moderate_burn_rate_warning(self):
        result = classify_severity("warning", burn_rate=4.0)
        assert "SEV-2" in result

    def test_low_burn_rate_medium(self):
        result = classify_severity("info", burn_rate=1.5)
        assert "SEV-3" in result


# ============================================================
# Section 7: Runbook Template Generation (12 tests)
# ============================================================

class TestRunbookGeneration:
    def _make_alert(self, cuj="payment_initiation", severity="critical",
                    alert_name="PaymentInitiationBurnRateCritical", burn_rate=14.0):
        return AlertMetadata(
            alert_name=alert_name,
            severity=severity,
            cuj=cuj,
            burn_rate=burn_rate,
        )

    def test_runbook_has_incident_id(self):
        alert = self._make_alert()
        rb = generate_runbook(alert)
        assert rb.incident_id.startswith("INC-")

    def test_runbook_incident_id_contains_cuj_prefix(self):
        alert = self._make_alert(cuj="payment_initiation")
        rb = generate_runbook(alert)
        assert "PAYM" in rb.incident_id

    def test_runbook_has_responders(self):
        alert = self._make_alert()
        rb = generate_runbook(alert)
        assert len(rb.responders) >= 2

    def test_pci_scoped_runbook_has_compliance_action(self):
        alert = self._make_alert(cuj="payment_initiation")
        rb = generate_runbook(alert)
        owners = [item["owner"] for item in rb.action_items]
        assert "compliance" in owners

    def test_non_pci_runbook_no_compliance_action(self):
        alert = self._make_alert(cuj="notification", severity="warning",
                                  alert_name="NotificationBurnRateWarning", burn_rate=3.0)
        rb = generate_runbook(alert)
        owners = [item["owner"] for item in rb.action_items]
        assert "compliance" not in owners

    def test_runbook_investigation_steps_nonempty(self):
        alert = self._make_alert()
        rb = generate_runbook(alert)
        assert len(rb.investigation_steps) > 0

    def test_runbook_mitigation_steps_nonempty(self):
        alert = self._make_alert()
        rb = generate_runbook(alert)
        assert len(rb.mitigation_steps) > 0

    def test_runbook_timeline_has_six_entries(self):
        alert = self._make_alert()
        rb = generate_runbook(alert)
        assert len(rb.timeline) == 6

    def test_runbook_toil_opportunities_nonempty(self):
        alert = self._make_alert()
        rb = generate_runbook(alert)
        assert len(rb.toil_opportunities) >= 3

    def test_runbook_pci_scope_matches_cuj_definition(self):
        for cuj in CUJ_DEFINITIONS:
            alert = self._make_alert(cuj=cuj)
            rb = generate_runbook(alert)
            assert rb.pci_scope == CUJ_DEFINITIONS[cuj]["pci_scope"]

    def test_unknown_cuj_raises(self):
        alert = AlertMetadata(
            alert_name="UnknownAlert", severity="warning", cuj="unknown_service"
        )
        with pytest.raises(ValueError, match="Unknown CUJ"):
            generate_runbook(alert)

    def test_runbook_text_render_contains_incident_id(self):
        alert = self._make_alert()
        rb = generate_runbook(alert)
        text = render_runbook_text(rb)
        assert rb.incident_id in text

    def test_runbook_text_render_contains_cuj(self):
        alert = self._make_alert(cuj="payment_settlement",
                                  alert_name="PaymentSettlementBurnRateCritical")
        rb = generate_runbook(alert)
        text = render_runbook_text(rb)
        assert "payment_settlement" in text

    def test_all_cujs_generate_runbook_without_error(self):
        for cuj in CUJ_DEFINITIONS:
            alert = AlertMetadata(
                alert_name=f"Test{cuj}Alert",
                severity="critical",
                cuj=cuj,
                burn_rate=14.0,
            )
            rb = generate_runbook(alert)
            assert rb.incident_id is not None


# ============================================================
# Section 8: Timeline Generation (5 tests)
# ============================================================

class TestTimelineGeneration:
    def test_timeline_length(self):
        timeline = generate_timeline("2026-04-05T10:00:00Z", "critical")
        assert len(timeline) == 6

    def test_first_entry_is_alert_fired(self):
        timeline = generate_timeline("2026-04-05T10:00:00Z", "critical")
        assert "Alert fired" in timeline[0]["event"]

    def test_critical_ack_sla_two_minutes(self):
        timeline = generate_timeline("2026-04-05T10:00:00Z", "critical")
        ack_time = datetime.datetime.fromisoformat(timeline[1]["time"].rstrip("Z"))
        fired_time = datetime.datetime.fromisoformat("2026-04-05T10:00:00")
        delta = (ack_time - fired_time).total_seconds() / 60
        assert delta == pytest.approx(2.0, abs=0.1)

    def test_warning_ack_sla_fifteen_minutes(self):
        timeline = generate_timeline("2026-04-05T10:00:00Z", "warning")
        ack_time = datetime.datetime.fromisoformat(timeline[1]["time"].rstrip("Z"))
        fired_time = datetime.datetime.fromisoformat("2026-04-05T10:00:00")
        delta = (ack_time - fired_time).total_seconds() / 60
        assert delta == pytest.approx(15.0, abs=0.1)

    def test_empty_time_entries_for_future_steps(self):
        timeline = generate_timeline("2026-04-05T10:00:00Z", "critical")
        # Last entries should have empty time (to be filled)
        empty_times = [e for e in timeline if e["time"] == ""]
        assert len(empty_times) >= 2


# ============================================================
# Section 9: Toil Metrics (6 tests)
# ============================================================

class TestToilMetrics:
    def test_returns_dict(self):
        result = toil_metrics()
        assert isinstance(result, dict)

    def test_automation_coverage_pct_present(self):
        result = toil_metrics()
        assert "automation_coverage_pct" in result

    def test_automation_coverage_above_70_pct(self):
        result = toil_metrics()
        assert result["automation_coverage_pct"] >= 70.0

    def test_overall_toil_reduction_present(self):
        result = toil_metrics()
        assert "overall_toil_reduction_pct" in result

    def test_five_cuj_count(self):
        result = toil_metrics()
        assert result["cuj_count"] == 5

    def test_five_slo_dashboards(self):
        result = toil_metrics()
        assert result["slo_dashboards"] == 5

    def test_toil_categories_nonempty(self):
        result = toil_metrics()
        assert len(result["toil_categories"]) >= 3

    def test_all_categories_have_reduction_pct(self):
        result = toil_metrics()
        for cat, data in result["toil_categories"].items():
            assert "reduction_pct" in data, f"Missing reduction_pct in {cat}"
            assert data["reduction_pct"] >= 0


# ============================================================
# Section 10: Incident Type Registry (4 tests)
# ============================================================

class TestIncidentTypeRegistry:
    def test_three_incident_types_present(self):
        assert set(INCIDENT_TYPES.keys()) == {"error_rate", "latency", "availability"}

    def test_each_type_has_initial_checks(self):
        for itype, data in INCIDENT_TYPES.items():
            assert "initial_checks" in data, f"Missing initial_checks for {itype}"
            assert len(data["initial_checks"]) >= 3

    def test_each_type_has_mitigation_options(self):
        for itype, data in INCIDENT_TYPES.items():
            assert "mitigation_options" in data, f"Missing mitigation_options for {itype}"
            assert len(data["mitigation_options"]) >= 2

    def test_each_type_has_description(self):
        for itype, data in INCIDENT_TYPES.items():
            assert "description" in data, f"Missing description for {itype}"
            assert len(data["description"]) > 10
