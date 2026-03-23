"""
Test suite for opus-azure-iot-aks-devops-poc.
Tests: App Gateway WAF, Health Probes, Routing, Front Door, Intune Update Rings,
       Compliance Policies, Device Fleet monitoring.
"""
import pytest
from networking.app_gateway_config import (
    AppGatewayConfig, BackendPool, FrontDoorOrigin, FrontDoorRouteConfig,
    HealthProbe, RoutingRule, SkuTier, WafMode, WafPolicy, OriginProtocol,
)
from intune.device_management import (
    CompliancePolicy, CompliancePolicyRule, ComplianceState, DeviceFleetMonitor,
    DeviceOsType, DeviceRecord, UpdateRingConfig, UpdateRingStage,
)


# =========================================================
# WafPolicy
# =========================================================

class TestWafPolicy:

    def _policy(self, mode=WafMode.PREVENTION):
        return WafPolicy("test-waf", mode)

    def test_prevention_mode(self):
        p = self._policy(WafMode.PREVENTION)
        assert p.is_prevention_mode() is True

    def test_detection_mode(self):
        p = self._policy(WafMode.DETECTION)
        assert p.is_prevention_mode() is False

    def test_file_upload_limit_too_large(self):
        with pytest.raises(ValueError, match="750"):
            WafPolicy("p", WafMode.PREVENTION, file_upload_limit_mb=800)

    def test_request_body_size_too_large(self):
        with pytest.raises(ValueError, match="128"):
            WafPolicy("p", WafMode.PREVENTION, max_request_body_size_kb=200)

    def test_add_custom_rule_valid(self):
        p = self._policy()
        p.add_custom_rule({
            "name": "block-bad-ips",
            "priority": 1,
            "action": "Block",
            "match_conditions": [{"variable": "RemoteAddr", "operator": "IPMatch"}]
        })
        assert p.get_custom_rule_count() == 1

    def test_add_custom_rule_missing_field(self):
        p = self._policy()
        with pytest.raises(ValueError, match="missing fields"):
            p.add_custom_rule({"name": "r1", "priority": 1, "action": "Block"})

    def test_add_custom_rule_duplicate_priority(self):
        p = self._policy()
        rule = {"name": "r1", "priority": 5, "action": "Block", "match_conditions": []}
        p.add_custom_rule(rule)
        with pytest.raises(ValueError, match="Duplicate rule priority"):
            p.add_custom_rule({"name": "r2", "priority": 5, "action": "Allow", "match_conditions": []})

    def test_default_ruleset(self):
        p = self._policy()
        assert p.managed_ruleset == "OWASP"
        assert p.ruleset_version == "3.2"


class TestHealthProbe:

    def test_valid_probe(self):
        probe = HealthProbe("probe1", "/health", interval_seconds=30, timeout_seconds=10)
        assert probe.is_healthy_response(200) is True
        assert probe.is_healthy_response(301) is True
        assert probe.is_healthy_response(404) is False
        assert probe.is_healthy_response(500) is False

    def test_path_must_start_with_slash(self):
        with pytest.raises(ValueError, match="must start with '/'"):
            HealthProbe("p", "health")

    def test_timeout_must_be_less_than_interval(self):
        with pytest.raises(ValueError, match="timeout_seconds must be < interval_seconds"):
            HealthProbe("p", "/health", interval_seconds=10, timeout_seconds=10)

    def test_unhealthy_threshold_must_be_positive(self):
        with pytest.raises(ValueError, match="unhealthy_threshold must be >= 1"):
            HealthProbe("p", "/health", interval_seconds=30, timeout_seconds=10, unhealthy_threshold=0)


class TestRoutingRule:

    def test_path_matching(self):
        rule = RoutingRule("r1", "l1", "pool1", path_prefix="/api")
        assert rule.matches_path("/api/users") is True
        assert rule.matches_path("/static/img") is False

    def test_root_path_matches_all(self):
        rule = RoutingRule("r1", "l1", "pool1", path_prefix="/")
        assert rule.matches_path("/anything") is True

    def test_path_must_start_with_slash(self):
        with pytest.raises(ValueError, match="must start with '/'"):
            RoutingRule("r", "l", "p", path_prefix="api")


class TestAppGatewayConfig:

    def _make_gateway(self):
        waf = WafPolicy("waf", WafMode.PREVENTION)
        pool = BackendPool("pool1", fqdn_targets=["aks.cluster.local"])
        rule = RoutingRule("r1", "listener1", "pool1", path_prefix="/")
        gw = AppGatewayConfig("gw", SkuTier.WAF_V2, waf_policy=waf)
        gw.backend_pools.append(pool)
        gw.routing_rules.append(rule)
        return gw

    def test_waf_v2_requires_policy(self):
        with pytest.raises(ValueError, match="waf_policy"):
            AppGatewayConfig("gw", SkuTier.WAF_V2)

    def test_min_capacity_invalid(self):
        waf = WafPolicy("w", WafMode.PREVENTION)
        with pytest.raises(ValueError, match="min_capacity"):
            AppGatewayConfig("gw", SkuTier.WAF_V2, waf_policy=waf, min_capacity=0)

    def test_max_capacity_less_than_min_raises(self):
        waf = WafPolicy("w", WafMode.PREVENTION)
        with pytest.raises(ValueError, match="max_capacity"):
            AppGatewayConfig("gw", SkuTier.WAF_V2, waf_policy=waf, min_capacity=5, max_capacity=2)

    def test_resolve_backend_most_specific(self):
        gw = self._make_gateway()
        gw.add_routing_rule(RoutingRule("r2", "l1", "api-pool", path_prefix="/api"))
        gw.backend_pools.append(BackendPool("api-pool", fqdn_targets=["api.internal"]))
        assert gw.resolve_backend("/api/v1/users") == "api-pool"
        assert gw.resolve_backend("/static/img.png") == "pool1"

    def test_resolve_backend_no_match_returns_none(self):
        waf = WafPolicy("w", WafMode.PREVENTION)
        gw = AppGatewayConfig("gw", SkuTier.WAF_V2, waf_policy=waf)
        assert gw.resolve_backend("/api") is None

    def test_duplicate_routing_rule_name_raises(self):
        gw = self._make_gateway()
        with pytest.raises(ValueError, match="Duplicate routing rule name"):
            gw.add_routing_rule(RoutingRule("r1", "l1", "pool1"))

    def test_validate_valid_gateway(self):
        gw = self._make_gateway()
        assert gw.validate() == []

    def test_validate_missing_backend_pool(self):
        waf = WafPolicy("w", WafMode.PREVENTION)
        gw = AppGatewayConfig("gw", SkuTier.WAF_V2, waf_policy=waf)
        gw.routing_rules.append(RoutingRule("r1", "l1", "ghost-pool"))
        issues = gw.validate()
        assert any("ghost-pool" in i for i in issues)


class TestBackendPool:

    def test_valid_pool_with_fqdn(self):
        pool = BackendPool("p1", fqdn_targets=["backend.internal"])
        assert pool.total_targets() == 1

    def test_empty_pool_raises(self):
        with pytest.raises(ValueError, match="at least one"):
            BackendPool("p1")

    def test_add_target_invalid_hostname_raises(self):
        pool = BackendPool("p1", fqdn_targets=["backend.internal"])
        with pytest.raises(ValueError, match="no dot"):
            pool.add_target("localhost")


# =========================================================
# Azure Front Door
# =========================================================

class TestFrontDoorRouteConfig:

    def _make_origins(self):
        return [
            FrontDoorOrigin("primary", "primary.azurefd.net", priority=1, weight=50),
            FrontDoorOrigin("secondary", "secondary.azurefd.net", priority=2, weight=50),
        ]

    def test_primary_origin_is_lowest_priority_number(self):
        route = FrontDoorRouteConfig("r1", ["app.example.com"], self._make_origins())
        assert route.get_primary_origin().name == "primary"

    def test_failover_origin(self):
        route = FrontDoorRouteConfig("r1", ["app.example.com"], self._make_origins())
        assert route.get_failover_origin().name == "secondary"

    def test_no_failover_single_origin(self):
        route = FrontDoorRouteConfig("r1", ["app.example.com"],
                                     [FrontDoorOrigin("o1", "origin.azurefd.net")])
        assert route.get_failover_origin() is None

    def test_total_origin_weight(self):
        route = FrontDoorRouteConfig("r1", ["app.example.com"], self._make_origins())
        assert route.total_origin_weight() == 100

    def test_no_domains_raises(self):
        with pytest.raises(ValueError, match="at least one domain"):
            FrontDoorRouteConfig("r1", [], self._make_origins())

    def test_no_origins_raises(self):
        with pytest.raises(ValueError, match="at least one origin"):
            FrontDoorRouteConfig("r1", ["app.example.com"], [])

    def test_origin_priority_out_of_range(self):
        with pytest.raises(ValueError, match="priority must be between 1 and 5"):
            FrontDoorOrigin("o1", "origin.net", priority=6)

    def test_origin_weight_out_of_range(self):
        with pytest.raises(ValueError, match="weight must be between"):
            FrontDoorOrigin("o1", "origin.net", weight=0)


# =========================================================
# UpdateRingConfig
# =========================================================

class TestUpdateRingConfig:

    def _pilot_ring(self):
        return UpdateRingConfig("pilot-ring", UpdateRingStage.PILOT,
                                deferral_days_feature=7, deferral_days_quality=0)

    def test_pilot_ring_is_pilot(self):
        assert self._pilot_ring().is_pilot_ring() is True

    def test_broad_ring_is_not_pilot(self):
        r = UpdateRingConfig("broad", UpdateRingStage.BROAD, deferral_days_feature=30)
        assert r.is_pilot_ring() is False

    def test_total_feature_delay(self):
        r = UpdateRingConfig("r", UpdateRingStage.SEMI_ANNUAL,
                             deferral_days_feature=14, deadline_days_feature=7)
        assert r.get_total_feature_delay_days() == 21

    def test_maintenance_window_hours(self):
        r = UpdateRingConfig("r", UpdateRingStage.PILOT,
                             active_hours_start=8, active_hours_end=20)
        assert r.get_maintenance_window_hours() == 12

    def test_feature_deferral_exceeds_365_raises(self):
        with pytest.raises(ValueError, match="365"):
            UpdateRingConfig("r", UpdateRingStage.BROAD, deferral_days_feature=400)

    def test_quality_deferral_exceeds_30_raises(self):
        with pytest.raises(ValueError, match="30"):
            UpdateRingConfig("r", UpdateRingStage.BROAD, deferral_days_quality=31)

    def test_active_hours_start_after_end_raises(self):
        with pytest.raises(ValueError, match="before active_hours_end"):
            UpdateRingConfig("r", UpdateRingStage.PILOT,
                             active_hours_start=22, active_hours_end=8)

    def test_invalid_active_hours_raises(self):
        with pytest.raises(ValueError, match="0-23"):
            UpdateRingConfig("r", UpdateRingStage.PILOT, active_hours_start=25)


# =========================================================
# CompliancePolicy
# =========================================================

class TestCompliancePolicy:

    def _make_policy(self):
        policy = CompliancePolicy("win11-iot-policy", DeviceOsType.WINDOWS_IOT)
        policy.add_rule(CompliancePolicyRule("bitlocker", "BitLockerEnabled", "true", "block"))
        policy.add_rule(CompliancePolicyRule("defender", "DefenderRealtime", "true", "block"))
        policy.add_rule(CompliancePolicyRule("firewall", "FirewallEnabled", "true", "warn"))
        return policy

    def test_compliant_device(self):
        policy = self._make_policy()
        state = policy.evaluate_device({
            "BitLockerEnabled": "true",
            "DefenderRealtime": "true",
            "FirewallEnabled": "true",
        })
        assert state == ComplianceState.COMPLIANT

    def test_non_compliant_missing_bitlocker(self):
        policy = self._make_policy()
        state = policy.evaluate_device({
            "BitLockerEnabled": "false",
            "DefenderRealtime": "true",
            "FirewallEnabled": "true",
        })
        assert state == ComplianceState.NON_COMPLIANT

    def test_duplicate_rule_name_raises(self):
        policy = self._make_policy()
        with pytest.raises(ValueError, match="Duplicate rule name"):
            policy.add_rule(CompliancePolicyRule("bitlocker", "BitLockerEnabled", "true"))

    def test_get_blocking_rules_excludes_warn(self):
        policy = self._make_policy()
        blocking = policy.get_blocking_rules()
        assert len(blocking) == 2
        rule_names = {r.rule_name for r in blocking}
        assert "firewall" not in rule_names

    def test_invalid_remediation_action_raises(self):
        with pytest.raises(ValueError, match="remediation_action must be"):
            CompliancePolicyRule("r", "setting", "val", remediation_action="delete")

    def test_rule_evaluate_true(self):
        rule = CompliancePolicyRule("r", "S", "true")
        assert rule.evaluate("true") is True
        assert rule.evaluate("false") is False


# =========================================================
# DeviceFleetMonitor
# =========================================================

class TestDeviceFleetMonitor:

    def _make_monitor(self):
        policy = CompliancePolicy("policy", DeviceOsType.WINDOWS_IOT)
        policy.add_rule(CompliancePolicyRule("bitlocker", "BitLockerEnabled", "true"))
        rings = [
            UpdateRingConfig("pilot", UpdateRingStage.PILOT),
            UpdateRingConfig("broad", UpdateRingStage.BROAD, deferral_days_feature=30),
        ]
        return DeviceFleetMonitor(policy, rings)

    def _make_device(self, device_id, ring=UpdateRingStage.PILOT, sync_hours=10):
        return DeviceRecord(device_id, f"device-{device_id}", DeviceOsType.WINDOWS_IOT,
                            ring, last_sync_hours_ago=sync_hours)

    def test_enroll_device(self):
        monitor = self._make_monitor()
        monitor.enroll(self._make_device("d1"))
        assert monitor.device_count == 1

    def test_duplicate_enroll_raises(self):
        monitor = self._make_monitor()
        monitor.enroll(self._make_device("d1"))
        with pytest.raises(ValueError, match="already enrolled"):
            monitor.enroll(self._make_device("d1"))

    def test_assess_compliance_compliant(self):
        monitor = self._make_monitor()
        monitor.enroll(self._make_device("d1"))
        state = monitor.assess_compliance("d1", {"BitLockerEnabled": "true"})
        assert state == ComplianceState.COMPLIANT

    def test_assess_compliance_non_compliant(self):
        monitor = self._make_monitor()
        monitor.enroll(self._make_device("d2"))
        state = monitor.assess_compliance("d2", {"BitLockerEnabled": "false"})
        assert state == ComplianceState.NON_COMPLIANT

    def test_fleet_compliance_summary(self):
        monitor = self._make_monitor()
        for i in range(3):
            monitor.enroll(self._make_device(f"d{i}"))
        monitor.assess_compliance("d0", {"BitLockerEnabled": "true"})
        monitor.assess_compliance("d1", {"BitLockerEnabled": "true"})
        monitor.assess_compliance("d2", {"BitLockerEnabled": "false"})
        summary = monitor.get_fleet_compliance_summary()
        assert summary["compliant"] == 2
        assert summary["non_compliant"] == 1
        assert summary["compliance_pct"] == pytest.approx(66.7, abs=0.1)

    def test_get_stale_devices(self):
        monitor = self._make_monitor()
        monitor.enroll(self._make_device("fresh", sync_hours=12))
        monitor.enroll(self._make_device("stale", sync_hours=72))
        stale = monitor.get_stale_devices(threshold_hours=48)
        assert len(stale) == 1
        assert stale[0].device_id == "stale"

    def test_get_devices_by_ring(self):
        monitor = self._make_monitor()
        monitor.enroll(self._make_device("d1", UpdateRingStage.PILOT))
        monitor.enroll(self._make_device("d2", UpdateRingStage.BROAD))
        monitor.enroll(self._make_device("d3", UpdateRingStage.PILOT))
        pilot_devices = monitor.get_devices_by_ring(UpdateRingStage.PILOT)
        assert len(pilot_devices) == 2

    def test_devices_needing_remediation(self):
        monitor = self._make_monitor()
        monitor.enroll(self._make_device("d1"))
        monitor.assess_compliance("d1", {"BitLockerEnabled": "false"})
        remediation_list = monitor.devices_needing_remediation()
        assert len(remediation_list) == 1

    def test_get_ring_config(self):
        monitor = self._make_monitor()
        ring_cfg = monitor.get_ring_config(UpdateRingStage.BROAD)
        assert ring_cfg is not None
        assert ring_cfg.deferral_days_feature == 30

    def test_device_stale_when_no_sync(self):
        device = DeviceRecord("x", "x", DeviceOsType.WINDOWS_IOT, UpdateRingStage.PILOT, last_sync_hours_ago=None)
        assert device.is_stale() is True

    def test_empty_fleet_summary(self):
        monitor = self._make_monitor()
        summary = monitor.get_fleet_compliance_summary()
        assert summary["total"] == 0
        assert summary["compliance_pct"] == 0.0
