"""
Microsoft Intune device management models for Windows 11 IoT Enterprise fleets.
Simulates update rings, compliance policies, conditional access, and remote monitoring.
"""
from dataclasses import dataclass, field
from typing import Optional
from enum import Enum


class UpdateRingStage(str, Enum):
    PILOT = "pilot"
    SEMI_ANNUAL = "semi_annual"
    BROAD = "broad"


class ComplianceState(str, Enum):
    COMPLIANT = "Compliant"
    NON_COMPLIANT = "NonCompliant"
    UNKNOWN = "Unknown"
    GRACE_PERIOD = "InGracePeriod"


class DeviceOsType(str, Enum):
    WINDOWS_IOT = "Windows11IoTEnterprise"
    WINDOWS_11 = "Windows11"
    WINDOWS_10 = "Windows10"


@dataclass
class UpdateRingConfig:
    name: str
    stage: UpdateRingStage
    deferral_days_feature: int = 0
    deferral_days_quality: int = 0
    active_hours_start: int = 8
    active_hours_end: int = 18
    auto_restart_required: bool = True
    deadline_days_feature: int = 14
    deadline_days_quality: int = 7

    def __post_init__(self):
        if self.deferral_days_feature > 365:
            raise ValueError("Feature update deferral cannot exceed 365 days")
        if self.deferral_days_quality > 30:
            raise ValueError("Quality update deferral cannot exceed 30 days")
        if not (0 <= self.active_hours_start <= 23):
            raise ValueError("active_hours_start must be 0-23")
        if not (0 <= self.active_hours_end <= 23):
            raise ValueError("active_hours_end must be 0-23")
        if self.active_hours_start >= self.active_hours_end:
            raise ValueError("active_hours_start must be before active_hours_end")
        if self.deadline_days_feature < 1:
            raise ValueError("deadline_days_feature must be >= 1")

    def get_total_feature_delay_days(self) -> int:
        """Total days before a feature update is applied = deferral + deadline."""
        return self.deferral_days_feature + self.deadline_days_feature

    def is_pilot_ring(self) -> bool:
        return self.stage == UpdateRingStage.PILOT

    def get_maintenance_window_hours(self) -> int:
        return self.active_hours_end - self.active_hours_start


@dataclass
class CompliancePolicyRule:
    rule_name: str
    setting: str
    required_value: str
    remediation_action: str = "block"  # "block", "warn", "retire"
    grace_period_hours: int = 24

    def __post_init__(self):
        valid_actions = {"block", "warn", "retire"}
        if self.remediation_action not in valid_actions:
            raise ValueError(f"remediation_action must be one of {valid_actions}")
        if self.grace_period_hours < 0:
            raise ValueError("grace_period_hours cannot be negative")

    def evaluate(self, device_value: str) -> bool:
        """Return True if the device satisfies this compliance rule."""
        return device_value == self.required_value


@dataclass
class CompliancePolicy:
    policy_name: str
    os_type: DeviceOsType
    rules: list[CompliancePolicyRule] = field(default_factory=list)
    required_os_minimum_version: Optional[str] = None

    def add_rule(self, rule: CompliancePolicyRule) -> None:
        names = {r.rule_name for r in self.rules}
        if rule.rule_name in names:
            raise ValueError(f"Duplicate rule name: '{rule.rule_name}'")
        self.rules.append(rule)

    def evaluate_device(self, device_settings: dict) -> ComplianceState:
        """Evaluate a device's settings map against all rules."""
        for rule in self.rules:
            device_val = device_settings.get(rule.setting, "")
            if not rule.evaluate(device_val):
                return ComplianceState.NON_COMPLIANT
        return ComplianceState.COMPLIANT

    def get_blocking_rules(self) -> list[CompliancePolicyRule]:
        return [r for r in self.rules if r.remediation_action == "block"]


@dataclass
class DeviceRecord:
    device_id: str
    device_name: str
    os_type: DeviceOsType
    update_ring: UpdateRingStage
    compliance_state: ComplianceState = ComplianceState.UNKNOWN
    os_version: Optional[str] = None
    last_sync_hours_ago: Optional[int] = None
    enrolled: bool = True

    def is_stale(self, threshold_hours: int = 48) -> bool:
        """Return True if the device hasn't synced within the threshold."""
        if self.last_sync_hours_ago is None:
            return True
        return self.last_sync_hours_ago > threshold_hours

    def needs_remediation(self) -> bool:
        return self.compliance_state == ComplianceState.NON_COMPLIANT and self.enrolled


class DeviceFleetMonitor:
    """Monitors a fleet of Intune-managed devices."""

    def __init__(self, policy: CompliancePolicy, update_rings: list[UpdateRingConfig]):
        self.policy = policy
        self.rings_by_stage = {r.stage: r for r in update_rings}
        self._devices: list[DeviceRecord] = []

    def enroll(self, device: DeviceRecord) -> None:
        ids = {d.device_id for d in self._devices}
        if device.device_id in ids:
            raise ValueError(f"Device already enrolled: {device.device_id}")
        self._devices.append(device)

    def assess_compliance(self, device_id: str, settings: dict) -> ComplianceState:
        device = self._get_device(device_id)
        state = self.policy.evaluate_device(settings)
        device.compliance_state = state
        return state

    def get_fleet_compliance_summary(self) -> dict:
        total = len(self._devices)
        if total == 0:
            return {"total": 0, "compliant": 0, "non_compliant": 0, "unknown": 0, "compliance_pct": 0.0}
        compliant = sum(1 for d in self._devices if d.compliance_state == ComplianceState.COMPLIANT)
        non_compliant = sum(1 for d in self._devices if d.compliance_state == ComplianceState.NON_COMPLIANT)
        unknown = sum(1 for d in self._devices if d.compliance_state == ComplianceState.UNKNOWN)
        return {
            "total": total,
            "compliant": compliant,
            "non_compliant": non_compliant,
            "unknown": unknown,
            "compliance_pct": round(compliant / total * 100, 1),
        }

    def get_stale_devices(self, threshold_hours: int = 48) -> list[DeviceRecord]:
        return [d for d in self._devices if d.is_stale(threshold_hours)]

    def get_devices_by_ring(self, stage: UpdateRingStage) -> list[DeviceRecord]:
        return [d for d in self._devices if d.update_ring == stage]

    def get_ring_config(self, stage: UpdateRingStage) -> Optional[UpdateRingConfig]:
        return self.rings_by_stage.get(stage)

    def devices_needing_remediation(self) -> list[DeviceRecord]:
        return [d for d in self._devices if d.needs_remediation()]

    def _get_device(self, device_id: str) -> DeviceRecord:
        for d in self._devices:
            if d.device_id == device_id:
                return d
        raise KeyError(f"Device not found: {device_id}")

    @property
    def device_count(self) -> int:
        return len(self._devices)
