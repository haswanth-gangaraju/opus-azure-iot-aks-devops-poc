"""
Azure App Gateway + Azure Front Door configuration models.
Simulates WAF policy, routing rules, TLS config, and health probes.
"""
from dataclasses import dataclass, field
from typing import Optional
from enum import Enum


class WafMode(str, Enum):
    DETECTION = "Detection"
    PREVENTION = "Prevention"


class SkuTier(str, Enum):
    WAF_V2 = "WAF_v2"
    STANDARD_V2 = "Standard_v2"


class OriginProtocol(str, Enum):
    HTTP = "Http"
    HTTPS = "Https"
    MATCH_REQUEST = "MatchRequest"


@dataclass
class WafPolicy:
    policy_name: str
    mode: WafMode
    managed_ruleset: str = "OWASP"
    ruleset_version: str = "3.2"
    custom_rules: list[dict] = field(default_factory=list)
    request_body_check: bool = True
    file_upload_limit_mb: int = 100
    max_request_body_size_kb: int = 128

    def __post_init__(self):
        if self.file_upload_limit_mb > 750:
            raise ValueError("file_upload_limit_mb cannot exceed 750 MB for App Gateway WAF")
        if self.max_request_body_size_kb > 128:
            raise ValueError("max_request_body_size_kb cannot exceed 128 KB")

    def add_custom_rule(self, rule: dict) -> None:
        required = {"name", "priority", "action", "match_conditions"}
        missing = required - set(rule.keys())
        if missing:
            raise ValueError(f"Custom rule missing fields: {missing}")
        priorities = [r["priority"] for r in self.custom_rules]
        if rule["priority"] in priorities:
            raise ValueError(f"Duplicate rule priority: {rule['priority']}")
        self.custom_rules.append(rule)

    def is_prevention_mode(self) -> bool:
        return self.mode == WafMode.PREVENTION

    def get_custom_rule_count(self) -> int:
        return len(self.custom_rules)


@dataclass
class HealthProbe:
    name: str
    path: str
    interval_seconds: int = 30
    timeout_seconds: int = 30
    unhealthy_threshold: int = 3
    protocol: str = "Https"

    def __post_init__(self):
        if not self.path.startswith("/"):
            raise ValueError(f"Health probe path must start with '/': {self.path}")
        if self.timeout_seconds >= self.interval_seconds:
            raise ValueError("timeout_seconds must be < interval_seconds")
        if self.unhealthy_threshold < 1:
            raise ValueError("unhealthy_threshold must be >= 1")

    def is_healthy_response(self, status_code: int) -> bool:
        return 200 <= status_code < 400


@dataclass
class BackendPool:
    name: str
    fqdn_targets: list[str] = field(default_factory=list)
    ip_targets: list[str] = field(default_factory=list)

    def __post_init__(self):
        if not self.fqdn_targets and not self.ip_targets:
            raise ValueError("BackendPool must have at least one FQDN or IP target")

    def add_target(self, target: str) -> None:
        if "." not in target:
            raise ValueError(f"Invalid target (no dot): {target}")
        self.fqdn_targets.append(target)

    def total_targets(self) -> int:
        return len(self.fqdn_targets) + len(self.ip_targets)


@dataclass
class RoutingRule:
    name: str
    listener_name: str
    backend_pool_name: str
    path_prefix: str = "/"
    rewrite_header: Optional[str] = None

    def __post_init__(self):
        if not self.path_prefix.startswith("/"):
            raise ValueError(f"path_prefix must start with '/': {self.path_prefix}")

    def matches_path(self, request_path: str) -> bool:
        """Check if a request path matches this routing rule's prefix."""
        return request_path.startswith(self.path_prefix)


@dataclass
class AppGatewayConfig:
    name: str
    sku_tier: SkuTier = SkuTier.WAF_V2
    waf_policy: Optional[WafPolicy] = None
    backend_pools: list[BackendPool] = field(default_factory=list)
    routing_rules: list[RoutingRule] = field(default_factory=list)
    probes: list[HealthProbe] = field(default_factory=list)
    min_capacity: int = 1
    max_capacity: int = 10

    def __post_init__(self):
        if self.min_capacity < 1:
            raise ValueError("min_capacity must be >= 1")
        if self.max_capacity < self.min_capacity:
            raise ValueError("max_capacity must be >= min_capacity")
        if self.sku_tier == SkuTier.WAF_V2 and self.waf_policy is None:
            raise ValueError("WAF_v2 SKU requires a waf_policy")

    def add_routing_rule(self, rule: RoutingRule) -> None:
        names = {r.name for r in self.routing_rules}
        if rule.name in names:
            raise ValueError(f"Duplicate routing rule name: '{rule.name}'")
        self.routing_rules.append(rule)

    def resolve_backend(self, path: str) -> Optional[str]:
        """Return the backend pool name for the most specific matching path prefix."""
        matches = [r for r in self.routing_rules if r.matches_path(path)]
        if not matches:
            return None
        # Return the most specific (longest prefix) match
        return max(matches, key=lambda r: len(r.path_prefix)).backend_pool_name

    def validate(self) -> list[str]:
        issues = []
        if not self.backend_pools:
            issues.append("No backend pools defined")
        if not self.routing_rules:
            issues.append("No routing rules defined")
        pool_names = {p.name for p in self.backend_pools}
        for rule in self.routing_rules:
            if rule.backend_pool_name not in pool_names:
                issues.append(f"Rule '{rule.name}' references unknown pool '{rule.backend_pool_name}'")
        return issues


# ------------------------------------------------------------------ #
# Azure Front Door models                                             #
# ------------------------------------------------------------------ #

@dataclass
class FrontDoorOrigin:
    name: str
    hostname: str
    http_port: int = 80
    https_port: int = 443
    priority: int = 1
    weight: int = 50
    enabled: bool = True

    def __post_init__(self):
        if self.priority < 1 or self.priority > 5:
            raise ValueError("priority must be between 1 and 5")
        if self.weight < 1 or self.weight > 1000:
            raise ValueError("weight must be between 1 and 1000")


@dataclass
class FrontDoorRouteConfig:
    route_name: str
    domains: list[str]
    origins: list[FrontDoorOrigin] = field(default_factory=list)
    origin_protocol: OriginProtocol = OriginProtocol.HTTPS
    cache_enabled: bool = True
    waf_policy_id: Optional[str] = None

    def __post_init__(self):
        if not self.domains:
            raise ValueError("FrontDoor route must have at least one domain")
        if not self.origins:
            raise ValueError("FrontDoor route must have at least one origin")

    def get_primary_origin(self) -> FrontDoorOrigin:
        """Return origin with the lowest priority (most preferred)."""
        return min(self.origins, key=lambda o: o.priority)

    def get_failover_origin(self) -> Optional[FrontDoorOrigin]:
        """Return a different origin for failover (higher priority number = lower preference)."""
        if len(self.origins) < 2:
            return None
        return max(self.origins, key=lambda o: o.priority)

    def total_origin_weight(self) -> int:
        return sum(o.weight for o in self.origins if o.enabled)
