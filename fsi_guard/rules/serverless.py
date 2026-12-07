"""Serverless (Cloud Run & Pub/Sub) FSI security compliance rules."""

from typing import Any, Dict, List

from fsi_guard.models import ControlMapping, Finding, Severity


def check_cloud_run_ingress(resource_name: str, config: Dict[str, Any]) -> List[Finding]:
    """Ensure internal FSI Cloud Run services restrict public ingress."""
    ingress = str(config.get("ingress", "INGRESS_TRAFFIC_ALL"))
    if ingress == "INGRESS_TRAFFIC_ALL":
        return [
            Finding(
                rule_id="FSI-RUN-001",
                title="Cloud Run service allows unrestricted public internet ingress",
                severity=Severity.HIGH,
                resource_type="google_cloud_run_v2_service",
                resource_name=resource_name,
                message="ingress is set to INGRESS_TRAFFIC_ALL.",
                remediation="Restrict ingress to INGRESS_TRAFFIC_INTERNAL_ONLY or INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER.",
                controls=[
                    ControlMapping("PCI-DSS v4.0", "1.3.1", "Restrict inbound internet access to regulated services."),
                    ControlMapping("DORA", "Article 9", "Apply network segmentation for financial APIs."),
                ],
            )
        ]
    return []


SERVERLESS_RULES = {
    "google_cloud_run_v2_service": [check_cloud_run_ingress],
}
