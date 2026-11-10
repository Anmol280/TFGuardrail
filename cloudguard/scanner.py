"""Terraform plan JSON scanner with deterministic, explainable checks."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    address: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _is_public_cidr(value: Any) -> bool:
    return str(value).strip() in {"0.0.0.0/0", "::/0"}


def _policy_document(value: Any) -> dict[str, Any] | None:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            return None
    return None


def _iter_statements(document: dict[str, Any]) -> Iterable[dict[str, Any]]:
    statements = document.get("Statement", [])
    for statement in _as_list(statements):
        if isinstance(statement, dict):
            yield statement


def _wildcard(value: Any) -> bool:
    return value == "*" or (isinstance(value, list) and "*" in value)


def scan_plan(plan: dict[str, Any]) -> list[Finding]:
    """Return security findings from Terraform's `show -json` output.

    The scanner intentionally examines planned `after` values only. Unknown values
    are not treated as safe evidence; rules that need a concrete value simply skip
    them and the README explains this limitation.
    """
    if not isinstance(plan, dict):
        raise ValueError("Terraform plan must be a JSON object")

    changes = plan.get("resource_changes", [])
    if not isinstance(changes, list):
        raise ValueError("Terraform plan field 'resource_changes' must be a list")

    findings: list[Finding] = []
    for change in changes:
        if not isinstance(change, dict):
            continue
        address = str(change.get("address", "<unknown-resource>"))
        change_data = change.get("change") or {}
        actions = change_data.get("actions", []) if isinstance(change_data, dict) else []
        if not isinstance(actions, list) or not actions or actions == ["no-op"] or actions == ["delete"]:
            continue
        after = change_data.get("after") if isinstance(change_data, dict) else None
        if not isinstance(after, dict):
            continue
        resource_type = str(change.get("type", ""))

        if resource_type == "aws_security_group":
            for rule in _as_list(after.get("ingress")):
                if not isinstance(rule, dict):
                    continue
                cidrs = _as_list(rule.get("cidr_blocks")) + _as_list(rule.get("ipv6_cidr_blocks"))
                if not any(_is_public_cidr(cidr) for cidr in cidrs):
                    continue
                from_port = rule.get("from_port")
                to_port = rule.get("to_port")
                protocol = str(rule.get("protocol", ""))
                ports = {from_port, to_port}
                if protocol == "-1" or (from_port == 0 and to_port == 0):
                    findings.append(Finding("CG002", "critical", address,
                        "Ingress is open to the internet for all protocols/ports.",
                        "Restrict source CIDRs and expose only the exact ports required."))
                elif ports.intersection({22, 3389}):
                    exposed = "SSH (22)" if 22 in ports else "RDP (3389)"
                    findings.append(Finding("CG001", "critical", address,
                        f"{exposed} is reachable from a public IPv4/IPv6 CIDR.",
                        "Remove public SSH/RDP ingress; use a VPN, bastion, or managed session access."))

        elif resource_type == "aws_ebs_volume" and after.get("encrypted") is False:
            findings.append(Finding("CG003", "high", address,
                "EBS volume encryption is explicitly disabled.",
                "Set encrypted = true and use an approved KMS key where required."))

        elif resource_type == "aws_db_instance":
            if after.get("publicly_accessible") is True:
                findings.append(Finding("CG004", "high", address,
                    "RDS instance is configured as publicly accessible.",
                    "Set publicly_accessible = false and access the database through private networking."))
            if after.get("storage_encrypted") is False:
                findings.append(Finding("CG005", "high", address,
                    "RDS storage encryption is explicitly disabled.",
                    "Set storage_encrypted = true and configure a suitable KMS key if needed."))

        elif resource_type == "aws_s3_bucket_acl":
            acl = str(after.get("acl", "")).lower()
            if acl in {"public-read", "public-read-write", "authenticated-read"}:
                findings.append(Finding("CG006", "critical", address,
                    f"S3 bucket ACL grants broad access ({acl}).",
                    "Use private ACLs and grant access through least-privilege IAM/bucket policies."))

        elif resource_type == "aws_s3_bucket_public_access_block":
            flags = ("block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets")
            disabled = [flag for flag in flags if after.get(flag) is False]
            if disabled:
                findings.append(Finding("CG008", "high", address,
                    "S3 Block Public Access protections are disabled: " + ", ".join(disabled) + ".",
                    "Set all four S3 Block Public Access settings to true unless a reviewed exception exists."))

        elif resource_type == "aws_s3_bucket_policy":
            document = _policy_document(after.get("policy"))
            if document:
                for statement in _iter_statements(document):
                    principal = statement.get("Principal")
                    effect = str(statement.get("Effect", "")).lower()
                    principal_is_public = principal == "*" or (isinstance(principal, dict) and any(
                        _wildcard(v) for v in principal.values()))
                    if effect == "allow" and principal_is_public:
                        findings.append(Finding("CG007", "critical", address,
                            "S3 bucket policy contains an Allow statement for a wildcard principal.",
                            "Replace wildcard principals with specific trusted identities and review allowed actions."))
                        break

        elif resource_type == "aws_iam_policy":
            document = _policy_document(after.get("policy"))
            if document:
                for statement in _iter_statements(document):
                    if str(statement.get("Effect", "")).lower() != "allow":
                        continue
                    if _wildcard(statement.get("Action")) or _wildcard(statement.get("Resource")):
                        findings.append(Finding("CG009", "high", address,
                            "IAM policy grants wildcard Action or Resource in an Allow statement.",
                            "Scope actions and resources to the minimum permissions required by the workload."))
                        break

    return sorted(findings, key=lambda f: (-SEVERITY_ORDER[f.severity], f.rule_id, f.address))


def load_plan(path: str | Path) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ValueError(f"Plan file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("Terraform plan must be a JSON object")
    return data
