#!/usr/bin/env python3
"""Collect read-only AWS inventory and basic exposure findings with boto3.

Use the standard AWS credential provider chain or pass --profile. This tool never
creates, updates, or deletes AWS resources. Write its JSON output to a file, then
import that file in the Command Center Data Sources panel.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone

import boto3


def tags_to_map(tags: list[dict[str, str]] | None) -> dict[str, str]:
    return {tag["Key"]: tag["Value"] for tag in tags or [] if "Key" in tag and "Value" in tag}


def main() -> None:
    parser = argparse.ArgumentParser(description="Export read-only AWS security inventory JSON.")
    parser.add_argument("--profile", help="Optional AWS shared-credentials profile name")
    parser.add_argument("--region", default="us-east-1", help="AWS region for EC2 inventory")
    parser.add_argument("--output", default="aws-inventory.json", help="Destination JSON report path")
    args = parser.parse_args()

    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    sts = session.client("sts")
    ec2 = session.client("ec2")
    s3 = session.client("s3")
    identity = sts.get_caller_identity()
    now = datetime.now(timezone.utc).isoformat()
    assets: list[dict[str, object]] = []
    findings: list[dict[str, object]] = []

    for page in ec2.get_paginator("describe_instances").paginate():
        for reservation in page.get("Reservations", []):
            for instance in reservation.get("Instances", []):
                tags = tags_to_map(instance.get("Tags"))
                instance_id = instance["InstanceId"]
                name = tags.get("Name", instance_id)
                assets.append({
                    "id": instance_id,
                    "name": name,
                    "type": "EC2 Instance",
                    "environment": tags.get("Environment", "AWS"),
                    "status": "Healthy" if instance.get("State", {}).get("Name") == "running" else "Unknown",
                    "riskScore": 0,
                    "region": args.region,
                    "owner": tags.get("Owner"),
                    "lastSeenAt": now,
                })

    for group in ec2.get_paginator("describe_security_groups").paginate():
        for security_group in group.get("SecurityGroups", []):
            for permission in security_group.get("IpPermissions", []):
                if permission.get("FromPort") != 22 or permission.get("ToPort") != 22:
                    continue
                public_ipv4 = any(rule.get("CidrIp") == "0.0.0.0/0" for rule in permission.get("IpRanges", []))
                if public_ipv4:
                    group_id = security_group["GroupId"]
                    findings.append({
                        "id": f"public-ssh-{group_id}",
                        "title": "Publicly exposed SSH management port",
                        "severity": "CRITICAL",
                        "assetName": security_group.get("GroupName", group_id),
                        "category": "Network Security",
                        "riskScore": 9.6,
                        "status": "Open",
                        "detectedAt": now,
                        "description": "An EC2 security group permits inbound TCP/22 from the entire internet.",
                        "evidence": f"Security group {group_id} allows 0.0.0.0/0 on TCP port 22.",
                        "affectedResource": f"arn:aws:ec2:{args.region}:{identity['Account']}:security-group/{group_id}",
                        "recommendation": "Restrict SSH to approved VPN or bastion CIDR ranges, or use AWS Systems Manager Session Manager.",
                    })

    for bucket in s3.list_buckets().get("Buckets", []):
        bucket_name = bucket["Name"]
        assets.append({
            "id": f"s3:{bucket_name}",
            "name": bucket_name,
            "type": "S3 Bucket",
            "environment": "AWS",
            "status": "Healthy",
            "riskScore": 0,
            "region": "global",
            "owner": None,
            "lastSeenAt": now,
        })
        try:
            s3.get_bucket_encryption(Bucket=bucket_name)
        except s3.exceptions.ClientError as error:
            if error.response.get("Error", {}).get("Code") == "ServerSideEncryptionConfigurationNotFoundError":
                findings.append({
                    "id": f"unencrypted-s3-{bucket_name}",
                    "title": "S3 bucket has no default encryption configuration",
                    "severity": "MEDIUM",
                    "assetName": bucket_name,
                    "category": "Data Protection",
                    "riskScore": 6.1,
                    "status": "Open",
                    "detectedAt": now,
                    "description": "The bucket does not report a default server-side encryption configuration.",
                    "evidence": "GetBucketEncryption returned ServerSideEncryptionConfigurationNotFoundError.",
                    "affectedResource": f"arn:aws:s3:::{bucket_name}",
                    "recommendation": "Enable default encryption with an approved AWS KMS key and verify bucket policies prevent unencrypted uploads.",
                })
            else:
                raise

    report = {
        "generatedAt": now,
        "metadata": {"accountId": identity["Account"], "principalArn": identity["Arn"], "region": args.region},
        "assets": assets,
        "findings": findings,
    }
    with open(args.output, "w", encoding="utf-8") as output_file:
        json.dump(report, output_file, indent=2)
    print(f"Exported {len(assets)} assets and {len(findings)} findings to {args.output}")


if __name__ == "__main__":
    main()
