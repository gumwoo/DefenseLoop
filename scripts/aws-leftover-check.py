"""AWS에 남아 있는 리소스를 찾는다. 조회만 한다. terraform destroy 뒤에 돌린다(개발계획 4절의 종료 절차).

이 계정은 이 프로젝트만 쓰므로 태그로 거르지 않는다.
Terraform 밖에서 생긴 것(EKS가 만든 볼륨 등)도 찾아야 하기 때문이다.
사용: python scripts/aws-leftover-check.py [리전]
종료 코드: 0 남은 것 없음, 1 남은 것 있음, 2 조회 실패
"""

import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from typing import Any

PROFILE = "defenseloop"
CHECKS = {
    "EC2 인스턴스": (
        "ec2 describe-instances --filters Name=instance-state-name,Values=pending,running,stopping,stopped",
        "Reservations[].Instances[].InstanceId",
    ),
    "EBS 볼륨": ("ec2 describe-volumes", "Volumes[].VolumeId"),
    "EBS 스냅샷": ("ec2 describe-snapshots --owner-ids self", "Snapshots[].SnapshotId"),
    "NAT Gateway": (
        "ec2 describe-nat-gateways --filter Name=state,Values=pending,available,deleting",
        "NatGateways[].NatGatewayId",
    ),
    "탄력적 IP": ("ec2 describe-addresses", "Addresses[].AllocationId"),
    "VPC 엔드포인트": ("ec2 describe-vpc-endpoints", "VpcEndpoints[].VpcEndpointId"),
    "VPC(기본 제외)": ("ec2 describe-vpcs --filters Name=is-default,Values=false", "Vpcs[].VpcId"),
    "로드밸런서": ("elbv2 describe-load-balancers", "LoadBalancers[].LoadBalancerName"),
    "로드밸런서(Classic)": ("elb describe-load-balancers", "LoadBalancerDescriptions[].LoadBalancerName"),
    "대상 그룹": ("elbv2 describe-target-groups", "TargetGroups[].TargetGroupName"),
    "WAF Web ACL": ("wafv2 list-web-acls --scope REGIONAL", "WebACLs[].Name"),
    "EKS 클러스터": ("eks list-clusters", "clusters[]"),
    "RDS 인스턴스": ("rds describe-db-instances", "DBInstances[].DBInstanceIdentifier"),
    "RDS 클러스터": ("rds describe-db-clusters", "DBClusters[].DBClusterIdentifier"),
    "RDS 스냅샷": ("rds describe-db-snapshots", "DBSnapshots[].DBSnapshotIdentifier"),
    "RDS 클러스터 스냅샷": (
        "rds describe-db-cluster-snapshots",
        "DBClusterSnapshots[].DBClusterSnapshotIdentifier",
    ),
    "S3 버킷": ("s3api list-buckets", "Buckets[].Name"),
    "로그 그룹": ("logs describe-log-groups", "logGroups[].logGroupName"),
}


def find(region: str, command: str, query: str) -> Any:
    done = subprocess.run(
        ["aws", *command.split(), "--query", query, "--region", region, "--profile", PROFILE, "--output", "json"],
        capture_output=True,
        env={**os.environ, "AWS_PAGER": "", "AWS_CLI_OUTPUT_ENCODING": "UTF-8"},
    )
    if done.returncode != 0:
        raise RuntimeError(done.stderr.decode("utf-8", "replace").strip())
    return json.loads(done.stdout.decode("utf-8")) or []


def main() -> int:
    region = sys.argv[1] if len(sys.argv) > 1 else "ap-northeast-2"
    # 로그인 토큰이 만료됐으면 여기서 한 번만 갱신한다. 여러 조회가 한꺼번에 갱신하면 AWS가 429로 거절할 수 있다.
    try:
        find(region, "sts get-caller-identity", "Arn")
    except RuntimeError as e:
        print(f"로그인을 확인하지 못했다: {e}")
        return 2
    code = 0
    with ThreadPoolExecutor(max_workers=6) as pool:
        found = {name: pool.submit(find, region, command, query) for name, (command, query) in CHECKS.items()}
    for name, result in found.items():
        if error := result.exception():
            print(f"조회 실패  {name}: {error}")
            code = 2
        elif result.result():
            print(f"남아 있음  {name}: {', '.join(result.result())}")
            code = max(code, 1)
    print(
        {0: f"{region}에 남은 리소스가 없다.", 1: "남은 것을 지운다.", 2: "조회하지 못한 것이 있어 알 수 없다."}[code]
    )
    return code


if __name__ == "__main__":
    sys.exit(main())
