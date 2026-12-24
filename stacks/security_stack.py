"""Security Stack — KMS CMK, IAM policy templates, CloudTrail."""

import aws_cdk as cdk
from aws_cdk import aws_cloudtrail as cloudtrail
from aws_cdk import aws_kms as kms
from aws_cdk import aws_logs as logs
from aws_cdk import aws_s3 as s3
from constructs import Construct

from infra_utils.agentcore_audit import (
    AGENTCORE_EVENT_SOURCE,
    SENSITIVE_AGENTCORE_EVENT_NAMES,
    SENSITIVE_CALLS_METRIC_NAME,
    audit_metric_namespace,
)


class SecurityStack(cdk.Stack):
    def __init__(
        self,
        scope: Construct,
        id: str,
        *,
        project_name: str,
        environment: str,
        enable_kms: bool = True,
        enable_cloudtrail: bool = True,
        enable_sensitive_call_metric: bool = False,
        log_retention_days: int = 30,
        retain_data: bool = False,
        **kwargs,
    ):
        super().__init__(scope, id, **kwargs)

        prefix = f"{project_name}-{environment}"
        lifecycle_policy = (
            cdk.RemovalPolicy.RETAIN if retain_data else cdk.RemovalPolicy.DESTROY
        )
        retention_by_days = {
            30: logs.RetentionDays.ONE_MONTH,
            90: logs.RetentionDays.THREE_MONTHS,
            180: logs.RetentionDays.SIX_MONTHS,
            365: logs.RetentionDays.ONE_YEAR,
        }
        if log_retention_days not in retention_by_days:
            raise ValueError("log_retention_days must be one of 30, 90, 180, or 365")

        # KMS CMK for AgentCore Memory encryption
        self.kms_key = (
            kms.Key(
                self,
                "AgentCoreKey",
                alias=f"alias/{prefix}-agentcore",
                description=f"CMK for {project_name} AgentCore resources",
                enable_key_rotation=True,
                removal_policy=lifecycle_policy,
            )
            if enable_kms
            else None
        )

        # CloudTrail for AgentCore API auditing. retain_data only decides
        # whether the evidence survives stack deletion; it must never narrow
        # what the trail records or whether tampering is detectable.
        if enable_cloudtrail:
            trail_bucket = s3.Bucket(
                self,
                "TrailBucket",
                bucket_name=f"{prefix}-cloudtrail-{self.account}",
                removal_policy=lifecycle_policy,
                auto_delete_objects=not retain_data,
                encryption=(
                    s3.BucketEncryption.KMS
                    if retain_data and self.kms_key
                    else s3.BucketEncryption.S3_MANAGED
                ),
                encryption_key=self.kms_key if retain_data else None,
                enforce_ssl=True,
                versioned=retain_data,
            )

            # An EventBridge rule only sees calls made in its own region; the
            # multi-region trail's log group receives every region's calls.
            trail_log_group = None
            if enable_sensitive_call_metric:
                trail_log_group = logs.LogGroup(
                    self,
                    "TrailLogGroup",
                    log_group_name=f"/aws/cloudtrail/{prefix}-agentcore-trail",
                    retention=retention_by_days[log_retention_days],
                    removal_policy=lifecycle_policy,
                )

            cloudtrail.Trail(
                self,
                "AgentCoreTrail",
                trail_name=f"{prefix}-agentcore-trail",
                bucket=trail_bucket,
                enable_file_validation=True,
                is_multi_region_trail=True,
                include_global_service_events=True,
                send_to_cloud_watch_logs=trail_log_group is not None,
                cloud_watch_log_group=trail_log_group,
            )

            if trail_log_group is not None:
                logs.MetricFilter(
                    self,
                    "SensitiveAgentCoreCallsFilter",
                    log_group=trail_log_group,
                    metric_namespace=audit_metric_namespace(prefix),
                    metric_name=SENSITIVE_CALLS_METRIC_NAME,
                    metric_value="1",
                    filter_pattern=logs.FilterPattern.all(
                        logs.FilterPattern.string_value(
                            "$.eventSource", "=", AGENTCORE_EVENT_SOURCE
                        ),
                        logs.FilterPattern.any(
                            *(
                                logs.FilterPattern.string_value(
                                    "$.eventName", "=", name
                                )
                                for name in SENSITIVE_AGENTCORE_EVENT_NAMES
                            )
                        ),
                    ),
                )

        if self.kms_key:
            cdk.CfnOutput(self, "KmsKeyArn", value=self.kms_key.key_arn)
