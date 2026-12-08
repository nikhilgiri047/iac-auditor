# Rule catalogue

Generated from the live registry by `scripts/gen_rules_doc.py` — do not edit by hand.

Every rule reports the resource address, file, line, evidence and a remediation.
Severities: `critical`, `high`, `medium`, `low`, `info`.

Control prefixes: `CIS-AWS-1.5`, `CIS-K8S-1.8`, `CIS-DOCKER-1.6`, `SOC2`, `ISO27001`, `NIST-800-53`.


## Summary

| Format | Rules |
| --- | --- |
| dockerfile | 7 |
| kubernetes | 18 |
| terraform | 26 |
| **total** | **51** |

## Terraform

| Rule | Severity | Category | Title | Controls |
| --- | --- | --- | --- | --- |
| `TF-001` | critical | security | S3 bucket allows public access via ACL | CIS-AWS-1.5:2.1.5, SOC2:CC6.1, ISO27001:A.8.2, NIST-800-53:AC-3 |
| `TF-005` | critical | security | Security group open to the internet | CIS-AWS-1.5:5.2, SOC2:CC6.6, ISO27001:A.13.1, NIST-800-53:SC-7 |
| `TF-006` | critical | security | Database instance is publicly accessible | CIS-AWS-1.5:2.3.2, SOC2:CC6.6, ISO27001:A.13.1 |
| `TF-011` | critical | security | IAM policy grants wildcard permissions | CIS-AWS-1.5:1.16, SOC2:CC6.3, ISO27001:A.9.2, NIST-800-53:AC-6 |
| `TF-012` | critical | security | Hard-coded credential in configuration | SOC2:CC6.1, ISO27001:A.9.4, NIST-800-53:IA-5 |
| `TF-024` | critical | security | Database snapshot is shared publicly | CIS-AWS-1.5:2.3.3, SOC2:CC6.1 |
| `TF-002` | high | security | S3 bucket without default encryption | CIS-AWS-1.5:2.1.1, SOC2:CC6.7, ISO27001:A.10.1 |
| `TF-003` | high | security | S3 public access block missing or disabled | CIS-AWS-1.5:2.1.4, SOC2:CC6.1 |
| `TF-007` | high | security | Database storage is not encrypted | CIS-AWS-1.5:2.3.1, SOC2:CC6.7, ISO27001:A.10.1 |
| `TF-008` | high | reliability | Database backups disabled | SOC2:A1.3, ISO27001:A.12.3 |
| `TF-010` | high | security | EBS volume is not encrypted | CIS-AWS-1.5:2.2.1, SOC2:CC6.7 |
| `TF-014` | high | compliance | CloudTrail is not multi-region with log validation | CIS-AWS-1.5:3.1, SOC2:CC7.2, ISO27001:A.12.4, NIST-800-53:AU-2 |
| `TF-023` | high | security | Load balancer listener accepts unencrypted HTTP | SOC2:CC6.7, ISO27001:A.14.1 |
| `TF-004` | medium | reliability | S3 bucket versioning not enabled | SOC2:A1.3 |
| `TF-009` | medium | reliability | Database deletion protection disabled | SOC2:A1.2 |
| `TF-013` | medium | compliance | KMS key rotation disabled | CIS-AWS-1.5:3.6, SOC2:CC6.1 |
| `TF-015` | medium | security | Compute instance receives a public IP | SOC2:CC6.6, ISO27001:A.13.1 |
| `TF-021` | medium | security | ECR repository does not scan images on push | CIS-AWS-1.5:5.1 |
| `TF-022` | medium | security | Cache cluster is not encrypted at rest | SOC2:CC6.7 |
| `TF-026` | medium | compliance | Terraform module source is not pinned | SOC2:CC8.1, ISO27001:A.14.2 |
| `TF-016` | low | reliability | EC2 instance monitoring not enabled | SOC2:A1.2 |
| `TF-018` | low | compliance | Resource is missing ownership and environment tags | SOC2:CC8.1 |
| `TF-019` | low | cost | S3 bucket has no lifecycle policy | — |
| `TF-020` | low | cost | DynamoDB table uses provisioned capacity without autoscaling | — |
| `TF-025` | low | security | Route table sends all traffic to the internet gateway | SOC2:CC6.6 |
| `TF-017` | info | cost | Oversized instance type for a non-production workload | — |

<details><summary>Descriptions and remediation</summary>

### `TF-001` — S3 bucket allows public access via ACL

**Severity** critical · **Category** security

Bucket ACLs such as public-read or public-read-write expose every object to the internet.

**Remediation:** Remove the public ACL and enable all four S3 Block Public Access settings on the bucket and account.

**Controls:** `CIS-AWS-1.5:2.1.5`, `SOC2:CC6.1`, `ISO27001:A.8.2`, `NIST-800-53:AC-3`


### `TF-005` — Security group open to the internet

**Severity** critical · **Category** security

Ingress rules allowing 0.0.0.0/0 expose services to the entire internet; management ports are exploited continuously.

**Remediation:** Restrict ingress to known CIDR ranges or a bastion/VPN, and expose public traffic only through a load balancer.

**Controls:** `CIS-AWS-1.5:5.2`, `SOC2:CC6.6`, `ISO27001:A.13.1`, `NIST-800-53:SC-7`


### `TF-006` — Database instance is publicly accessible

**Severity** critical · **Category** security

A publicly accessible managed database is reachable from the internet and is a common breach vector.

**Remediation:** Set publicly_accessible = false and place the database in private subnets.

**Controls:** `CIS-AWS-1.5:2.3.2`, `SOC2:CC6.6`, `ISO27001:A.13.1`


### `TF-011` — IAM policy grants wildcard permissions

**Severity** critical · **Category** security

A policy with Action '*'​ and Resource '*'​ gives full account access; a compromised principal can read, delete and exfiltrate everything.

**Remediation:** Replace wildcards with the specific actions and resource ARNs the workload needs, and add conditions.

**Controls:** `CIS-AWS-1.5:1.16`, `SOC2:CC6.3`, `ISO27001:A.9.2`, `NIST-800-53:AC-6`


### `TF-012` — Hard-coded credential in configuration

**Severity** critical · **Category** security

Passwords and keys committed to version control persist in git history and are readable by everyone with repository access.

**Remediation:** Read the value from a secrets manager or environment variable (e.g. var.db_password with a sensitive variable, or AWS Secrets Manager).

**Controls:** `SOC2:CC6.1`, `ISO27001:A.9.4`, `NIST-800-53:IA-5`


### `TF-024` — Database snapshot is shared publicly

**Severity** critical · **Category** security

Public snapshots can be restored by any AWS account, exposing the full dataset.

**Remediation:** Remove public snapshot permissions (ModifyDBSnapshotAttribute) and audit snapshot sharing.

**Controls:** `CIS-AWS-1.5:2.3.3`, `SOC2:CC6.1`


### `TF-002` — S3 bucket without default encryption

**Severity** high · **Category** security

Objects stored without server-side encryption are readable by anyone who gains raw access to the storage layer.

**Remediation:** Add a server_side_encryption_configuration block using AES256 or aws:kms with a customer managed key.

**Controls:** `CIS-AWS-1.5:2.1.1`, `SOC2:CC6.7`, `ISO27001:A.10.1`


### `TF-003` — S3 public access block missing or disabled

**Severity** high · **Category** security

Without all Block Public Access flags, a single misconfigured ACL or policy can expose the bucket.

**Remediation:** Set block_public_acls, block_public_policy, ignore_public_acls and restrict_public_buckets to true.

**Controls:** `CIS-AWS-1.5:2.1.4`, `SOC2:CC6.1`


### `TF-007` — Database storage is not encrypted

**Severity** high · **Category** security

Unencrypted database volumes and backups leak data if the underlying storage is compromised.

**Remediation:** Set storage_encrypted = true (or a KMS key) for all database instances and clusters.

**Controls:** `CIS-AWS-1.5:2.3.1`, `SOC2:CC6.7`, `ISO27001:A.10.1`


### `TF-008` — Database backups disabled

**Severity** high · **Category** reliability

A backup_retention_period of 0 means there is no point-in-time recovery after data loss.

**Remediation:** Set backup_retention_period to at least 7 days and enable copy_tags_to_snapshot.

**Controls:** `SOC2:A1.3`, `ISO27001:A.12.3`


### `TF-010` — EBS volume is not encrypted

**Severity** high · **Category** security

Unencrypted block storage exposes snapshots and volumes to offline data theft.

**Remediation:** Set encrypted = true (or apply an account-level EBS encryption default).

**Controls:** `CIS-AWS-1.5:2.2.1`, `SOC2:CC6.7`


### `TF-014` — CloudTrail is not multi-region with log validation

**Severity** high · **Category** compliance

Non multi-region trails and missing log-file validation leave API activity unaudited and tamperable.

**Remediation:** Set is_multi_region_trail = true and enable_log_file_validation = true, delivering to an encrypted, access-logged bucket.

**Controls:** `CIS-AWS-1.5:3.1`, `SOC2:CC7.2`, `ISO27001:A.12.4`, `NIST-800-53:AU-2`


### `TF-023` — Load balancer listener accepts unencrypted HTTP

**Severity** high · **Category** security

Plain HTTP listeners transmit credentials and session tokens in clear text.

**Remediation:** Redirect port 80 to 443 and terminate TLS with an ACM certificate.

**Controls:** `SOC2:CC6.7`, `ISO27001:A.14.1`


### `TF-004` — S3 bucket versioning not enabled

**Severity** medium · **Category** reliability

Without versioning, overwritten or deleted objects cannot be recovered after an accidental or malicious change.

**Remediation:** Enable versioning on the bucket and pair it with a lifecycle rule to expire non-current versions.

**Controls:** `SOC2:A1.3`


### `TF-009` — Database deletion protection disabled

**Severity** medium · **Category** reliability

Without deletion protection a mistaken apply or console action can destroy production data.

**Remediation:** Set deletion_protection = true on production database instances and clusters.

**Controls:** `SOC2:A1.2`


### `TF-013` — KMS key rotation disabled

**Severity** medium · **Category** compliance

Keys that never rotate increase the blast radius of a single key compromise.

**Remediation:** Set enable_key_rotation = true on every customer managed KMS key.

**Controls:** `CIS-AWS-1.5:3.6`, `SOC2:CC6.1`


### `TF-015` — Compute instance receives a public IP

**Severity** medium · **Category** security

Instances with public addresses are directly scannable from the internet and bypass network segmentation.

**Remediation:** Set associate_public_ip_address = false and route outbound traffic through a NAT gateway.

**Controls:** `SOC2:CC6.6`, `ISO27001:A.13.1`


### `TF-021` — ECR repository does not scan images on push

**Severity** medium · **Category** security

Vulnerable base layers are only discovered if image scanning is enabled on the repository.

**Remediation:** Set image_scanning_configuration { scan_on_push = true } and enable enhanced scanning in production.

**Controls:** `CIS-AWS-1.5:5.1`


### `TF-022` — Cache cluster is not encrypted at rest

**Severity** medium · **Category** security

Cached session and customer data sits unencrypted on shared infrastructure.

**Remediation:** Set at_rest_encryption_enabled = true and transit_encryption_enabled = true.

**Controls:** `SOC2:CC6.7`


### `TF-026` — Terraform module source is not pinned

**Severity** medium · **Category** compliance

Unpinned module sources pull whatever code was last pushed, breaking reproducibility and allowing supply-chain tampering.

**Remediation:** Pin module sources to an exact git tag or a version constraint, and add a committed .terraform.lock.hcl.

**Controls:** `SOC2:CC8.1`, `ISO27001:A.14.2`


### `TF-016` — EC2 instance monitoring not enabled

**Severity** low · **Category** reliability

Basic monitoring gives 5-minute metrics, which is too coarse to detect short CPU, network or status-check incidents.

**Remediation:** Set monitoring = true so detailed 1-minute CloudWatch metrics are collected.

**Controls:** `SOC2:A1.2`


### `TF-018` — Resource is missing ownership and environment tags

**Severity** low · **Category** compliance

Untagged resources cannot be attributed to an owner or environment, which blocks cost allocation and incident routing.

**Remediation:** Apply the organisation's required tags (owner, environment, project, cost-center) via provider default_tags.

**Controls:** `SOC2:CC8.1`


### `TF-019` — S3 bucket has no lifecycle policy

**Severity** low · **Category** cost

Buckets without lifecycle rules accumulate old versions and incomplete multipart uploads indefinitely.

**Remediation:** Add a lifecycle_rule that aborts incomplete multipart uploads and expires non-current versions.


### `TF-020` — DynamoDB table uses provisioned capacity without autoscaling

**Severity** low · **Category** cost

Fixed provisioned capacity over-pays during idle periods and throttles during spikes.

**Remediation:** Use billing_mode = PAY_PER_REQUEST, or attach an appautoscaling target to the table.


### `TF-025` — Route table sends all traffic to the internet gateway

**Severity** low · **Category** security

Default routes to an internet gateway on private subnets break the intended network segmentation.

**Remediation:** Use a NAT gateway for egress from private subnets and keep the IGW route on public subnets only.

**Controls:** `SOC2:CC6.6`


### `TF-017` — Oversized instance type for a non-production workload

**Severity** info · **Category** cost

Very large instance families cost 8-16x more than t3/m5 equivalents and are frequently over-provisioned.

**Remediation:** Right-size with usage data, prefer Graviton (m7g/c7g) instances, and use Savings Plans for steady load.


</details>

## Kubernetes

| Rule | Severity | Category | Title | Controls |
| --- | --- | --- | --- | --- |
| `K8S-001` | critical | security | Container runs in privileged mode | CIS-K8S-1.8:5.2.1, SOC2:CC6.1, NIST-800-53:AC-6 |
| `K8S-005` | critical | security | Pod shares a host namespace | CIS-K8S-1.8:5.2.3, SOC2:CC6.6 |
| `K8S-009` | critical | security | Secret stored in plain-text environment variable | SOC2:CC6.1, ISO27001:A.9.4, NIST-800-53:IA-5 |
| `K8S-002` | high | security | Container allows privilege escalation | CIS-K8S-1.8:5.2.5, SOC2:CC6.1 |
| `K8S-003` | high | security | Pod may run as root | CIS-K8S-1.8:5.2.6, SOC2:CC6.1, ISO27001:A.9.2 |
| `K8S-004` | high | security | Pod mounts a hostPath volume | CIS-K8S-1.8:5.2.9, SOC2:CC6.6 |
| `K8S-006` | medium | reliability | Container has no CPU/memory limits | CIS-K8S-1.8:5.2.4, SOC2:A1.1 |
| `K8S-008` | medium | compliance | Image uses a mutable tag | SOC2:CC8.1, ISO27001:A.14.2 |
| `K8S-010` | medium | security | Service account token is mounted automatically | CIS-K8S-1.8:5.1.6, SOC2:CC6.3 |
| `K8S-011` | medium | security | Root filesystem is writable | CIS-K8S-1.8:5.2.4 |
| `K8S-012` | medium | reliability | Workload has no liveness or readiness probe | SOC2:A1.2 |
| `K8S-015` | medium | security | Pod has no seccomp profile | CIS-K8S-1.8:5.7.2, NIST-800-53:SC-7 |
| `K8S-017` | medium | security | Namespace has workloads but no NetworkPolicy | CIS-K8S-1.8:5.3.2, SOC2:CC6.6, NIST-800-53:SC-7 |
| `K8S-007` | low | reliability | Container has no CPU/memory requests | — |
| `K8S-013` | low | reliability | Workload runs a single replica | SOC2:A1.2 |
| `K8S-014` | low | cost | Service type LoadBalancer provisions a cloud load balancer | — |
| `K8S-016` | low | compliance | Resource is deployed into the default namespace | SOC2:CC6.3 |
| `K8S-018` | low | reliability | Multi-replica workload has no PodDisruptionBudget | SOC2:A1.2 |

<details><summary>Descriptions and remediation</summary>

### `K8S-001` — Container runs in privileged mode

**Severity** critical · **Category** security

A privileged container has all host capabilities and devices, which is equivalent to root on the node.

**Remediation:** Remove privileged: true and grant only the specific capabilities the workload requires.

**Controls:** `CIS-K8S-1.8:5.2.1`, `SOC2:CC6.1`, `NIST-800-53:AC-6`


### `K8S-005` — Pod shares a host namespace

**Severity** critical · **Category** security

hostNetwork, hostPID and hostIPC break container isolation and allow reading host processes and traffic.

**Remediation:** Remove hostNetwork, hostPID and hostIPC; use a CNI plugin and Services for connectivity.

**Controls:** `CIS-K8S-1.8:5.2.3`, `SOC2:CC6.6`


### `K8S-009` — Secret stored in plain-text environment variable

**Severity** critical · **Category** security

Literal credentials in a pod spec are visible to anyone with read access to the workload, stored in etcd unencrypted, and captured in git.

**Remediation:** Use valueFrom.secretKeyRef, or mount a Secret volume; enable etcd encryption at rest.

**Controls:** `SOC2:CC6.1`, `ISO27001:A.9.4`, `NIST-800-53:IA-5`


### `K8S-002` — Container allows privilege escalation

**Severity** high · **Category** security

Without allowPrivilegeEscalation: false, setuid binaries inside the container can gain extra privileges.

**Remediation:** Set securityContext.allowPrivilegeEscalation = false on every container.

**Controls:** `CIS-K8S-1.8:5.2.5`, `SOC2:CC6.1`


### `K8S-003` — Pod may run as root

**Severity** high · **Category** security

Containers running as UID 0 can modify mounted volumes and, combined with other misconfigurations, escape to the host.

**Remediation:** Set spec.securityContext.runAsNonRoot: true with a non-zero runAsUser, and enforce it with a Pod Security Admission label.

**Controls:** `CIS-K8S-1.8:5.2.6`, `SOC2:CC6.1`, `ISO27001:A.9.2`


### `K8S-004` — Pod mounts a hostPath volume

**Severity** high · **Category** security

hostPath mounts expose node filesystems, including kubelet credentials and other tenants' data.

**Remediation:** Use PersistentVolumes, ConfigMaps or Secrets instead of hostPath; if unavoidable, restrict with a readOnly mount and admission policy.

**Controls:** `CIS-K8S-1.8:5.2.9`, `SOC2:CC6.6`


### `K8S-006` — Container has no CPU/memory limits

**Severity** medium · **Category** reliability

A container without limits can consume the whole node and evict neighbours during a memory leak or traffic spike.

**Remediation:** Set resources.limits.cpu and resources.limits.memory for every container.

**Controls:** `CIS-K8S-1.8:5.2.4`, `SOC2:A1.1`


### `K8S-008` — Image uses a mutable tag

**Severity** medium · **Category** compliance

Tags such as :latest or an implicit latest resolve to different digests over time, so deployments are not reproducible.

**Remediation:** Pin images to an immutable tag or, preferably, a sha256 digest.

**Controls:** `SOC2:CC8.1`, `ISO27001:A.14.2`


### `K8S-010` — Service account token is mounted automatically

**Severity** medium · **Category** security

Automounted tokens let any process in the container call the Kubernetes API with the pod's RBAC permissions.

**Remediation:** Set automountServiceAccountToken: false unless the workload needs API access.

**Controls:** `CIS-K8S-1.8:5.1.6`, `SOC2:CC6.3`


### `K8S-011` — Root filesystem is writable

**Severity** medium · **Category** security

A writable root filesystem lets an attacker persist binaries and modify application code inside a running container.

**Remediation:** Set securityContext.readOnlyRootFilesystem: true and mount emptyDir volumes for writable paths.

**Controls:** `CIS-K8S-1.8:5.2.4`


### `K8S-012` — Workload has no liveness or readiness probe

**Severity** medium · **Category** reliability

Without probes, deadlocked pods keep receiving traffic and traffic is routed to pods that are still starting.

**Remediation:** Add readinessProbe and livenessProbe (plus startupProbe for slow boots) using HTTP or exec checks.

**Controls:** `SOC2:A1.2`


### `K8S-015` — Pod has no seccomp profile

**Severity** medium · **Category** security

Without a seccomp profile, containers can call dangerous kernel syscalls that support container escapes.

**Remediation:** Set spec.securityContext.seccompProfile.type: RuntimeDefault.

**Controls:** `CIS-K8S-1.8:5.7.2`, `NIST-800-53:SC-7`


### `K8S-017` — Namespace has workloads but no NetworkPolicy

**Severity** medium · **Category** security

Without NetworkPolicies every pod can reach every other pod in the cluster, so one compromised service enables lateral movement.

**Remediation:** Adopt a default-deny ingress/egress policy per namespace and allow only required flows.

**Controls:** `CIS-K8S-1.8:5.3.2`, `SOC2:CC6.6`, `NIST-800-53:SC-7`


### `K8S-007` — Container has no CPU/memory requests

**Severity** low · **Category** reliability

Without requests the scheduler cannot place pods correctly, producing noisy-neighbour effects and poor bin-packing.

**Remediation:** Set resources.requests for cpu and memory close to observed steady-state usage.


### `K8S-013` — Workload runs a single replica

**Severity** low · **Category** reliability

A single replica means node drains and rolling updates cause downtime.

**Remediation:** Run at least 2 replicas with a PodDisruptionBudget and topology spread constraints.

**Controls:** `SOC2:A1.2`


### `K8S-014` — Service type LoadBalancer provisions a cloud load balancer

**Severity** low · **Category** cost

Each LoadBalancer service creates a billable cloud load balancer, which is often redundant when an ingress controller already exists.

**Remediation:** Use ClusterIP services behind a shared ingress controller, or annotate the service as internal-only.


### `K8S-016` — Resource is deployed into the default namespace

**Severity** low · **Category** compliance

The default namespace usually has the weakest NetworkPolicies, quotas and RBAC bindings.

**Remediation:** Create a dedicated namespace per application with ResourceQuota, LimitRange and NetworkPolicy.

**Controls:** `SOC2:CC6.3`


### `K8S-018` — Multi-replica workload has no PodDisruptionBudget

**Severity** low · **Category** reliability

Without a PDB, node drains and cluster upgrades can evict every replica at once.

**Remediation:** Add a PodDisruptionBudget with minAvailable: 1 for each multi-replica Deployment.

**Controls:** `SOC2:A1.2`


</details>

## Dockerfile

| Rule | Severity | Category | Title | Controls |
| --- | --- | --- | --- | --- |
| `DOCKER-005` | critical | security | Credential baked into the image | SOC2:CC6.1, ISO27001:A.9.4 |
| `DOCKER-001` | high | security | Image runs as root | CIS-DOCKER-1.6:4.1, SOC2:CC6.1, NIST-800-53:AC-6 |
| `DOCKER-003` | medium | compliance | Mutable base image tag | SOC2:CC8.1, ISO27001:A.14.2 |
| `DOCKER-006` | medium | security | ADD is used to fetch a remote URL | SOC2:CC6.7 |
| `DOCKER-002` | low | reliability | Image defines no HEALTHCHECK | — |
| `DOCKER-004` | low | compliance | Base image is not pinned by digest | SOC2:CC8.1 |
| `DOCKER-007` | low | cost | Package install leaves build cache in the image | — |

<details><summary>Descriptions and remediation</summary>

### `DOCKER-005` — Credential baked into the image

**Severity** critical · **Category** security

ENV/ARG values are stored in image layers and remain readable in the registry and in every container that pulls the image.

**Remediation:** Inject credentials at runtime with a secret manager, or use BuildKit `--mount=type=secret`.

**Controls:** `SOC2:CC6.1`, `ISO27001:A.9.4`


### `DOCKER-001` — Image runs as root

**Severity** high · **Category** security

Images without a USER instruction start as UID 0, so a container breakout starts from the most privileged account.

**Remediation:** Create a dedicated unprivileged user and add `USER app` after installing dependencies.

**Controls:** `CIS-DOCKER-1.6:4.1`, `SOC2:CC6.1`, `NIST-800-53:AC-6`


### `DOCKER-003` — Mutable base image tag

**Severity** medium · **Category** compliance

`latest` or an implicit tag resolves to different content on every build, so the same commit can produce different images.

**Remediation:** Pin the base image to a specific version tag and update it deliberately.

**Controls:** `SOC2:CC8.1`, `ISO27001:A.14.2`


### `DOCKER-006` — ADD is used to fetch a remote URL

**Severity** medium · **Category** security

ADD downloads URLs without integrity verification and can unpack archives unexpectedly.

**Remediation:** Use `ADD`/`COPY` from the build context and verify checksums with `RUN curl -fsSL ... && sha256sum -c`.

**Controls:** `SOC2:CC6.7`


### `DOCKER-002` — Image defines no HEALTHCHECK

**Severity** low · **Category** reliability

Without a health check the runtime cannot detect a wedged process and will keep routing traffic to it.

**Remediation:** Add `HEALTHCHECK --interval=30s CMD curl -f http://localhost/health || exit 1` (or a native health probe).


### `DOCKER-004` — Base image is not pinned by digest

**Severity** low · **Category** compliance

Even version tags can be re-pushed by the registry owner; digests are immutable.

**Remediation:** Pin base images to `image:tag@sha256:<digest>` and refresh them with an automated dependency bot.

**Controls:** `SOC2:CC8.1`


### `DOCKER-007` — Package install leaves build cache in the image

**Severity** low · **Category** cost

Apt caches add tens of megabytes per layer, slowing pulls and increasing registry and egress spend.

**Remediation:** Combine install and cleanup in one RUN: `apt-get update && apt-get install -y --no-install-recommends pkg && rm -rf /var/lib/apt/lists/*`.


</details>

## Compliance frameworks

| Key | Framework | Publisher |
| --- | --- | --- |
| `CIS-AWS-1.5` | CIS Amazon Web Services Foundations Benchmark v1.5 | Center for Internet Security |
| `CIS-K8S-1.8` | CIS Kubernetes Benchmark v1.8 | Center for Internet Security |
| `CIS-DOCKER-1.6` | CIS Docker Benchmark v1.6 | Center for Internet Security |
| `SOC2` | AICPA SOC 2 Trust Services Criteria (2017, revised 2022) | AICPA |
| `ISO27001` | ISO/IEC 27001:2022 Annex A controls | ISO/IEC |
| `NIST-800-53` | NIST SP 800-53 Rev. 5 security controls | NIST |
