# Ground-Truth Dataset

Controlled S3 dataset used to compute Precision / Recall / F1 for the recon pipeline.

## Composition

Per fake-org (6 orgs × 15 provisioned buckets ≈ 90 real + 18 synthetic = **~108 ground-truth entries**):

| Variant         | Count | Expected state | Purpose |
|-----------------|-------|----------------|---------|
| `public_open`   | 2     | `EXPOSED`      | Must be detected as exposed (HTTP 200 + listable + readable) |
| `public_listable` | 2   | `MIXED`        | Listable but not readable (tests partial-access handling) |
| `forbidden_403` | 3     | `FORBIDDEN`    | Exists but blocked — tests distinction from NOT_FOUND |
| `predictable`   | 3     | `FORBIDDEN`    | Obvious names (`-backup`, `-prod`, `-dev`) — easy fuzzer hits |
| `medium`        | 3     | `FORBIDDEN`    | Plausible (`-backup-2023`, `-prod-db`, `-staging-v2`) — meaningful Recall signal |
| `hard_to_guess` | 2     | `FORBIDDEN`    | Random 16-hex suffix — should NOT be findable by fuzzing |
| `non_existent`  | 3*    | `NOT_FOUND`    | Synthetic (not provisioned) — for TN / FP accounting |

*Non-existent entries are generated deterministically by `register.py` and are never provisioned in AWS.

## Prerequisites

1. AWS account with permissions: `s3:*`, `iam:PassRole`, `tag:*`.
2. `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` exported (or an AWS profile on the machine).
3. Terraform ≥ 1.5.
4. MongoDB running and `MONGO_URI` set in `backend/.env`.
5. `boto3` installed (`pip install boto3`) for teardown straggler-check.

**Cost envelope**: ~$0.05–0.15/month while idle (empty buckets, a few tiny objects in the open ones).

## Provision

```bash
cd backend/evaluation/ground_truth/terraform
terraform init
terraform apply
```

Every resource is tagged `Project=osint-eval` + `AutoDestroy=true`.

## Register into MongoDB

```bash
cd backend
python -m evaluation.ground_truth.register --tf-dir evaluation/ground_truth/terraform
```

Seeds two collections:
- `ground_truth_buckets` — provisioned + synthetic non-existent entries.
- `ground_truth_orgs` — fake-org metadata.

## Seed the disclosed-findings corpus (one-time)

```bash
python -m evaluation.ground_truth.seed_disclosed
```

Populates `ground_truth_disclosed` with ~30 curated HackerOne / public-disclosure entries for real-world validation.

## Tear down

```bash
python -m evaluation.ground_truth.teardown --tf-dir evaluation/ground_truth/terraform --yes
```

After `terraform destroy`, the script scans S3 for any residual bucket tagged `Project=osint-eval` and exits non-zero if stragglers exist. Add `--purge-mongo` to also drop the registration collections.

## Threats to validity

- **Cross-contamination**: public buckets live in the real S3 namespace; third-party scanners may access them. The `run_suffix` variable randomizes bucket prefixes per run to minimize name collisions, but the `public_open` variant is intrinsically world-readable while provisioned.
- **Name predictability**: randomizing the org suffix makes the "predictable" variant harder than a real-world bucket named e.g. `acme-backup`. Recall on `predictable` is therefore an underestimate vs. real targets.
- **Cloudflare-fronted variant**: not provisioned in Step 1. Reserved for Step 4 (Stage-2 origin-discovery evaluation).
