# OCBL475 - Audit a Google Cloud project (org policies, IAM, network, logging)

This lab is an audit: you only look, you change nothing (except enabling one API). Every block prints a result. Read the "what you should see" line under each block, that is the learning part: good finding or bad finding.

## Known lab traps/bugs (read first)

1. The lab's command for the default service account roles is wrong. It filters on PROJECT_ID-compute@developer.gserviceaccount.com, but the real account is PROJECT_NUMBER-compute@developer.gserviceaccount.com. The lab's version always prints an empty list, which looks like a "good finding" even when it is not. Task 3 below runs the lab's version and then the correct one.
2. Right after the Compute Engine API is enabled, the default service account takes a few seconds to appear. If you save its email too early the variable is empty and the keys command fails. Block 3B waits for it.
3. The audit logging command prints null (not an empty list) when no Data Access logs are configured. null is the bad finding.
4. The checker lags. If Check my progress fails, wait 30-60 seconds and click again.
5. Check the lab countdown, do not trust the advertised duration.

## Task 1. Setup

Nothing to edit. This saves your project ID and project number to files.

```bash
gcloud config get-value project > ~/project
gcloud projects describe `cat ~/project` --format='value(projectNumber)' > ~/projnum
export PROJECT_ID=`cat ~/project`
cat ~/project ~/projnum
```

You should see two lines: the project ID (qwiklabs-gcp-...) and a long number.

## Task 2. Discover Effective Organization Policies

Block 2A - allowed resource locations:

```bash
gcloud resource-manager org-policies describe gcp.resourceLocations --project=`cat ~/project` --effective --format=json | jq .
```

You should see a listPolicy with allowedValues. Short list of US/EU locations = good. Anything like asia or aws-ap-southeast-2 = bad.

Block 2B - show only the locations outside US and EU:

```bash
gcloud resource-manager org-policies describe gcp.resourceLocations --project=`cat ~/project` --effective --format=json | \
jq '.listPolicy.allowedValues[] | select(
  ( . | ascii_downcase | startswith("us") ) or
  ( . | ascii_downcase | startswith("europe") ) or
  ( . | ascii_downcase | startswith("eu") ) or
  . == "nam5" or
  . == "eur3" or
  . == "global"
  | not
)'
```

No output = good (only US/EU allowed). Any location printed = data residency violation.

Block 2C - service account key creation and VM external IPs:

```bash
gcloud resource-manager org-policies describe iam.disableServiceAccountKeyCreation --project=`cat ~/project` --effective --format=json | jq .
gcloud resource-manager org-policies describe compute.vmExternalIpAccess --project=`cat ~/project` --effective --format=json | jq .
```

First result: "enforced": true = good, empty booleanPolicy = critical finding (static keys can be created).
Second result: "allValues": "DENY" = good, "ALLOW" = significant finding (any VM can get a public IP).

Check my progress: Discover Effective Organization Policies

## Task 3. Audit IAM Policies and Service Accounts

Block 3A - enable Compute Engine, then check which roles the default service account got automatically:

```bash
gcloud services enable compute.googleapis.com
echo "--- lab version (filters on project ID, see trap 1) ---"
gcloud projects get-iam-policy `cat ~/project` --flatten="bindings[].members" --filter="bindings.members:serviceAccount:`cat ~/project`-compute@developer.gserviceaccount.com" --format=json | jq .
echo "--- correct version (filters on project number) ---"
gcloud projects get-iam-policy `cat ~/project` --flatten="bindings[].members" --filter="bindings.members:serviceAccount:`cat ~/projnum`-compute@developer.gserviceaccount.com" --format=json | jq .
```

The lab version prints []. Trust the second one: [] = good (automatic grants are blocked), roles/editor = bad (a compromised VM owns the project).

Block 3B - full IAM policy, service account list, and save the default service account email (waits until it exists):

```bash
gcloud projects get-iam-policy `cat ~/project` --format=json | jq .
gcloud iam service-accounts list --project=`cat ~/project`
for i in 1 2 3 4 5 6; do
  gcloud iam service-accounts list --project=`cat ~/project` --filter="displayName:'Compute Engine default service account'" --format="value(email)" > ~/gcesa
  [ -s ~/gcesa ] && break
  sleep 10
done
export GCE_SA_EMAIL=`cat ~/gcesa`
cat ~/gcesa
```

In the policy, look for basic roles (roles/owner, roles/editor, roles/viewer): few = good, many = bad. The last line must be an email ending in -compute@developer.gserviceaccount.com. If it is blank, wait 30 seconds and paste the block again.

Block 3C - look for user-managed keys on that service account:

```bash
gcloud iam service-accounts keys list --iam-account=`cat ~/gcesa` --project=`cat ~/project` --format=json | jq .
```

[] or only SYSTEM_MANAGED = good. Any "keyType": "USER_MANAGED" = critical finding (long-lived static key).

Check my progress: Audit IAM Policies and Service Accounts

## Task 4. Examine Resource, Network, and Logging Configurations

Block 4A - tags and firewall rules:

```bash
gcloud resource-manager tags bindings list --parent=//cloudresourcemanager.googleapis.com/projects/`cat ~/project` --format=json | jq .
gcloud compute firewall-rules list --project=`cat ~/project` --format=json | jq .
```

Tags: a list of bindings = good governance, [] = no tagging (weak governance, not a vulnerability).
Firewall: any rule with sourceRanges 0.0.0.0/0 on port 22 or 3389 (default-allow-ssh, default-allow-rdp) = critical finding.

Block 4B - enabled APIs, full list and then the short summary:

```bash
gcloud services list --project=`cat ~/project` --format=json | jq . | tail -20
gcloud services list --project=`cat ~/project` --format=json | jq -r '.[] | "\u001b[1;32m\(.state)\u001b[0m: \u001b[1;31m\(.config.title)\u001b[0m, \u001b[36m\(.config.documentation.summary | .[:50])\u001b[0m"'
```

You should see a colored list, one line per enabled API. Short list of APIs the project really uses = good. Long list with unused APIs = larger attack surface.

Block 4C - Data Access audit logs:

```bash
gcloud projects get-iam-policy `cat ~/project` --format=json | jq '.auditConfigs'
```

Entries with DATA_READ and DATA_WRITE = good. null or [] = critical finding (no record of who read or changed data).

Check my progress: Examine Resource and Logging Configurations

## Quiz

This lab has no quiz questions.
