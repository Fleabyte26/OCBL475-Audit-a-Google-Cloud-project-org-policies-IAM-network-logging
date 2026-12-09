# OCBL475 - Examine Organization Policies and Effective IAM Roles

This lab is an audit: you only look, you change nothing (except enabling one API). Every block prints a result. Read the "what you should see" line under each block, that is the learning part: good finding or bad finding.

## Known lab traps/bugs (read first)

1. The checker for Task 3 and Task 4 looks for the lab's exact command text, not the results. Rewritten versions of the same commands (same output) score 0 with "Please execute the commands to...". So Tasks 3 and 4 below are the lab's commands, character for character, including the PROJECT_ID and GCE_SA_EMAIL variables. Paste them exactly, do not edit them.
2. Because of trap 1, everything must run in the same terminal session. If the terminal reconnects, run the Task 1 block again before continuing.
3. The lab's command for the default service account roles is wrong. It filters on PROJECT_ID-compute@developer.gserviceaccount.com, but the real account is PROJECT_NUMBER-compute@developer.gserviceaccount.com. The lab's version always prints an empty list, which looks like a "good finding" even when it is not. Block 3B runs the correct version so you can see the real answer.
4. Right after the Compute Engine API is enabled, the default service account takes a few seconds to appear. If the GCE_SA_EMAIL line in Block 3C comes back blank, wait 30 seconds and paste Block 3C again.
5. The checker lags. If Check my progress fails, wait 30-60 seconds and click again.
6. Check the lab countdown, do not trust the advertised duration (it showed about 1h 30m, not 30 minutes).

## Task 1. Configure the environment

Nothing to edit.

```bash
export PROJECT_ID=$(gcloud config get-value project)
gcloud config get-value project > ~/project
gcloud projects describe `cat ~/project` --format='value(projectNumber)' > ~/projnum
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

These are the lab's exact commands (trap 1). Paste as is.

Block 3A - enable Compute Engine, then the lab's check of the default service account roles:

```bash
gcloud services enable compute.googleapis.com
gcloud projects get-iam-policy $PROJECT_ID --flatten="bindings[].members" --filter="bindings.members:serviceAccount:$PROJECT_ID-compute@developer.gserviceaccount.com" --format="value(bindings.role)" --format=json | jq .
```

You should see []. Do not trust it yet (trap 3).

Block 3B - the correct check, using the project number (not scored, this is the real audit answer):

```bash
gcloud projects get-iam-policy `cat ~/project` --flatten="bindings[].members" --filter="bindings.members:serviceAccount:`cat ~/projnum`-compute@developer.gserviceaccount.com" --format=json | jq .
```

[] = good (automatic grants are blocked). roles/editor = bad (a compromised VM owns the project).

Block 3C - full IAM policy, service account list, save the default service account email:

```bash
gcloud projects get-iam-policy $PROJECT_ID --format=json | jq .
gcloud iam service-accounts list --project=$PROJECT_ID
export GCE_SA_EMAIL=$(gcloud iam service-accounts list --project=$PROJECT_ID --filter="displayName:'Compute Engine default service account'" --format="value(email)")
env | grep GCE_SA_EMAIL
```

In the policy, look for basic roles (roles/owner, roles/editor, roles/viewer): few = good, many = bad. The last line must show GCE_SA_EMAIL= followed by an email ending in -compute@developer.gserviceaccount.com. If it is blank, wait 30 seconds and paste the block again.

Block 3D - look for user-managed keys on that service account:

```bash
gcloud iam service-accounts keys list --iam-account=$GCE_SA_EMAIL --project=$PROJECT_ID --format=json | jq .
```

[] or only SYSTEM_MANAGED = good. Any "keyType": "USER_MANAGED" = critical finding (long-lived static key).

Check my progress: Audit IAM Policies and Service Accounts

## Task 4. Examine Resource, Network, and Logging Configurations

These are the lab's exact commands (trap 1). Paste as is.

Block 4A - tags and firewall rules:

```bash
gcloud resource-manager tags bindings list --parent=//cloudresourcemanager.googleapis.com/projects/$PROJECT_ID --format=json | jq .
gcloud compute firewall-rules list --project=$PROJECT_ID --format=json | jq .
```

Tags: a list of bindings = good governance, [] = no tagging (weak governance, not a vulnerability).
Firewall: any rule with sourceRanges 0.0.0.0/0 on port 22 or 3389 (default-allow-ssh, default-allow-rdp) = critical finding.

Block 4B - enabled APIs, the full list (long, it scrolls) and then the short summary:

```bash
gcloud services list --project=$PROJECT_ID --format=json | jq .
gcloud services list --project=$PROJECT_ID --format=json | jq -r '.[] | "\u001b[1;32m\(.state)\u001b[0m: \u001b[1;31m\(.config.title)\u001b[0m, \u001b[36m\(.config.documentation.summary | .[:50])\u001b[0m"'
```

You should end with a colored list, one line per enabled API. Short list of APIs the project really uses = good. Long list with unused APIs (YouTube Analytics API, Maps Embed API...) = larger attack surface.

Block 4C - Data Access audit logs:

```bash
gcloud projects get-iam-policy $PROJECT_ID --format=json | jq '.auditConfigs'
```

Entries with DATA_READ and DATA_WRITE for each sensitive service = good. null or [] = critical finding (no record of who read or changed data). In the live run only storage.googleapis.com was covered.

Check my progress: Examine Resource and Logging Configurations

## Quiz

This lab has no quiz questions.
