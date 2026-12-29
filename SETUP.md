# Setup runbook (Day 1)

Do these in order. Each step says what you should see.

## 1. Local profiles (WSL)
- `aws login --profile knock2 --region eu-north-1`
- `aws sts get-caller-identity --profile knock2` → shows the NEW account id
- `~/.aws/config`:
  ```
  [profile knock2-tf]
  region = eu-north-1
  credential_process = aws configure export-credentials --profile knock2 --format process
  ```

## 2. GitHub repo
Create `whos-knocking-v2`. **Public is recommended**: required reviewers on a
GitHub environment (the manual "approve before apply" gate) are only free on
public repos. Nothing secret is ever committed (gitleaks blocks it).

Push this folder, then create a branch for the decoy:
```
cd ~/whos-knocking-v2
git init -b main
git add .gitignore .tflint.hcl SETUP.md bootstrap policy .github
git commit -m "Pipeline, guardrail policies, bootstrap"
git remote add origin git@github.com:Princessx0x0/whos-knocking-v2.git
git push -u origin main
git switch -c decoy && git add infra && git commit -m "Decoy: Caddy on 80/443, logs to S3" 
```
(Don't push `decoy` yet.)

## 3. Bootstrap (laptop, local state, once)
```
cd bootstrap
terraform init
terraform plan     # expect: 13 to add
terraform apply
```
Note the three outputs.

## 4. GitHub settings
- Settings → Environments → New `production`
  - Required reviewers: you
  - Deployment branches and tags: Selected → `main`
- Settings → Secrets and variables → Actions → **Variables** (not secrets, none of these are secret):
  - `AWS_PLAN_ROLE_ARN`  = plan_role_arn output
  - `AWS_APPLY_ROLE_ARN` = apply_role_arn output
  - `TF_STATE_BUCKET`    = state_bucket output
  - `DECOY_DOMAIN`       = e.g. `knock.princessokafor.dev`
- Settings → Rules → Rulesets → New branch ruleset on `main`: require a pull
  request, require status check `static security checks`, block force pushes.

## 5. First deploy through the pipeline
- `git push -u origin decoy` → open a PR → watch **checks** then **plan + policy gate**
- Merge → the **apply** job waits for your approval → approve
- The job summary prints `decoy_ip`

## 6. DNS (Cloudflare)
A record: `knock` → `decoy_ip`, **DNS only (grey cloud)**.
Orange cloud would put Cloudflare in front, and every attacker would show up
as a Cloudflare IP. Don't touch the MX / mail records.

## 7. Check it's alive
- `curl -i http://<decoy_ip>/` → `404`, no `Server` header
- `curl -i https://knock.princessokafor.dev/` → `200 ok` (once the cert is issued)
- After ~10 min: `aws s3 ls s3://wk2-logs-<acct>/caddy/access/ --recursive --profile knock2`
- Shell on the box, no SSH: `aws ssm start-session --target <decoy_instance_id> --profile knock2`
