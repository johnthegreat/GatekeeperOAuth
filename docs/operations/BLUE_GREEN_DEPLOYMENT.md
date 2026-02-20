# Blue-Green Deployment Guide

Zero-downtime deployment strategy for Gatekeeper OAuth server upgrades.

## Overview

Blue-green deployment maintains two identical production environments (Blue = current, Green = new). Traffic switches from Blue to Green atomically after validation, enabling instant rollback.

## Prerequisites

- Load balancer with instant traffic switching capability
- Shared PostgreSQL database (both environments)
- Shared Redis cluster (both environments)
- Container orchestration (Kubernetes recommended)

## Deployment Process

### Step 1: Prepare Green Environment

Deploy new version alongside existing Blue environment:

```bash
# Kubernetes example
kubectl apply -f deployment-green.yaml

# Verify green pods are ready
kubectl get pods -l app=gatekeeper,environment=green
```

**deployment-green.yaml:**
```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: gatekeeper-green
  labels:
    environment: green
spec:
  replicas: 3
  selector:
    matchLabels:
      app: gatekeeper
      environment: green
  template:
    metadata:
      labels:
        app: gatekeeper
        environment: green
    spec:
      containers:
        - name: gatekeeper
          image: gatekeeper:v2.0.0  # NEW VERSION
          # ... same config as blue
---
apiVersion: v1
kind: Service
metadata:
  name: gatekeeper-green
spec:
  selector:
    app: gatekeeper
    environment: green
  ports:
    - port: 80
```

### Step 2: Run Database Migrations

**CRITICAL**: Migrations must be backward-compatible with Blue environment.

```bash
# Connect to green pod
kubectl exec -it gatekeeper-green-xyz -- bash

# Run migrations (idempotent, safe to run multiple times)
dotnet ef database update --project src/Gatekeeper.Infrastructure

# Verify migration success
dotnet ef migrations list --project src/Gatekeeper.Infrastructure
```

**Migration Strategy:**

1. **Additive Changes Only** (v2.0 deploy):
   - Add new columns with NULL or default values
   - Add new tables
   - Add new indexes

2. **Deprecate in Next Release** (v2.1 plan):
   - Mark old columns as deprecated (add comments)
   - Stop writing to old columns in v2.0

3. **Remove in Later Release** (v2.2 execute):
   - Drop deprecated columns after all pods upgraded to v2.1+

**Example - Adding a new column safely:**

```csharp
// Migration: 20260216_AddUserPhoneNumber.cs
protected override void Up(MigrationBuilder migrationBuilder)
{
    migrationBuilder.AddColumn<string>(
        name: "PhoneNumber",
        table: "Users",
        type: "varchar(20)",
        nullable: true,  // CRITICAL: Must be nullable for backward compatibility
        defaultValue: null);

    migrationBuilder.CreateIndex(
        name: "IX_Users_PhoneNumber",
        table: "Users",
        column: "PhoneNumber");
}
```

### Step 3: Smoke Test Green Environment

Test green environment before switching traffic:

```bash
# Port-forward to green service
kubectl port-forward service/gatekeeper-green 8080:80

# Run smoke tests
curl http://localhost:8080/.well-known/openid-configuration
curl http://localhost:8080/health

# Test OAuth flow
./scripts/test-oauth-flow.sh http://localhost:8080
```

**Automated Smoke Tests:**

```yaml
# smoke-test-job.yaml
apiVersion: batch/v1
kind: Job
metadata:
  name: gatekeeper-green-smoke-test
spec:
  template:
    spec:
      containers:
        - name: smoke-test
          image: curlimages/curl
          command:
            - /bin/sh
            - -c
            - |
              set -e
              echo "Testing discovery endpoint..."
              curl -f http://gatekeeper-green/.well-known/openid-configuration

              echo "Testing health endpoint..."
              curl -f http://gatekeeper-green/health

              echo "Testing token endpoint..."
              curl -f -X POST http://gatekeeper-green/connect/token \
                -d "grant_type=client_credentials" \
                -d "client_id=test" \
                -d "client_secret=test" \
                -d "scope=openid"

              echo "All smoke tests passed!"
      restartPolicy: Never
  backoffLimit: 2
```

### Step 4: Switch Traffic to Green

Update load balancer / ingress to route to green:

**Kubernetes Ingress:**

```bash
# Update service selector to point to green
kubectl patch service gatekeeper -p '{"spec":{"selector":{"environment":"green"}}}'

# Or use Ingress weight-based routing for gradual rollout
kubectl patch ingress gatekeeper --type=json -p='[
  {
    "op": "replace",
    "path": "/spec/rules/0/http/paths/0/backend",
    "value": {
      "service": {
        "name": "gatekeeper-green",
        "port": {"number": 80}
      }
    }
  }
]'
```

**AWS ALB - Traffic Splitting (Canary):**

```bash
# Route 10% traffic to green, 90% to blue
aws elbv2 modify-rule \
  --rule-arn arn:aws:elasticloadbalancing:us-east-1:123:rule/app/gatekeeper/abc/xyz \
  --actions Type=forward,ForwardConfig='{
    "TargetGroups": [
      {"TargetGroupArn": "arn:...blue", "Weight": 90},
      {"TargetGroupArn": "arn:...green", "Weight": 10}
    ]
  }'

# Monitor for 15 minutes, then shift 100% to green
aws elbv2 modify-rule --rule-arn ... --actions Type=forward,TargetGroupArn=arn:...green
```

### Step 5: Monitor Green Environment

Watch metrics for 15-30 minutes after traffic switch:

```bash
# Watch error rates
kubectl logs -f deployment/gatekeeper-green | grep ERROR

# Monitor Prometheus metrics
# - Login success rate
# - Token issuance rate
# - HTTP 5xx error rate
# - Database connection errors

# Check application logs
kubectl logs -f -l app=gatekeeper,environment=green --tail=100
```

**Key Metrics to Monitor:**

| Metric | Threshold | Action if Exceeded |
|--------|-----------|-------------------|
| HTTP 5xx rate | > 1% | Immediate rollback |
| Login failure rate | > 2x baseline | Investigate, rollback if sustained |
| Token issuance errors | > 0.1% | Rollback |
| Database errors | > 0 | Rollback |
| Response time p95 | > 2x baseline | Investigate |

### Step 6A: Rollback (If Issues Detected)

Instant rollback to blue environment:

```bash
# Switch traffic back to blue
kubectl patch service gatekeeper -p '{"spec":{"selector":{"environment":"blue"}}}'

# Verify traffic restored
curl https://auth.example.com/.well-known/openid-configuration

# Delete green deployment
kubectl delete deployment gatekeeper-green

# Rollback database migration (if necessary)
dotnet ef database update PreviousMigrationName --project src/Gatekeeper.Infrastructure
```

**Database Rollback Considerations:**

- **Additive migrations** (new columns/tables): Safe to leave, blue ignores them
- **Schema changes** (renamed columns): Requires manual rollback SQL
- **Data migrations**: May need custom rollback script

### Step 6B: Complete Deployment (If Successful)

Tear down blue environment:

```bash
# Scale down blue deployment
kubectl scale deployment gatekeeper-blue --replicas=0

# Wait 24 hours, then delete
kubectl delete deployment gatekeeper-blue

# Update labels (green becomes the new blue for next deployment)
kubectl label deployment gatekeeper-green environment=blue --overwrite
kubectl label deployment gatekeeper-green environment-
```

## Advanced: Canary Deployment

Gradually shift traffic for risk mitigation:

```yaml
# Flagger CRD for automatic canary rollout
apiVersion: flagger.app/v1beta1
kind: Canary
metadata:
  name: gatekeeper
spec:
  targetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: gatekeeper
  service:
    port: 80
  analysis:
    interval: 1m
    threshold: 5
    maxWeight: 50
    stepWeight: 10
    metrics:
      - name: request-success-rate
        thresholdRange:
          min: 99
        interval: 1m
      - name: request-duration
        thresholdRange:
          max: 500
        interval: 1m
  webhooks:
    - name: load-test
      url: http://flagger-loadtester/
      metadata:
        cmd: "hey -z 1m -q 10 -c 2 http://gatekeeper/"
```

**Canary Rollout Timeline:**

| Time | Blue Traffic | Green Traffic | Action |
|------|--------------|---------------|--------|
| T+0 | 100% | 0% | Deploy green, run smoke tests |
| T+5m | 90% | 10% | Shift 10%, monitor |
| T+10m | 80% | 20% | Shift to 20% |
| T+15m | 70% | 30% | Shift to 30% |
| T+20m | 50% | 50% | Shift to 50% |
| T+30m | 0% | 100% | Complete rollout |

## Database Migration Best Practices

### ✅ Safe Migrations

```csharp
// ADD new nullable column
migrationBuilder.AddColumn<string>("NewColumn", "Users", nullable: true);

// ADD new table
migrationBuilder.CreateTable("NewFeature", ...);

// ADD new index
migrationBuilder.CreateIndex("IX_Users_Email", "Users", "Email");
```

### ❌ Unsafe Migrations (Requires Downtime or Multi-Step)

```csharp
// RENAME column (breaks blue environment)
migrationBuilder.RenameColumn("OldName", "Users", "NewName");

// DROP column (blue still reading it)
migrationBuilder.DropColumn("OldColumn", "Users");

// ALTER column (change type, NOT NULL constraint)
migrationBuilder.AlterColumn<int>("Age", "Users", nullable: false);  // DANGER
```

### Multi-Step Migration Strategy

**Step 1** (v2.0 - Additive):
```csharp
// Add new column
migrationBuilder.AddColumn<string>("EmailAddress", "Users", nullable: true);

// Backfill data (optional)
migrationBuilder.Sql("UPDATE Users SET EmailAddress = Email WHERE EmailAddress IS NULL");
```

**Step 2** (v2.1 - Transition):
```csharp
// Application code now writes to both Email and EmailAddress
// Reads from EmailAddress, falls back to Email
```

**Step 3** (v2.2 - Cleanup):
```csharp
// All pods upgraded, safe to drop old column
migrationBuilder.DropColumn("Email", "Users");
```

## Secrets Management During Deployment

### Rotating Secrets (e.g., Database Password)

**Problem**: Blue and green share the database, so credential rotation affects both.

**Solution**: Use dual-credential period:

```bash
# Step 1: Add new credential to database
psql -c "CREATE ROLE app_v2 WITH LOGIN PASSWORD 'newpassword'"
psql -c "GRANT ALL ON DATABASE gatekeeper TO app_v2"

# Step 2: Update green environment secret
kubectl create secret generic gatekeeper-secrets-green \
  --from-literal=database-url='...;Username=app_v2;Password=newpassword'

# Step 3: Deploy green with new credentials
kubectl apply -f deployment-green.yaml

# Step 4: After successful deployment, update blue to use new credentials
kubectl patch deployment gatekeeper-blue -p '...'

# Step 5: Revoke old credentials after 7 days
psql -c "DROP ROLE app"
```

## Testing Checklist

Before switching traffic to green:

- [ ] Smoke tests pass (discovery, health, token endpoint)
- [ ] Database migrations applied successfully
- [ ] No errors in green pod logs
- [ ] Metrics baseline established (login rate, token rate)
- [ ] Load balancer health checks passing
- [ ] Redis connectivity confirmed
- [ ] Database connectivity confirmed
- [ ] JWT signing working (verify with test token issuance)
- [ ] External IdP integration tested (if used)
- [ ] Rollback procedure documented and rehearsed

## Troubleshooting

### Issue: Green pods crash-looping after migration

**Cause**: Migration failed or schema mismatch

**Fix**:
```bash
# Check migration status
kubectl logs gatekeeper-green-xyz | grep Migration

# Manually run migration with verbose logging
kubectl exec -it gatekeeper-green-xyz -- dotnet ef database update --verbose
```

### Issue: 500 errors after traffic switch

**Cause**: Code incompatible with current database schema

**Fix**:
```bash
# Immediate rollback
kubectl patch service gatekeeper -p '{"spec":{"selector":{"environment":"blue"}}}'

# Review migration and application code for compatibility issues
```

### Issue: Sessions lost after deployment

**Cause**: Session storage not shared between blue and green

**Fix**: Ensure both environments connect to same Redis cluster:

```yaml
env:
  - name: GATEKEEPER__Redis__ConnectionString
    valueFrom:
      secretKeyRef:
        name: shared-redis-secret  # Same for both blue and green
        key: connection-string
```

## Automation with CI/CD

### GitHub Actions Example

```yaml
name: Blue-Green Deploy

on:
  push:
    tags:
      - 'v*'

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - name: Deploy Green
        run: kubectl apply -f k8s/deployment-green.yaml

      - name: Run Migrations
        run: kubectl exec deployment/gatekeeper-green -- dotnet ef database update

      - name: Smoke Tests
        run: kubectl apply -f k8s/smoke-test-job.yaml

      - name: Wait for Smoke Tests
        run: kubectl wait --for=condition=complete job/gatekeeper-green-smoke-test --timeout=5m

      - name: Switch Traffic
        run: kubectl patch service gatekeeper -p '{"spec":{"selector":{"environment":"green"}}}'

      - name: Monitor for 15 minutes
        run: ./scripts/monitor-deployment.sh 15

      - name: Promote Green to Blue
        if: success()
        run: kubectl label deployment gatekeeper-green environment=blue --overwrite

      - name: Rollback on Failure
        if: failure()
        run: kubectl patch service gatekeeper -p '{"spec":{"selector":{"environment":"blue"}}}'
```

## Further Reading

- [Kubernetes Rolling Updates](https://kubernetes.io/docs/tutorials/kubernetes-basics/update/update-intro/)
- [Database Migrations with Zero Downtime](https://www.braintreepayments.com/blog/safe-operations-for-high-volume-postgresql/)
- [AWS Blue/Green Deployment](https://docs.aws.amazon.com/whitepapers/latest/blue-green-deployments/welcome.html)
