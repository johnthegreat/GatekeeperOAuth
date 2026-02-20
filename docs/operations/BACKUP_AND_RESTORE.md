# Backup and Restore Guide

Comprehensive backup and disaster recovery procedures for Gatekeeper OAuth server.

## Overview

Gatekeeper stores critical data in three locations:
1. **PostgreSQL** - User accounts, clients, tokens, audit logs
2. **Redis** - Active sessions, rate limiting counters (ephemeral)
3. **Environment Secrets** - Encryption keys, database credentials

## Backup Strategy

### RTO/RPO Targets

| Component | RPO (Data Loss) | RTO (Recovery Time) |
|-----------|-----------------|---------------------|
| PostgreSQL | < 5 minutes | < 15 minutes |
| Redis | Acceptable loss | < 5 minutes |
| Secrets | Zero loss | < 5 minutes |

## PostgreSQL Backup

### Automated Daily Backups

**pg_dump** (Logical Backup):

```bash
#!/bin/bash
# backup-postgres.sh

set -euo pipefail

BACKUP_DIR="/backups/postgres"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
BACKUP_FILE="$BACKUP_DIR/gatekeeper_$TIMESTAMP.sql.gz"

# Create backup directory
mkdir -p "$BACKUP_DIR"

# Perform backup
pg_dump \
  --host=postgres.example.com \
  --port=5432 \
  --username=backup_user \
  --dbname=gatekeeper \
  --format=plain \
  --compress=9 \
  --file="$BACKUP_FILE" \
  --verbose

# Verify backup file exists and is not empty
if [ ! -s "$BACKUP_FILE" ]; then
  echo "ERROR: Backup file is empty or does not exist"
  exit 1
fi

# Upload to S3
aws s3 cp "$BACKUP_FILE" "s3://gatekeeper-backups/postgres/$(basename $BACKUP_FILE)"

# Retention: Keep last 30 days locally, 90 days in S3
find "$BACKUP_DIR" -name "gatekeeper_*.sql.gz" -mtime +30 -delete

echo "Backup completed: $BACKUP_FILE"
```

**Cron Schedule:**

```cron
# Run daily at 2 AM UTC
0 2 * * * /usr/local/bin/backup-postgres.sh >> /var/log/postgres-backup.log 2>&1
```

### Continuous WAL Archiving (Point-in-Time Recovery)

**postgresql.conf:**

```conf
# Enable WAL archiving
wal_level = replica
archive_mode = on
archive_command = 'aws s3 cp %p s3://gatekeeper-backups/wal/%f'
archive_timeout = 300  # Force WAL rotation every 5 minutes
```

**Benefits:**
- Recovery to any point in time within retention window
- Minimal data loss (RPO < 5 minutes)
- Supports streaming replication

### Managed Service Backups

**AWS RDS:**

```bash
# Create manual snapshot
aws rds create-db-snapshot \
  --db-instance-identifier gatekeeper-prod \
  --db-snapshot-identifier gatekeeper-snapshot-$(date +%Y%m%d)

# Enable automated backups (retention: 7-35 days)
aws rds modify-db-instance \
  --db-instance-identifier gatekeeper-prod \
  --backup-retention-period 30 \
  --preferred-backup-window "02:00-03:00"
```

**Azure Database for PostgreSQL:**

```bash
# Automated backups enabled by default (7-35 days retention)
az postgres server update \
  --resource-group gatekeeper-rg \
  --name gatekeeper-prod \
  --backup-retention 30
```

## PostgreSQL Restore

### Full Database Restore

```bash
#!/bin/bash
# restore-postgres.sh

set -euo pipefail

BACKUP_FILE="$1"

if [ ! -f "$BACKUP_FILE" ]; then
  echo "ERROR: Backup file not found: $BACKUP_FILE"
  exit 1
fi

# Download from S3 if needed
if [[ "$BACKUP_FILE" == s3://* ]]; then
  LOCAL_FILE="/tmp/$(basename $BACKUP_FILE)"
  aws s3 cp "$BACKUP_FILE" "$LOCAL_FILE"
  BACKUP_FILE="$LOCAL_FILE"
fi

# Drop and recreate database (DESTRUCTIVE)
echo "WARNING: This will DELETE all data in the gatekeeper database!"
read -p "Are you sure? (yes/no): " confirm
if [ "$confirm" != "yes" ]; then
  echo "Restore cancelled"
  exit 0
fi

# Terminate active connections
psql -U postgres -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='gatekeeper' AND pid <> pg_backend_pid();"

# Drop and recreate
psql -U postgres -c "DROP DATABASE IF EXISTS gatekeeper;"
psql -U postgres -c "CREATE DATABASE gatekeeper OWNER app;"

# Restore from backup
gunzip -c "$BACKUP_FILE" | psql -U app -d gatekeeper -v ON_ERROR_STOP=1

echo "Restore completed successfully"
```

### Point-in-Time Recovery (PITR)

```bash
# Restore base backup
pg_basebackup -h postgres-primary -D /var/lib/postgresql/data -U replication -Fp -Xs -P

# Create recovery.signal file
touch /var/lib/postgresql/data/recovery.signal

# Configure recovery target
cat > /var/lib/postgresql/data/postgresql.auto.conf <<EOF
restore_command = 'aws s3 cp s3://gatekeeper-backups/wal/%f %p'
recovery_target_time = '2026-02-16 14:30:00 UTC'
recovery_target_action = 'promote'
EOF

# Start PostgreSQL (will replay WAL logs up to target time)
pg_ctl start
```

## Redis Backup

### AOF (Append-Only File) - Recommended

**redis.conf:**

```conf
# Enable AOF for durability
appendonly yes
appendfilename "appendonly.aof"

# Fsync strategy (tradeoff: performance vs durability)
appendfsync everysec  # Good balance: fsync every second

# AOF rewrite optimization
auto-aof-rewrite-percentage 100
auto-aof-rewrite-min-size 64mb
```

**Backup AOF:**

```bash
#!/bin/bash
# backup-redis.sh

REDIS_DIR="/var/lib/redis"
BACKUP_DIR="/backups/redis"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

# Trigger BGREWRITEAOF to compact AOF
redis-cli BGREWRITEAOF

# Wait for rewrite to complete
while [ "$(redis-cli INFO persistence | grep aof_rewrite_in_progress | cut -d: -f2 | tr -d '\r')" -eq "1" ]; do
  sleep 1
done

# Copy AOF file
cp "$REDIS_DIR/appendonly.aof" "$BACKUP_DIR/appendonly_$TIMESTAMP.aof"

# Upload to S3
aws s3 cp "$BACKUP_DIR/appendonly_$TIMESTAMP.aof" "s3://gatekeeper-backups/redis/"

# Retention: Keep last 7 days
find "$BACKUP_DIR" -name "appendonly_*.aof" -mtime +7 -delete
```

### RDB (Snapshot) - Alternative

**redis.conf:**

```conf
# Save snapshots at intervals
save 900 1      # After 900 sec (15 min) if at least 1 key changed
save 300 10     # After 300 sec (5 min) if at least 10 keys changed
save 60 10000   # After 60 sec if at least 10000 keys changed

dbfilename dump.rdb
dir /var/lib/redis
```

**Manual Snapshot:**

```bash
# Blocking save (use during maintenance window)
redis-cli SAVE

# Non-blocking background save
redis-cli BGSAVE

# Copy snapshot
cp /var/lib/redis/dump.rdb /backups/redis/dump_$(date +%Y%m%d_%H%M%S).rdb
```

### Redis Restore

```bash
# Stop Redis
systemctl stop redis

# Restore AOF or RDB file
cp /backups/redis/appendonly_20260216_020000.aof /var/lib/redis/appendonly.aof
# OR
cp /backups/redis/dump_20260216_020000.rdb /var/lib/redis/dump.rdb

# Set correct permissions
chown redis:redis /var/lib/redis/*

# Start Redis
systemctl start redis

# Verify data loaded
redis-cli INFO keyspace
```

**Note**: Session loss is acceptable for Redis. Users will be prompted to re-authenticate.

## Secrets Backup

### Key Encryption Key (KEK)

**CRITICAL**: The KEK encrypts all signing keys stored in the database. Loss = permanent data loss.

**Backup Procedure:**

```bash
# Export KEK to encrypted file
echo "$GATEKEEPER__Security__KeyEncryptionKey" | \
  openssl enc -aes-256-cbc -salt -pbkdf2 -out kek_backup.enc

# Store in multiple locations:
# 1. Hardware Security Module (HSM) - e.g., AWS CloudHSM
# 2. Offline USB drive in safe
# 3. Password manager (1Password, LastPass Enterprise)
# 4. Printed on paper, split using Shamir's Secret Sharing
```

**Restore Procedure:**

```bash
# Decrypt KEK
openssl enc -aes-256-cbc -d -pbkdf2 -in kek_backup.enc -out kek.txt

# Set environment variable
export GATEKEEPER__Security__KeyEncryptionKey=$(cat kek.txt)

# Verify signing keys can be decrypted
dotnet run --project tools/verify-kek
```

### Database Credentials

**Secure Storage Options:**

1. **HashiCorp Vault**:
```bash
# Store
vault kv put secret/gatekeeper/prod \
  db_password="supersecret" \
  kek="64char_hex_string"

# Retrieve
vault kv get -field=db_password secret/gatekeeper/prod
```

2. **AWS Secrets Manager**:
```bash
# Store
aws secretsmanager create-secret \
  --name gatekeeper/prod/database \
  --secret-string '{"username":"app","password":"secret"}'

# Retrieve
aws secretsmanager get-secret-value --secret-id gatekeeper/prod/database
```

3. **Kubernetes Secrets (encrypted at rest)**:
```bash
# Backup all secrets
kubectl get secrets -o yaml > secrets-backup.yaml

# Encrypt backup with age
age -r age1publickey... -o secrets-backup.yaml.age secrets-backup.yaml
rm secrets-backup.yaml

# Restore
age -d -i ~/.age/key.txt secrets-backup.yaml.age | kubectl apply -f -
```

## Disaster Recovery Scenarios

### Scenario 1: Database Corruption

**Symptoms**: Application errors, data inconsistencies

**Recovery**:
```bash
# 1. Stop application to prevent further corruption
kubectl scale deployment gatekeeper --replicas=0

# 2. Restore from most recent clean backup
./restore-postgres.sh s3://gatekeeper-backups/postgres/gatekeeper_20260216_020000.sql.gz

# 3. Restart application
kubectl scale deployment gatekeeper --replicas=3

# 4. Verify functionality
curl https://auth.example.com/.well-known/openid-configuration
```

**Data Loss**: Up to 24 hours (depends on backup schedule)

### Scenario 2: Complete Data Center Failure

**Symptoms**: All services unreachable

**Recovery**:
```bash
# 1. Provision infrastructure in new region
terraform apply -var="region=us-west-2"

# 2. Restore PostgreSQL from S3 backup
aws s3 cp s3://gatekeeper-backups/postgres/latest.sql.gz /tmp/
./restore-postgres.sh /tmp/latest.sql.gz

# 3. Deploy application
kubectl apply -f k8s/

# 4. Update DNS to point to new region
aws route53 change-resource-record-sets --hosted-zone-id Z123 --change-batch file://dns-failover.json

# 5. Verify service operational
curl https://auth.example.com/health
```

**RTO**: 30-60 minutes

### Scenario 3: Ransomware Attack

**Symptoms**: Files encrypted, ransom note

**Recovery**:
```bash
# 1. Isolate infected systems
# 2. Do NOT pay ransom
# 3. Restore from clean, offline backup (pre-infection)

# Identify last clean backup
aws s3 ls s3://gatekeeper-backups/postgres/ | grep "2026-02-15"

# Restore from clean backup
./restore-postgres.sh s3://gatekeeper-backups/postgres/gatekeeper_20260215_020000.sql.gz

# 4. Investigate infection vector, patch vulnerabilities
# 5. Deploy from clean images
```

### Scenario 4: Accidental Data Deletion

**Symptoms**: Admin accidentally drops table or deletes users

**Recovery (PITR)**:
```bash
# Restore to 5 minutes before deletion
pg_basebackup + WAL replay to 2026-02-16 14:25:00

# Verify data integrity
psql -c "SELECT COUNT(*) FROM users;"

# Promote to primary
touch /var/lib/postgresql/data/recovery.signal
```

## Testing Backup Validity

### Monthly Restore Test

```bash
#!/bin/bash
# test-backup-restore.sh

# 1. Create isolated test environment
docker run -d --name postgres-restore-test postgres:16

# 2. Restore latest backup
LATEST_BACKUP=$(aws s3 ls s3://gatekeeper-backups/postgres/ | tail -1 | awk '{print $4}')
aws s3 cp "s3://gatekeeper-backups/postgres/$LATEST_BACKUP" /tmp/
gunzip -c "/tmp/$LATEST_BACKUP" | docker exec -i postgres-restore-test psql -U postgres

# 3. Verify data integrity
docker exec postgres-restore-test psql -U postgres -d gatekeeper -c "SELECT COUNT(*) FROM users;" | grep -q "1000"
if [ $? -eq 0 ]; then
  echo "✅ Backup restore test PASSED"
else
  echo "❌ Backup restore test FAILED"
  exit 1
fi

# 4. Cleanup
docker stop postgres-restore-test
docker rm postgres-restore-test
```

**Schedule**: First Monday of each month

## Backup Monitoring

### Alert on Backup Failure

**Prometheus Alert:**

```yaml
- alert: BackupFailed
  expr: time() - gatekeeper_last_successful_backup_timestamp_seconds > 86400
  for: 1h
  labels:
    severity: critical
  annotations:
    summary: "Backup has not run successfully in 24 hours"
```

### Verify Backup Size

```bash
# Backup size should be within 20% of previous backup
CURRENT_SIZE=$(aws s3 ls s3://gatekeeper-backups/postgres/latest.sql.gz | awk '{print $3}')
PREVIOUS_SIZE=$(aws s3 ls s3://gatekeeper-backups/postgres/previous.sql.gz | awk '{print $3}')

DIFF=$(echo "scale=2; ($CURRENT_SIZE - $PREVIOUS_SIZE) / $PREVIOUS_SIZE * 100" | bc)

if (( $(echo "$DIFF > 20" | bc -l) )); then
  echo "⚠️  Backup size increased by $DIFF% - investigate"
fi
```

## Backup Encryption

### Encrypt Backups at Rest

```bash
# Encrypt with GPG
pg_dump gatekeeper | gzip | gpg --encrypt --recipient backup@example.com > backup.sql.gz.gpg

# Upload encrypted backup
aws s3 cp backup.sql.gz.gpg s3://gatekeeper-backups/postgres/

# Decrypt for restore
aws s3 cp s3://gatekeeper-backups/postgres/backup.sql.gz.gpg /tmp/
gpg --decrypt /tmp/backup.sql.gz.gpg | gunzip | psql -d gatekeeper
```

### S3 Bucket Encryption

```bash
# Enable default encryption
aws s3api put-bucket-encryption \
  --bucket gatekeeper-backups \
  --server-side-encryption-configuration '{
    "Rules": [{
      "ApplyServerSideEncryptionByDefault": {
        "SSEAlgorithm": "AES256"
      }
    }]
  }'
```

## Retention Policies

| Backup Type | Retention | Storage Location |
|-------------|-----------|------------------|
| PostgreSQL Daily | 30 days local, 90 days S3 | `/backups/postgres`, S3 Standard |
| PostgreSQL WAL | 7 days | S3 Standard |
| PostgreSQL Monthly | 12 months | S3 Glacier |
| Redis AOF | 7 days | S3 Standard |
| Secrets | Indefinite | Vault + Offline |

**Lifecycle Policy (S3):**

```json
{
  "Rules": [
    {
      "Id": "Move to Glacier after 90 days",
      "Status": "Enabled",
      "Transitions": [
        {
          "Days": 90,
          "StorageClass": "GLACIER"
        }
      ],
      "Expiration": {
        "Days": 365
      }
    }
  ]
}
```

## Compliance & Audit

### GDPR Right to Erasure

After deleting a user (GDPR request), backups still contain their data:

**Solution**: Tombstone approach

```sql
-- Instead of DELETE, mark as deleted
UPDATE users SET
  status = 'deleted',
  email = 'deleted_' || id || '@example.com',
  username = 'deleted_' || id,
  data_deleted_at = NOW()
WHERE id = '123';

-- Audit trail preserved, PII removed
```

### Audit Backup Access

```bash
# Enable S3 access logging
aws s3api put-bucket-logging \
  --bucket gatekeeper-backups \
  --bucket-logging-status file://logging-config.json

# Review access logs monthly
aws s3 ls s3://gatekeeper-backup-logs/
```

## Checklist

### Daily
- [ ] Verify automated PostgreSQL backup completed
- [ ] Check backup file size is within expected range
- [ ] Confirm backup uploaded to S3 successfully

### Weekly
- [ ] Review backup logs for errors
- [ ] Test backup download from S3

### Monthly
- [ ] Perform full restore test in isolated environment
- [ ] Verify secrets backup accessibility
- [ ] Review and update disaster recovery runbook

### Quarterly
- [ ] Test disaster recovery procedure end-to-end
- [ ] Review retention policies and adjust if needed
- [ ] Audit backup access logs

### Annually
- [ ] Conduct tabletop disaster recovery exercise
- [ ] Review and update RTO/RPO targets
- [ ] Test KEK recovery from offline storage
