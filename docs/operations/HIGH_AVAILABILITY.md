# High Availability Deployment Guide

This guide covers deploying Gatekeeper in a highly available (HA) configuration for production workloads requiring 99.9%+ uptime.

## Architecture Overview

### Components

1. **Gatekeeper Application**: Stateless ASP.NET Core containers (3+ replicas)
2. **PostgreSQL**: Primary/replica or managed service (AWS RDS, Azure Database)
3. **Redis**: Redis Cluster or Redis Sentinel for caching and session storage
4. **Load Balancer**: Layer 7 (HTTP) load balancer with TLS termination

```
┌─────────────────────────────────────────────────┐
│         Load Balancer (HTTPS)                   │
│  - TLS Termination                              │
│  - Health Checks                                │
│  - Session Affinity (optional)                  │
└───────────┬─────────────────────────────────────┘
            │
    ┌───────┴────────┬─────────────┬──────────────┐
    │                │             │              │
┌───▼───┐        ┌───▼───┐     ┌───▼───┐    ┌────▼────┐
│ Gk-1  │        │ Gk-2  │     │ Gk-3  │    │  Gk-N   │
└───┬───┘        └───┬───┘     └───┬───┘    └────┬────┘
    │                │             │              │
    └────────────────┴─────────────┴──────────────┘
                     │
         ┌───────────┴───────────┐
         │                       │
    ┌────▼─────┐         ┌───────▼──────┐
    │PostgreSQL│         │Redis Cluster │
    │  Primary │         │   (3 nodes)  │
    │  Replica │         └──────────────┘
    └──────────┘
```

## Session Management Strategies

### Option 1: Sticky Sessions (Recommended for Simplicity)

**Pros:**
- Simple load balancer configuration
- Lower Redis traffic
- Session data can be cached in-memory per pod

**Cons:**
- Uneven load distribution during pod restarts
- Session loss if pod crashes (mitigated by Redis backup)

**Configuration:**
```yaml
# Kubernetes Ingress with sticky sessions
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: gatekeeper
  annotations:
    nginx.ingress.kubernetes.io/affinity: "cookie"
    nginx.ingress.kubernetes.io/session-cookie-name: "gk_route"
    nginx.ingress.kubernetes.io/session-cookie-max-age: "3600"
spec:
  rules:
    - host: auth.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: gatekeeper
                port:
                  number: 80
```

### Option 2: Distributed Sessions (Recommended for True HA)

**Pros:**
- No session loss on pod failure
- Uniform load distribution
- Horizontal scaling without disruption

**Cons:**
- Higher Redis load
- Slight latency increase (network round-trip)

**Configuration:**
```csharp
// appsettings.Production.json
{
  "GATEKEEPER": {
    "Redis": {
      "ConnectionString": "redis-cluster:6379,password=secret,ssl=true"
    },
    "Sessions": {
      "Storage": "Redis",  // Options: InMemory, Redis, Database
      "SlidingExpiration": true
    }
  }
}
```

## Load Balancer Configuration

### Health Check Endpoint

Gatekeeper exposes `/health` for load balancer health checks:

```bash
curl https://auth.example.com/health
# Response: {"status": "Healthy", "checks": {...}}
```

**Load Balancer Health Check Settings:**
- **Path**: `/health`
- **Interval**: 10 seconds
- **Timeout**: 5 seconds
- **Unhealthy Threshold**: 2 consecutive failures
- **Healthy Threshold**: 2 consecutive successes

### TLS Termination

**Recommended**: Terminate TLS at the load balancer for performance.

```yaml
# AWS ALB Listener
Listeners:
  - Protocol: HTTPS
    Port: 443
    Certificates:
      - CertificateArn: arn:aws:acm:us-east-1:123456789012:certificate/abc-123
    DefaultActions:
      - Type: forward
        TargetGroupArn: arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/gatekeeper/abc123
```

**Alternative**: End-to-end TLS (terminate at pods) for compliance requirements.

## PostgreSQL High Availability

### Option 1: Managed Service (Recommended)

- **AWS RDS**: Multi-AZ deployment with automatic failover
- **Azure Database for PostgreSQL**: Zone-redundant HA
- **Google Cloud SQL**: Regional replicas with automatic failover

**Connection String with Failover:**
```
Host=primary.rds.amazonaws.com,replica.rds.amazonaws.com;Port=5432;Database=gatekeeper;Username=app;Password=secret;Target Session Attributes=read-write
```

### Option 2: Self-Managed with Patroni

Use Patroni + etcd for PostgreSQL cluster management:

```yaml
# docker-compose-ha.yml
services:
  postgres-primary:
    image: postgres:16
    environment:
      PATRONI_SCOPE: gatekeeper
      PATRONI_NAME: postgres1
      PATRONI_RESTAPI_CONNECT_ADDRESS: postgres-primary:8008

  postgres-replica:
    image: postgres:16
    environment:
      PATRONI_SCOPE: gatekeeper
      PATRONI_NAME: postgres2
      PATRONI_RESTAPI_CONNECT_ADDRESS: postgres-replica:8008

  etcd:
    image: quay.io/coreos/etcd:v3.5
```

## Redis High Availability

### Redis Sentinel (3+ Nodes)

```yaml
# docker-compose-redis-ha.yml
services:
  redis-master:
    image: redis:7-alpine
    command: redis-server --appendonly yes

  redis-replica-1:
    image: redis:7-alpine
    command: redis-server --replicaof redis-master 6379

  redis-sentinel-1:
    image: redis:7-alpine
    command: redis-sentinel /etc/redis/sentinel.conf
```

**Connection String:**
```
GATEKEEPER__Redis__ConnectionString=redis-sentinel-1:26379,redis-sentinel-2:26379,redis-sentinel-3:26379,serviceName=mymaster
```

### Redis Cluster (Production Scale)

For >100k active sessions:

```yaml
# Redis Cluster with 6 nodes (3 primary + 3 replicas)
redis-cli --cluster create \
  node1:6379 node2:6379 node3:6379 \
  node4:6379 node5:6379 node6:6379 \
  --cluster-replicas 1
```

## Kubernetes Deployment Example

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: gatekeeper
spec:
  replicas: 3
  strategy:
    type: RollingUpdate
    rollingUpdate:
      maxSurge: 1
      maxUnavailable: 0
  selector:
    matchLabels:
      app: gatekeeper
  template:
    metadata:
      labels:
        app: gatekeeper
    spec:
      affinity:
        podAntiAffinity:
          preferredDuringSchedulingIgnoredDuringExecution:
            - weight: 100
              podAffinityTerm:
                labelSelector:
                  matchExpressions:
                    - key: app
                      operator: In
                      values:
                        - gatekeeper
                topologyKey: kubernetes.io/hostname
      containers:
        - name: gatekeeper
          image: gatekeeper:latest
          ports:
            - containerPort: 80
              name: http
          env:
            - name: GATEKEEPER__Database__ConnectionString
              valueFrom:
                secretKeyRef:
                  name: gatekeeper-secrets
                  key: database-url
            - name: GATEKEEPER__Redis__ConnectionString
              valueFrom:
                secretKeyRef:
                  name: gatekeeper-secrets
                  key: redis-url
            - name: GATEKEEPER__Security__KeyEncryptionKey
              valueFrom:
                secretKeyRef:
                  name: gatekeeper-secrets
                  key: kek
          livenessProbe:
            httpGet:
              path: /health
              port: 80
            initialDelaySeconds: 30
            periodSeconds: 10
          readinessProbe:
            httpGet:
              path: /health
              port: 80
            initialDelaySeconds: 10
            periodSeconds: 5
          resources:
            requests:
              memory: "512Mi"
              cpu: "500m"
            limits:
              memory: "1Gi"
              cpu: "1000m"
---
apiVersion: v1
kind: Service
metadata:
  name: gatekeeper
spec:
  type: ClusterIP
  ports:
    - port: 80
      targetPort: 80
      protocol: TCP
  selector:
    app: gatekeeper
```

## Monitoring & Alerting

Enable Prometheus metrics scraping:

```yaml
apiVersion: v1
kind: Service
metadata:
  name: gatekeeper-metrics
  annotations:
    prometheus.io/scrape: "true"
    prometheus.io/port: "80"
    prometheus.io/path: "/metrics"
spec:
  selector:
    app: gatekeeper
  ports:
    - port: 80
      name: metrics
```

## Disaster Recovery

### Recovery Time Objectives (RTO)

- **Database Failure**: < 2 minutes (automatic failover with managed services)
- **Redis Failure**: < 1 minute (sessions revalidated from PostgreSQL)
- **Pod Crash**: < 30 seconds (Kubernetes self-healing)
- **Complete Region Outage**: < 15 minutes (manual failover to DR region)

### Recovery Point Objectives (RPO)

- **Database**: < 1 minute (continuous replication)
- **Redis**: Acceptable session loss (re-authentication required)
- **Application Secrets**: Zero loss (encrypted backups)

## Cost Optimization

### Horizontal Pod Autoscaler

```yaml
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: gatekeeper
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: gatekeeper
  minReplicas: 3
  maxReplicas: 20
  metrics:
    - type: Resource
      resource:
        name: cpu
        target:
          type: Utilization
          averageUtilization: 70
    - type: Resource
      resource:
        name: memory
        target:
          type: Utilization
          averageUtilization: 80
```

### Scheduled Scaling

Scale down during off-peak hours:

```yaml
# CronJob to scale down at night (dev/staging only)
apiVersion: batch/v1
kind: CronJob
metadata:
  name: scale-down-gatekeeper
spec:
  schedule: "0 22 * * *"  # 10 PM UTC
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: kubectl
              image: bitnami/kubectl
              command:
                - kubectl
                - scale
                - deployment/gatekeeper
                - --replicas=1
```

## Troubleshooting

### Session Loss After Deploy

**Symptom**: Users logged out after pod restart

**Cause**: Sticky sessions with in-memory storage

**Fix**: Switch to distributed Redis sessions

### Uneven Load Distribution

**Symptom**: Some pods at 90% CPU, others at 20%

**Cause**: Sticky sessions causing imbalance

**Fix**: Reduce session cookie max-age or use distributed sessions

### Database Connection Exhaustion

**Symptom**: "Too many connections" errors

**Cause**: Each pod opens N connections; 10 pods × 100 connections = 1000

**Fix**: Connection pooling configuration:

```json
{
  "GATEKEEPER": {
    "Database": {
      "ConnectionString": "...;Maximum Pool Size=20;..."
    }
  }
}
```

**PostgreSQL Config:**
```conf
max_connections = 500
shared_buffers = 2GB
```
