# ── Build stage ──────────────────────────────────────────────────
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

# Copy solution and project files first (layer caching)
COPY Gatekeeper.slnx ./
COPY src/Gatekeeper.Cli/Gatekeeper.Cli.csproj src/Gatekeeper.Cli/
COPY src/Gatekeeper.Core/Gatekeeper.Core.csproj src/Gatekeeper.Core/
COPY src/Gatekeeper.Infrastructure/Gatekeeper.Infrastructure.csproj src/Gatekeeper.Infrastructure/
COPY src/Gatekeeper.Server/Gatekeeper.Server.csproj src/Gatekeeper.Server/

RUN dotnet restore Gatekeeper.slnx --runtime linux-x64

# Copy all source code and publish
COPY src/ src/
RUN dotnet publish src/Gatekeeper.Server/Gatekeeper.Server.csproj \
    --configuration Release \
    --runtime linux-x64 \
    --no-self-contained \
    --output /app/publish

# ── Runtime stage ────────────────────────────────────────────────
FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app

# Install curl for health checks and create non-root user
RUN apt-get update && apt-get install -y --no-install-recommends curl && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --gid 1000 gatekeeper && \
    useradd --uid 1000 --gid gatekeeper --shell /bin/false gatekeeper

COPY --from=build /app/publish .

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8080/health || exit 1

USER gatekeeper
ENTRYPOINT ["dotnet", "Gatekeeper.Server.dll"]
