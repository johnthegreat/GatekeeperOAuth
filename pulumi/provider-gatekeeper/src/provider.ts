import * as pulumi from "@pulumi/pulumi";

export interface GatekeeperConfig {
    apiUrl: string;
    apiKey: string;
    tenantId?: string;
}

let cachedConfig: GatekeeperConfig | undefined;

export function getConfig(): GatekeeperConfig {
    if (cachedConfig) {
        return cachedConfig;
    }

    const config = new pulumi.Config("gatekeeper");

    cachedConfig = {
        apiUrl: config.require("apiUrl") || process.env.GATEKEEPER_API_URL || "",
        apiKey: config.requireSecret("apiKey").toString() || process.env.GATEKEEPER_API_KEY || "",
        tenantId: config.get("tenantId") || process.env.GATEKEEPER_TENANT_ID,
    };

    return cachedConfig;
}

export function getConfigFromEnv(): GatekeeperConfig {
    return {
        apiUrl: process.env.GATEKEEPER_API_URL || "",
        apiKey: process.env.GATEKEEPER_API_KEY || "",
        tenantId: process.env.GATEKEEPER_TENANT_ID,
    };
}
