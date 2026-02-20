import { GatekeeperClient, GatekeeperUser, GatekeeperRole, GatekeeperScope } from "@gatekeeper-oauth/pulumi-gatekeeper";

const client = new GatekeeperClient("backend-api", {
    clientName: "Backend API",
    clientType: "Confidential",
    requireClientSecret: true,
    allowedGrantTypes: ["client_credentials", "authorization_code"],
    accessTokenLifetimeSeconds: 3600,
});

const user = new GatekeeperUser("admin-user", {
    username: "admin@example.com",
    email: "admin@example.com",
    password: "SecurePassword123!",
    displayName: "Admin User",
});

const role = new GatekeeperRole("editor-role", {
    name: "editor",
    displayName: "Editor",
    description: "Can edit content",
});

const scope = new GatekeeperScope("documents-scope", {
    name: "read:documents",
    displayName: "Read Documents",
    isStandard: false,
    claims: "documents.read",
});

export const clientId = client.clientId;
export const clientSecret = client.clientSecret;
