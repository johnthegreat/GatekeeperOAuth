import { GatekeeperApiClient, NotFoundError } from "../src/apiClient";
import http from "http";

function createMockServer(handler: (req: http.IncomingMessage, res: http.ServerResponse) => void): Promise<{ server: http.Server; url: string }> {
    return new Promise((resolve) => {
        const server = http.createServer(handler);
        server.listen(0, () => {
            const address = server.address() as { port: number };
            resolve({ server, url: `http://localhost:${address.port}` });
        });
    });
}

describe("GatekeeperApiClient", () => {
    describe("Clients", () => {
        it("should create a client", async () => {
            const { server, url } = await createMockServer((req, res) => {
                expect(req.headers["x-api-key"]).toBe("test-key");
                expect(req.headers["content-type"]).toBe("application/json");
                res.writeHead(201, { "Content-Type": "application/json" });
                res.end(JSON.stringify({
                    client: {
                        Id: "client-1",
                        ClientId: "my-client",
                        ClientName: "Test",
                        ClientType: "Confidential",
                        IsActive: true,
                    },
                    secret: "secret-value",
                }));
            });

            try {
                const client = new GatekeeperApiClient({ apiUrl: url, apiKey: "test-key" });
                const result = await client.createClient({ ClientName: "Test", ClientType: "Confidential" });
                expect(result.client.Id).toBe("client-1");
                expect(result.secret).toBe("secret-value");
            } finally {
                server.close();
            }
        });

        it("should get a client", async () => {
            const { server, url } = await createMockServer((req, res) => {
                res.writeHead(200, { "Content-Type": "application/json" });
                res.end(JSON.stringify({
                    Id: "client-1",
                    ClientName: "Test",
                    ClientType: "Confidential",
                    IsActive: true,
                }));
            });

            try {
                const client = new GatekeeperApiClient({ apiUrl: url, apiKey: "test-key" });
                const result = await client.getClient("client-1");
                expect(result.ClientName).toBe("Test");
            } finally {
                server.close();
            }
        });

        it("should throw NotFoundError on 404", async () => {
            const { server, url } = await createMockServer((req, res) => {
                res.writeHead(404);
                res.end();
            });

            try {
                const client = new GatekeeperApiClient({ apiUrl: url, apiKey: "test-key" });
                await expect(client.getClient("missing")).rejects.toThrow(NotFoundError);
            } finally {
                server.close();
            }
        });

        it("should throw on 401", async () => {
            const { server, url } = await createMockServer((req, res) => {
                res.writeHead(401);
                res.end();
            });

            try {
                const client = new GatekeeperApiClient({ apiUrl: url, apiKey: "bad-key" });
                await expect(client.getClient("any")).rejects.toThrow("Unauthorized");
            } finally {
                server.close();
            }
        });

        it("should throw on 403", async () => {
            const { server, url } = await createMockServer((req, res) => {
                res.writeHead(403);
                res.end();
            });

            try {
                const client = new GatekeeperApiClient({ apiUrl: url, apiKey: "key" });
                await expect(client.getClient("any")).rejects.toThrow("Forbidden");
            } finally {
                server.close();
            }
        });

        it("should delete a client", async () => {
            const { server, url } = await createMockServer((req, res) => {
                expect(req.method).toBe("DELETE");
                res.writeHead(204);
                res.end();
            });

            try {
                const client = new GatekeeperApiClient({ apiUrl: url, apiKey: "test-key" });
                await client.deleteClient("client-1");
            } finally {
                server.close();
            }
        });
    });

    describe("Users", () => {
        it("should create a user", async () => {
            const { server, url } = await createMockServer((req, res) => {
                res.writeHead(201, { "Content-Type": "application/json" });
                res.end(JSON.stringify({
                    Id: "user-1",
                    Username: "testuser",
                    Email: "test@example.com",
                    IsActive: true,
                    Status: "Active",
                }));
            });

            try {
                const client = new GatekeeperApiClient({ apiUrl: url, apiKey: "test-key" });
                const result = await client.createUser({ Username: "testuser", Email: "test@example.com", Password: "pw" });
                expect(result.Id).toBe("user-1");
                expect(result.Username).toBe("testuser");
            } finally {
                server.close();
            }
        });
    });

    describe("Roles", () => {
        it("should create a role", async () => {
            const { server, url } = await createMockServer((req, res) => {
                res.writeHead(201, { "Content-Type": "application/json" });
                res.end(JSON.stringify({
                    Id: "role-1",
                    Name: "admin",
                    IsActive: true,
                    Permissions: [],
                }));
            });

            try {
                const client = new GatekeeperApiClient({ apiUrl: url, apiKey: "test-key" });
                const result = await client.createRole({ Name: "admin" });
                expect(result.Name).toBe("admin");
            } finally {
                server.close();
            }
        });
    });

    describe("Scopes", () => {
        it("should get a scope", async () => {
            const { server, url } = await createMockServer((req, res) => {
                res.writeHead(200, { "Content-Type": "application/json" });
                res.end(JSON.stringify({
                    Id: "scope-1",
                    Name: "openid",
                    DisplayName: "OpenID",
                    IsStandard: true,
                    IsActive: true,
                }));
            });

            try {
                const client = new GatekeeperApiClient({ apiUrl: url, apiKey: "test-key" });
                const result = await client.getScope("scope-1");
                expect(result.Name).toBe("openid");
                expect(result.IsStandard).toBe(true);
            } finally {
                server.close();
            }
        });
    });

    describe("Identity Providers", () => {
        it("should create an identity provider", async () => {
            const { server, url } = await createMockServer((req, res) => {
                res.writeHead(201, { "Content-Type": "application/json" });
                res.end(JSON.stringify({
                    Id: "idp-1",
                    Name: "google",
                    DisplayName: "Google",
                    ProviderType: "Google",
                    IsActive: true,
                    IsAutoLinkEnabled: true,
                    Configuration: "{}",
                }));
            });

            try {
                const client = new GatekeeperApiClient({ apiUrl: url, apiKey: "test-key" });
                const result = await client.createIdentityProvider({
                    Name: "google",
                    ProviderType: "Google",
                    IsAutoLinkEnabled: true,
                    Configuration: "{}",
                });
                expect(result.ProviderType).toBe("Google");
            } finally {
                server.close();
            }
        });
    });

    describe("Error handling", () => {
        it("should throw on 500", async () => {
            const { server, url } = await createMockServer((req, res) => {
                res.writeHead(500);
                res.end("internal error");
            });

            try {
                const client = new GatekeeperApiClient({ apiUrl: url, apiKey: "test-key" });
                await expect(client.getClient("any")).rejects.toThrow("API error 500");
            } finally {
                server.close();
            }
        });

        it("should include tenant header when configured", async () => {
            const { server, url } = await createMockServer((req, res) => {
                expect(req.headers["x-tenant-id"]).toBe("my-tenant");
                res.writeHead(200, { "Content-Type": "application/json" });
                res.end(JSON.stringify({ Id: "1", Name: "test" }));
            });

            try {
                const client = new GatekeeperApiClient({ apiUrl: url, apiKey: "key", tenantId: "my-tenant" });
                await client.getRole("1");
            } finally {
                server.close();
            }
        });
    });
});
