export interface GatekeeperClientConfig {
    apiUrl: string;
    apiKey: string;
    tenantId?: string;
}

export interface ApiClient {
    Id: string;
    ClientId: string;
    ClientName: string;
    ClientType: string;
    IsActive: boolean;
    RequireClientSecret: boolean;
    RequirePkce: boolean;
    AllowedGrantTypes: string[];
    AccessTokenLifetimeSeconds: number;
    RefreshTokenLifetimeSeconds?: number;
    AllowOfflineAccess: boolean;
    Description?: string;
}

export interface CreateClientResponse {
    client: ApiClient;
    secret: string;
}

export interface ApiUser {
    Id: string;
    Username: string;
    Email: string;
    EmailVerified: boolean;
    DisplayName?: string;
    Status: string;
    IsActive: boolean;
}

export interface ApiRole {
    Id: string;
    Name: string;
    DisplayName?: string;
    Description?: string;
    IsActive: boolean;
    Permissions: string[];
}

export interface ApiScope {
    Id: string;
    Name: string;
    DisplayName: string;
    Description?: string;
    IsStandard: boolean;
    Claims?: string;
    IsActive: boolean;
}

export interface ApiIdentityProvider {
    Id: string;
    Name: string;
    DisplayName: string;
    ProviderType: string;
    IsActive: boolean;
    IsAutoLinkEnabled: boolean;
    Configuration: string;
    ClaimMappings?: string;
}

export class GatekeeperApiClient {
    private baseUrl: string;
    private apiKey: string;
    private tenantId?: string;

    constructor(config: GatekeeperClientConfig) {
        this.baseUrl = config.apiUrl.replace(/\/$/, "");
        this.apiKey = config.apiKey;
        this.tenantId = config.tenantId;
    }

    private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
        const url = `${this.baseUrl}${path}`;
        const headers: Record<string, string> = {
            "X-Api-Key": this.apiKey,
            "Content-Type": "application/json",
            "Accept": "application/json",
        };
        if (this.tenantId) {
            headers["X-Tenant-Id"] = this.tenantId;
        }

        const options: RequestInit = { method, headers };
        if (body) {
            options.body = JSON.stringify(body);
        }

        let lastError: Error | undefined;
        for (let attempt = 0; attempt <= 3; attempt++) {
            if (attempt > 0) {
                await new Promise(r => setTimeout(r, 500 * Math.pow(2, attempt - 1)));
            }

            const resp = await fetch(url, options);

            if (resp.status === 429 || resp.status === 503) {
                lastError = new Error(`Server returned ${resp.status}`);
                continue;
            }

            if (resp.status === 404) {
                throw new NotFoundError(`Resource not found: ${path}`);
            }
            if (resp.status === 401) {
                throw new Error("Unauthorized: invalid or missing API key");
            }
            if (resp.status === 403) {
                throw new Error("Forbidden: insufficient permissions");
            }
            if (resp.status === 204) {
                return undefined as T;
            }
            if (!resp.ok) {
                const text = await resp.text();
                throw new Error(`API error ${resp.status}: ${text}`);
            }

            return await resp.json() as T;
        }

        throw lastError || new Error("Request failed after retries");
    }

    // Clients
    async createClient(req: Record<string, unknown>): Promise<CreateClientResponse> {
        return this.request<CreateClientResponse>("POST", "/api/v1/clients", req);
    }

    async getClient(id: string): Promise<ApiClient> {
        return this.request<ApiClient>("GET", `/api/v1/clients/${id}`);
    }

    async updateClient(id: string, req: Record<string, unknown>): Promise<ApiClient> {
        return this.request<ApiClient>("PUT", `/api/v1/clients/${id}`, req);
    }

    async deleteClient(id: string): Promise<void> {
        return this.request<void>("DELETE", `/api/v1/clients/${id}`);
    }

    // Users
    async createUser(req: Record<string, unknown>): Promise<ApiUser> {
        return this.request<ApiUser>("POST", "/api/v1/users", req);
    }

    async getUser(id: string): Promise<ApiUser> {
        return this.request<ApiUser>("GET", `/api/v1/users/${id}`);
    }

    async updateUser(id: string, req: Record<string, unknown>): Promise<ApiUser> {
        return this.request<ApiUser>("PUT", `/api/v1/users/${id}`, req);
    }

    async deleteUser(id: string): Promise<void> {
        return this.request<void>("DELETE", `/api/v1/users/${id}`);
    }

    // Roles
    async createRole(req: Record<string, unknown>): Promise<ApiRole> {
        return this.request<ApiRole>("POST", "/api/v1/roles", req);
    }

    async getRole(id: string): Promise<ApiRole> {
        return this.request<ApiRole>("GET", `/api/v1/roles/${id}`);
    }

    async updateRole(id: string, req: Record<string, unknown>): Promise<ApiRole> {
        return this.request<ApiRole>("PUT", `/api/v1/roles/${id}`, req);
    }

    async deleteRole(id: string): Promise<void> {
        return this.request<void>("DELETE", `/api/v1/roles/${id}`);
    }

    // Scopes
    async createScope(req: Record<string, unknown>): Promise<ApiScope> {
        return this.request<ApiScope>("POST", "/api/v1/scopes", req);
    }

    async getScope(id: string): Promise<ApiScope> {
        return this.request<ApiScope>("GET", `/api/v1/scopes/${id}`);
    }

    async updateScope(id: string, req: Record<string, unknown>): Promise<ApiScope> {
        return this.request<ApiScope>("PUT", `/api/v1/scopes/${id}`, req);
    }

    async deleteScope(id: string): Promise<void> {
        return this.request<void>("DELETE", `/api/v1/scopes/${id}`);
    }

    // Identity Providers
    async createIdentityProvider(req: Record<string, unknown>): Promise<ApiIdentityProvider> {
        return this.request<ApiIdentityProvider>("POST", "/api/v1/identity-providers", req);
    }

    async getIdentityProvider(id: string): Promise<ApiIdentityProvider> {
        return this.request<ApiIdentityProvider>("GET", `/api/v1/identity-providers/${id}`);
    }

    async updateIdentityProvider(id: string, req: Record<string, unknown>): Promise<ApiIdentityProvider> {
        return this.request<ApiIdentityProvider>("PUT", `/api/v1/identity-providers/${id}`, req);
    }

    async deleteIdentityProvider(id: string): Promise<void> {
        return this.request<void>("DELETE", `/api/v1/identity-providers/${id}`);
    }
}

export class NotFoundError extends Error {
    constructor(message: string) {
        super(message);
        this.name = "NotFoundError";
    }
}
