import * as pulumi from "@pulumi/pulumi";
import { GatekeeperApiClient, NotFoundError } from "./apiClient";
import { getConfigFromEnv } from "./provider";

interface GatekeeperClientInputs {
    clientName: string;
    clientType: string;
    requireClientSecret?: boolean;
    requirePkce?: boolean;
    allowedGrantTypes?: string[];
    accessTokenLifetimeSeconds?: number;
    allowOfflineAccess?: boolean;
    description?: string;
}

const clientProvider: pulumi.dynamic.ResourceProvider = {
    async create(inputs: GatekeeperClientInputs) {
        const api = new GatekeeperApiClient(getConfigFromEnv());
        const resp = await api.createClient({
            ClientName: inputs.clientName,
            ClientType: inputs.clientType,
            RequireClientSecret: inputs.requireClientSecret ?? true,
            RequirePkce: inputs.requirePkce ?? false,
            AllowedGrantTypes: inputs.allowedGrantTypes,
            AccessTokenLifetimeSeconds: inputs.accessTokenLifetimeSeconds ?? 300,
            AllowOfflineAccess: inputs.allowOfflineAccess ?? false,
            Description: inputs.description,
        });
        return {
            id: resp.client.Id,
            outs: {
                ...inputs,
                clientId: resp.client.ClientId,
                clientSecret: resp.secret,
                isActive: resp.client.IsActive,
            },
        };
    },

    async read(id: string, props: Record<string, unknown>) {
        const api = new GatekeeperApiClient(getConfigFromEnv());
        try {
            const result = await api.getClient(id);
            return {
                id,
                props: {
                    ...props,
                    clientName: result.ClientName,
                    clientType: result.ClientType,
                    clientId: result.ClientId,
                    isActive: result.IsActive,
                    requireClientSecret: result.RequireClientSecret,
                    requirePkce: result.RequirePkce,
                    allowedGrantTypes: result.AllowedGrantTypes,
                    accessTokenLifetimeSeconds: result.AccessTokenLifetimeSeconds,
                    allowOfflineAccess: result.AllowOfflineAccess,
                    description: result.Description,
                },
            };
        } catch (e) {
            if (e instanceof NotFoundError) {
                return { id, props: {} };
            }
            throw e;
        }
    },

    async update(id: string, _olds: GatekeeperClientInputs, news: GatekeeperClientInputs) {
        const api = new GatekeeperApiClient(getConfigFromEnv());
        const result = await api.updateClient(id, {
            ClientName: news.clientName,
            AllowedGrantTypes: news.allowedGrantTypes,
            AccessTokenLifetimeSeconds: news.accessTokenLifetimeSeconds,
            AllowOfflineAccess: news.allowOfflineAccess,
            Description: news.description,
        });
        return {
            outs: {
                ...news,
                clientId: result.ClientId,
                isActive: result.IsActive,
            },
        };
    },

    async delete(id: string) {
        const api = new GatekeeperApiClient(getConfigFromEnv());
        try {
            await api.deleteClient(id);
        } catch (e) {
            if (!(e instanceof NotFoundError)) throw e;
        }
    },
};

export class GatekeeperClient extends pulumi.dynamic.Resource {
    public readonly clientId!: pulumi.Output<string>;
    public readonly clientSecret!: pulumi.Output<string>;
    public readonly isActive!: pulumi.Output<boolean>;

    constructor(name: string, args: GatekeeperClientInputs, opts?: pulumi.CustomResourceOptions) {
        super(clientProvider, name, {
            ...args,
            clientId: undefined,
            clientSecret: undefined,
            isActive: undefined,
        }, opts);
    }
}
