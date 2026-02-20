import * as pulumi from "@pulumi/pulumi";
import { GatekeeperApiClient, NotFoundError } from "./apiClient";
import { getConfigFromEnv } from "./provider";

interface GatekeeperIdentityProviderInputs {
    name: string;
    displayName?: string;
    providerType: string;
    isAutoLinkEnabled?: boolean;
    configuration: string;
    claimMappings?: string;
}

const idpProvider: pulumi.dynamic.ResourceProvider = {
    async create(inputs: GatekeeperIdentityProviderInputs) {
        const api = new GatekeeperApiClient(getConfigFromEnv());
        const result = await api.createIdentityProvider({
            Name: inputs.name,
            DisplayName: inputs.displayName,
            ProviderType: inputs.providerType,
            IsAutoLinkEnabled: inputs.isAutoLinkEnabled ?? false,
            Configuration: inputs.configuration,
            ClaimMappings: inputs.claimMappings,
        });
        return {
            id: result.Id,
            outs: { ...inputs, isActive: result.IsActive },
        };
    },

    async read(id: string, props: Record<string, unknown>) {
        const api = new GatekeeperApiClient(getConfigFromEnv());
        try {
            const result = await api.getIdentityProvider(id);
            return {
                id,
                props: {
                    ...props,
                    name: result.Name,
                    displayName: result.DisplayName,
                    providerType: result.ProviderType,
                    isActive: result.IsActive,
                    isAutoLinkEnabled: result.IsAutoLinkEnabled,
                    configuration: result.Configuration,
                    claimMappings: result.ClaimMappings,
                },
            };
        } catch (e) {
            if (e instanceof NotFoundError) return { id, props: {} };
            throw e;
        }
    },

    async update(id: string, _olds: GatekeeperIdentityProviderInputs, news: GatekeeperIdentityProviderInputs) {
        const api = new GatekeeperApiClient(getConfigFromEnv());
        const result = await api.updateIdentityProvider(id, {
            DisplayName: news.displayName,
            IsAutoLinkEnabled: news.isAutoLinkEnabled,
            Configuration: news.configuration,
            ClaimMappings: news.claimMappings,
        });
        return { outs: { ...news, isActive: result.IsActive } };
    },

    async delete(id: string) {
        const api = new GatekeeperApiClient(getConfigFromEnv());
        try { await api.deleteIdentityProvider(id); } catch (e) { if (!(e instanceof NotFoundError)) throw e; }
    },
};

export class GatekeeperIdentityProvider extends pulumi.dynamic.Resource {
    public readonly isActive!: pulumi.Output<boolean>;

    constructor(name: string, args: GatekeeperIdentityProviderInputs, opts?: pulumi.CustomResourceOptions) {
        super(idpProvider, name, {
            ...args,
            isActive: undefined,
        }, opts);
    }
}
