import * as pulumi from "@pulumi/pulumi";
import { GatekeeperApiClient, NotFoundError } from "./apiClient";
import { getConfigFromEnv } from "./provider";

interface GatekeeperScopeInputs {
    name: string;
    displayName?: string;
    description?: string;
    isStandard?: boolean;
    claims?: string;
}

const scopeProvider: pulumi.dynamic.ResourceProvider = {
    async create(inputs: GatekeeperScopeInputs) {
        const api = new GatekeeperApiClient(getConfigFromEnv());
        const result = await api.createScope({
            Name: inputs.name,
            DisplayName: inputs.displayName,
            Description: inputs.description,
            IsStandard: inputs.isStandard ?? false,
            Claims: inputs.claims,
        });
        return {
            id: result.Id,
            outs: { ...inputs, isActive: result.IsActive },
        };
    },

    async read(id: string, props: Record<string, unknown>) {
        const api = new GatekeeperApiClient(getConfigFromEnv());
        try {
            const result = await api.getScope(id);
            return {
                id,
                props: {
                    ...props,
                    name: result.Name,
                    displayName: result.DisplayName,
                    description: result.Description,
                    isStandard: result.IsStandard,
                    claims: result.Claims,
                    isActive: result.IsActive,
                },
            };
        } catch (e) {
            if (e instanceof NotFoundError) return { id, props: {} };
            throw e;
        }
    },

    async update(id: string, _olds: GatekeeperScopeInputs, news: GatekeeperScopeInputs) {
        const api = new GatekeeperApiClient(getConfigFromEnv());
        const result = await api.updateScope(id, {
            DisplayName: news.displayName,
            Description: news.description,
            Claims: news.claims,
        });
        return { outs: { ...news, isActive: result.IsActive } };
    },

    async delete(id: string) {
        const api = new GatekeeperApiClient(getConfigFromEnv());
        try { await api.deleteScope(id); } catch (e) { if (!(e instanceof NotFoundError)) throw e; }
    },
};

export class GatekeeperScope extends pulumi.dynamic.Resource {
    public readonly isActive!: pulumi.Output<boolean>;

    constructor(name: string, args: GatekeeperScopeInputs, opts?: pulumi.CustomResourceOptions) {
        super(scopeProvider, name, {
            ...args,
            isActive: undefined,
        }, opts);
    }
}
