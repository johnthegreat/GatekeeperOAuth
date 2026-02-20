import * as pulumi from "@pulumi/pulumi";
import { GatekeeperApiClient, NotFoundError } from "./apiClient";
import { getConfigFromEnv } from "./provider";

interface GatekeeperRoleInputs {
    name: string;
    displayName?: string;
    description?: string;
}

const roleProvider: pulumi.dynamic.ResourceProvider = {
    async create(inputs: GatekeeperRoleInputs) {
        const api = new GatekeeperApiClient(getConfigFromEnv());
        const result = await api.createRole({
            Name: inputs.name,
            DisplayName: inputs.displayName,
            Description: inputs.description,
        });
        return {
            id: result.Id,
            outs: { ...inputs, isActive: result.IsActive, permissions: result.Permissions },
        };
    },

    async read(id: string, props: Record<string, unknown>) {
        const api = new GatekeeperApiClient(getConfigFromEnv());
        try {
            const result = await api.getRole(id);
            return {
                id,
                props: {
                    ...props,
                    name: result.Name,
                    displayName: result.DisplayName,
                    description: result.Description,
                    isActive: result.IsActive,
                    permissions: result.Permissions,
                },
            };
        } catch (e) {
            if (e instanceof NotFoundError) return { id, props: {} };
            throw e;
        }
    },

    async update(id: string, _olds: GatekeeperRoleInputs, news: GatekeeperRoleInputs) {
        const api = new GatekeeperApiClient(getConfigFromEnv());
        const result = await api.updateRole(id, {
            Name: news.name,
            DisplayName: news.displayName,
            Description: news.description,
        });
        return { outs: { ...news, isActive: result.IsActive, permissions: result.Permissions } };
    },

    async delete(id: string) {
        const api = new GatekeeperApiClient(getConfigFromEnv());
        try { await api.deleteRole(id); } catch (e) { if (!(e instanceof NotFoundError)) throw e; }
    },
};

export class GatekeeperRole extends pulumi.dynamic.Resource {
    public readonly isActive!: pulumi.Output<boolean>;
    public readonly permissions!: pulumi.Output<string[]>;

    constructor(name: string, args: GatekeeperRoleInputs, opts?: pulumi.CustomResourceOptions) {
        super(roleProvider, name, {
            ...args,
            isActive: undefined,
            permissions: undefined,
        }, opts);
    }
}
