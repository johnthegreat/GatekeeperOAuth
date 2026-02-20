import * as pulumi from "@pulumi/pulumi";
import { GatekeeperApiClient, NotFoundError } from "./apiClient";
import { getConfigFromEnv } from "./provider";

interface GatekeeperUserInputs {
    username: string;
    email: string;
    password: string;
    displayName?: string;
}

const userProvider: pulumi.dynamic.ResourceProvider = {
    async create(inputs: GatekeeperUserInputs) {
        const api = new GatekeeperApiClient(getConfigFromEnv());
        const result = await api.createUser({
            Username: inputs.username,
            Email: inputs.email,
            Password: inputs.password,
            DisplayName: inputs.displayName,
        });
        return {
            id: result.Id,
            outs: {
                ...inputs,
                status: result.Status,
                isActive: result.IsActive,
                emailVerified: result.EmailVerified,
            },
        };
    },

    async read(id: string, props: Record<string, unknown>) {
        const api = new GatekeeperApiClient(getConfigFromEnv());
        try {
            const result = await api.getUser(id);
            return {
                id,
                props: {
                    ...props,
                    username: result.Username,
                    email: result.Email,
                    displayName: result.DisplayName,
                    status: result.Status,
                    isActive: result.IsActive,
                    emailVerified: result.EmailVerified,
                },
            };
        } catch (e) {
            if (e instanceof NotFoundError) return { id, props: {} };
            throw e;
        }
    },

    async update(id: string, _olds: GatekeeperUserInputs, news: GatekeeperUserInputs) {
        const api = new GatekeeperApiClient(getConfigFromEnv());
        const result = await api.updateUser(id, {
            Email: news.email,
            DisplayName: news.displayName,
        });
        return {
            outs: {
                ...news,
                status: result.Status,
                isActive: result.IsActive,
            },
        };
    },

    async delete(id: string) {
        const api = new GatekeeperApiClient(getConfigFromEnv());
        try { await api.deleteUser(id); } catch (e) { if (!(e instanceof NotFoundError)) throw e; }
    },
};

export class GatekeeperUser extends pulumi.dynamic.Resource {
    public readonly status!: pulumi.Output<string>;
    public readonly isActive!: pulumi.Output<boolean>;
    public readonly emailVerified!: pulumi.Output<boolean>;

    constructor(name: string, args: GatekeeperUserInputs, opts?: pulumi.CustomResourceOptions) {
        super(userProvider, name, {
            ...args,
            status: undefined,
            isActive: undefined,
            emailVerified: undefined,
        }, opts);
    }
}
