package datasources

import (
	"context"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"

	"github.com/gatekeeper-oauth/terraform-provider-gatekeeper/internal/client"
)

func DataSourceClient() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourceClientRead,
		Schema: map[string]*schema.Schema{
			"id": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "The client's unique ID.",
			},
			"client_id": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The client identifier.",
			},
			"client_name": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The display name of the client.",
			},
			"client_type": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The client type.",
			},
			"is_active": {
				Type:        schema.TypeBool,
				Computed:    true,
				Description: "Whether the client is active.",
			},
			"require_client_secret": {
				Type:        schema.TypeBool,
				Computed:    true,
				Description: "Whether a client secret is required.",
			},
			"require_pkce": {
				Type:        schema.TypeBool,
				Computed:    true,
				Description: "Whether PKCE is required.",
			},
			"allowed_grant_types": {
				Type:     schema.TypeList,
				Computed: true,
				Elem: &schema.Schema{
					Type: schema.TypeString,
				},
				Description: "List of allowed grant types.",
			},
			"access_token_lifetime_seconds": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Access token lifetime in seconds.",
			},
			"allow_offline_access": {
				Type:        schema.TypeBool,
				Computed:    true,
				Description: "Whether offline access is allowed.",
			},
		},
	}
}

func dataSourceClientRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	id := d.Get("id").(string)

	result, err := c.GetClient(id)
	if err != nil {
		return diag.FromErr(err)
	}

	d.SetId(result.ID)
	d.Set("client_id", result.ClientID)
	d.Set("client_name", result.ClientName)
	d.Set("client_type", result.ClientType)
	d.Set("is_active", result.IsActive)
	d.Set("require_client_secret", result.RequireClientSecret)
	d.Set("require_pkce", result.RequirePkce)
	d.Set("allowed_grant_types", result.AllowedGrantTypes)
	d.Set("access_token_lifetime_seconds", result.AccessTokenLifetimeSeconds)
	d.Set("allow_offline_access", result.AllowOfflineAccess)

	return nil
}
