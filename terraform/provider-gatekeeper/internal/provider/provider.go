package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"

	"github.com/gatekeeper-oauth/terraform-provider-gatekeeper/internal/client"
	"github.com/gatekeeper-oauth/terraform-provider-gatekeeper/internal/datasources"
	"github.com/gatekeeper-oauth/terraform-provider-gatekeeper/internal/resources"
)

func New() *schema.Provider {
	return &schema.Provider{
		Schema: map[string]*schema.Schema{
			"api_url": {
				Type:        schema.TypeString,
				Required:    true,
				DefaultFunc: schema.EnvDefaultFunc("GATEKEEPER_API_URL", nil),
				Description: "The base URL of the Gatekeeper API.",
			},
			"api_key": {
				Type:        schema.TypeString,
				Required:    true,
				Sensitive:   true,
				DefaultFunc: schema.EnvDefaultFunc("GATEKEEPER_API_KEY", nil),
				Description: "The admin API key for authentication.",
			},
			"tenant_id": {
				Type:        schema.TypeString,
				Optional:    true,
				DefaultFunc: schema.EnvDefaultFunc("GATEKEEPER_TENANT_ID", nil),
				Description: "The tenant ID. Uses default tenant if empty.",
			},
		},
		ResourcesMap: map[string]*schema.Resource{
			"gatekeeper_client":            resources.ResourceClient(),
			"gatekeeper_user":              resources.ResourceUser(),
			"gatekeeper_role":              resources.ResourceRole(),
			"gatekeeper_scope":             resources.ResourceScope(),
			"gatekeeper_identity_provider": resources.ResourceIdentityProvider(),
		},
		DataSourcesMap: map[string]*schema.Resource{
			"gatekeeper_client": datasources.DataSourceClient(),
			"gatekeeper_user":   datasources.DataSourceUser(),
		},
		ConfigureContextFunc: configure,
	}
}

func configure(ctx context.Context, d *schema.ResourceData) (interface{}, diag.Diagnostics) {
	apiURL := d.Get("api_url").(string)
	apiKey := d.Get("api_key").(string)
	tenantID := ""
	if v, ok := d.GetOk("tenant_id"); ok {
		tenantID = v.(string)
	}

	c := client.NewGatekeeperClient(apiURL, apiKey, tenantID)
	return c, nil
}
