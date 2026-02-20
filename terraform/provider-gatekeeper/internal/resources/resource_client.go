package resources

import (
	"context"
	"errors"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"

	"github.com/gatekeeper-oauth/terraform-provider-gatekeeper/internal/client"
)

func ResourceClient() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceClientCreate,
		ReadContext:   resourceClientRead,
		UpdateContext: resourceClientUpdate,
		DeleteContext: resourceClientDelete,
		Importer: &schema.ResourceImporter{
			StateContext: schema.ImportStatePassthroughContext,
		},
		Schema: map[string]*schema.Schema{
			"client_id": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "The client identifier. Auto-generated if not provided.",
			},
			"client_name": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "The display name of the client.",
			},
			"client_type": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "The client type (Confidential, Public).",
			},
			"require_client_secret": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     true,
				Description: "Whether a client secret is required.",
			},
			"require_pkce": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     false,
				Description: "Whether PKCE is required.",
			},
			"allowed_grant_types": {
				Type:     schema.TypeList,
				Optional: true,
				Elem: &schema.Schema{
					Type: schema.TypeString,
				},
				Description: "List of allowed grant types.",
			},
			"access_token_lifetime_seconds": {
				Type:        schema.TypeInt,
				Optional:    true,
				Default:     300,
				Description: "Access token lifetime in seconds.",
			},
			"refresh_token_lifetime_seconds": {
				Type:        schema.TypeInt,
				Optional:    true,
				Computed:    true,
				Description: "Refresh token lifetime in seconds.",
			},
			"allow_offline_access": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     false,
				Description: "Whether offline access (refresh tokens) is allowed.",
			},
			"description": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Client description.",
			},
			"client_uri": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Client URI.",
			},
			"logo_uri": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Logo URI.",
			},
			"client_secret": {
				Type:        schema.TypeString,
				Computed:    true,
				Sensitive:   true,
				Description: "The client secret. Only available after creation.",
			},
			"is_active": {
				Type:        schema.TypeBool,
				Computed:    true,
				Description: "Whether the client is active.",
			},
		},
	}
}

func resourceClientCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	grantTypes := expandStringList(d.Get("allowed_grant_types").([]interface{}))

	req := client.CreateClientRequest{
		ClientName:          d.Get("client_name").(string),
		ClientType:          d.Get("client_type").(string),
		RequireClientSecret: d.Get("require_client_secret").(bool),
		RequirePkce:         d.Get("require_pkce").(bool),
		AllowedGrantTypes:   grantTypes,
		AllowOfflineAccess:  d.Get("allow_offline_access").(bool),
	}

	if v, ok := d.GetOk("client_id"); ok {
		s := v.(string)
		req.ClientID = &s
	}
	if v, ok := d.GetOk("access_token_lifetime_seconds"); ok {
		i := v.(int)
		req.AccessTokenLifetimeSeconds = &i
	}
	if v, ok := d.GetOk("refresh_token_lifetime_seconds"); ok {
		i := v.(int)
		req.RefreshTokenLifetimeSeconds = &i
	}
	if v, ok := d.GetOk("description"); ok {
		s := v.(string)
		req.Description = &s
	}
	if v, ok := d.GetOk("client_uri"); ok {
		s := v.(string)
		req.ClientUri = &s
	}
	if v, ok := d.GetOk("logo_uri"); ok {
		s := v.(string)
		req.LogoUri = &s
	}

	resp, err := c.CreateClient(req)
	if err != nil {
		return diag.FromErr(err)
	}

	d.SetId(resp.Client.ID)
	d.Set("client_secret", resp.Secret)

	return resourceClientRead(ctx, d, meta)
}

func resourceClientRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	result, err := c.GetClient(d.Id())
	if err != nil {
		if errors.Is(err, client.ErrNotFound) {
			d.SetId("")
			return nil
		}
		return diag.FromErr(err)
	}

	d.Set("client_id", result.ClientID)
	d.Set("client_name", result.ClientName)
	d.Set("client_type", result.ClientType)
	d.Set("is_active", result.IsActive)
	d.Set("require_client_secret", result.RequireClientSecret)
	d.Set("require_pkce", result.RequirePkce)
	d.Set("allowed_grant_types", result.AllowedGrantTypes)
	d.Set("access_token_lifetime_seconds", result.AccessTokenLifetimeSeconds)
	d.Set("refresh_token_lifetime_seconds", result.RefreshTokenLifetimeSeconds)
	d.Set("allow_offline_access", result.AllowOfflineAccess)
	if result.Description != nil {
		d.Set("description", *result.Description)
	}
	if result.ClientUri != nil {
		d.Set("client_uri", *result.ClientUri)
	}
	if result.LogoUri != nil {
		d.Set("logo_uri", *result.LogoUri)
	}

	return nil
}

func resourceClientUpdate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	req := client.UpdateClientRequest{}

	if d.HasChange("client_name") {
		v := d.Get("client_name").(string)
		req.ClientName = &v
	}
	if d.HasChange("allowed_grant_types") {
		grantTypes := expandStringList(d.Get("allowed_grant_types").([]interface{}))
		req.AllowedGrantTypes = grantTypes
	}
	if d.HasChange("access_token_lifetime_seconds") {
		v := d.Get("access_token_lifetime_seconds").(int)
		req.AccessTokenLifetimeSeconds = &v
	}
	if d.HasChange("refresh_token_lifetime_seconds") {
		v := d.Get("refresh_token_lifetime_seconds").(int)
		req.RefreshTokenLifetimeSeconds = &v
	}
	if d.HasChange("allow_offline_access") {
		v := d.Get("allow_offline_access").(bool)
		req.AllowOfflineAccess = &v
	}
	if d.HasChange("description") {
		v := d.Get("description").(string)
		req.Description = &v
	}

	_, err := c.UpdateClient(d.Id(), req)
	if err != nil {
		return diag.FromErr(err)
	}

	return resourceClientRead(ctx, d, meta)
}

func resourceClientDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	if err := c.DeleteClient(d.Id()); err != nil {
		if errors.Is(err, client.ErrNotFound) {
			return nil
		}
		return diag.FromErr(err)
	}

	return nil
}

func expandStringList(input []interface{}) []string {
	result := make([]string, 0, len(input))
	for _, v := range input {
		if s, ok := v.(string); ok {
			result = append(result, s)
		}
	}
	return result
}
