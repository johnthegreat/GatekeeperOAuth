package resources

import (
	"context"
	"errors"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"

	"github.com/gatekeeper-oauth/terraform-provider-gatekeeper/internal/client"
)

func ResourceIdentityProvider() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceIdentityProviderCreate,
		ReadContext:   resourceIdentityProviderRead,
		UpdateContext: resourceIdentityProviderUpdate,
		DeleteContext: resourceIdentityProviderDelete,
		Importer: &schema.ResourceImporter{
			StateContext: schema.ImportStatePassthroughContext,
		},
		Schema: map[string]*schema.Schema{
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "The identity provider name.",
			},
			"display_name": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "The display name.",
			},
			"provider_type": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "The provider type (Oidc, Saml, Google, GitHub, etc.).",
			},
			"is_auto_link_enabled": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     false,
				Description: "Whether auto-linking is enabled.",
			},
			"configuration": {
				Type:        schema.TypeString,
				Required:    true,
				Sensitive:   true,
				Description: "JSON configuration blob.",
			},
			"claim_mappings": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "JSON claim mappings blob.",
			},
			"is_active": {
				Type:        schema.TypeBool,
				Computed:    true,
				Description: "Whether the identity provider is active.",
			},
		},
	}
}

func resourceIdentityProviderCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	req := client.CreateIdentityProviderRequest{
		Name:              d.Get("name").(string),
		ProviderType:      d.Get("provider_type").(string),
		IsAutoLinkEnabled: d.Get("is_auto_link_enabled").(bool),
		Configuration:     d.Get("configuration").(string),
	}

	if v, ok := d.GetOk("display_name"); ok {
		s := v.(string)
		req.DisplayName = &s
	}
	if v, ok := d.GetOk("claim_mappings"); ok {
		s := v.(string)
		req.ClaimMappings = &s
	}

	result, err := c.CreateIdentityProvider(req)
	if err != nil {
		return diag.FromErr(err)
	}

	d.SetId(result.ID)
	return resourceIdentityProviderRead(ctx, d, meta)
}

func resourceIdentityProviderRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	result, err := c.GetIdentityProvider(d.Id())
	if err != nil {
		if errors.Is(err, client.ErrNotFound) {
			d.SetId("")
			return nil
		}
		return diag.FromErr(err)
	}

	d.Set("name", result.Name)
	d.Set("display_name", result.DisplayName)
	d.Set("provider_type", result.ProviderType)
	d.Set("is_active", result.IsActive)
	d.Set("is_auto_link_enabled", result.IsAutoLinkEnabled)
	d.Set("configuration", result.Configuration)
	if result.ClaimMappings != nil {
		d.Set("claim_mappings", *result.ClaimMappings)
	}

	return nil
}

func resourceIdentityProviderUpdate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	req := client.UpdateIdentityProviderRequest{}

	if d.HasChange("display_name") {
		v := d.Get("display_name").(string)
		req.DisplayName = &v
	}
	if d.HasChange("is_auto_link_enabled") {
		v := d.Get("is_auto_link_enabled").(bool)
		req.IsAutoLinkEnabled = &v
	}
	if d.HasChange("configuration") {
		v := d.Get("configuration").(string)
		req.Configuration = &v
	}
	if d.HasChange("claim_mappings") {
		v := d.Get("claim_mappings").(string)
		req.ClaimMappings = &v
	}

	_, err := c.UpdateIdentityProvider(d.Id(), req)
	if err != nil {
		return diag.FromErr(err)
	}

	return resourceIdentityProviderRead(ctx, d, meta)
}

func resourceIdentityProviderDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	if err := c.DeleteIdentityProvider(d.Id()); err != nil {
		if errors.Is(err, client.ErrNotFound) {
			return nil
		}
		return diag.FromErr(err)
	}

	return nil
}
