package resources

import (
	"context"
	"errors"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"

	"github.com/gatekeeper-oauth/terraform-provider-gatekeeper/internal/client"
)

func ResourceScope() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceScopeCreate,
		ReadContext:   resourceScopeRead,
		UpdateContext: resourceScopeUpdate,
		DeleteContext: resourceScopeDelete,
		Importer: &schema.ResourceImporter{
			StateContext: schema.ImportStatePassthroughContext,
		},
		Schema: map[string]*schema.Schema{
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "The scope name. Cannot be changed after creation.",
			},
			"display_name": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "The display name.",
			},
			"description": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "The scope description.",
			},
			"is_standard": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     false,
				ForceNew:    true,
				Description: "Whether this is a standard OIDC scope.",
			},
			"claims": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Comma-separated claims included in this scope.",
			},
			"is_active": {
				Type:        schema.TypeBool,
				Computed:    true,
				Description: "Whether the scope is active.",
			},
		},
	}
}

func resourceScopeCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	req := client.CreateScopeRequest{
		Name:       d.Get("name").(string),
		IsStandard: d.Get("is_standard").(bool),
	}

	if v, ok := d.GetOk("display_name"); ok {
		s := v.(string)
		req.DisplayName = &s
	}
	if v, ok := d.GetOk("description"); ok {
		s := v.(string)
		req.Description = &s
	}
	if v, ok := d.GetOk("claims"); ok {
		s := v.(string)
		req.Claims = &s
	}

	result, err := c.CreateScope(req)
	if err != nil {
		return diag.FromErr(err)
	}

	d.SetId(result.ID)
	return resourceScopeRead(ctx, d, meta)
}

func resourceScopeRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	result, err := c.GetScope(d.Id())
	if err != nil {
		if errors.Is(err, client.ErrNotFound) {
			d.SetId("")
			return nil
		}
		return diag.FromErr(err)
	}

	d.Set("name", result.Name)
	d.Set("display_name", result.DisplayName)
	d.Set("is_standard", result.IsStandard)
	d.Set("is_active", result.IsActive)
	if result.Description != nil {
		d.Set("description", *result.Description)
	}
	if result.Claims != nil {
		d.Set("claims", *result.Claims)
	}

	return nil
}

func resourceScopeUpdate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	req := client.UpdateScopeRequest{}

	if d.HasChange("display_name") {
		v := d.Get("display_name").(string)
		req.DisplayName = &v
	}
	if d.HasChange("description") {
		v := d.Get("description").(string)
		req.Description = &v
	}
	if d.HasChange("claims") {
		v := d.Get("claims").(string)
		req.Claims = &v
	}

	_, err := c.UpdateScope(d.Id(), req)
	if err != nil {
		return diag.FromErr(err)
	}

	return resourceScopeRead(ctx, d, meta)
}

func resourceScopeDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	if err := c.DeleteScope(d.Id()); err != nil {
		if errors.Is(err, client.ErrNotFound) {
			return nil
		}
		return diag.FromErr(err)
	}

	return nil
}
