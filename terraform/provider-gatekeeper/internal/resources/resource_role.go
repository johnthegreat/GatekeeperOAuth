package resources

import (
	"context"
	"errors"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"

	"github.com/gatekeeper-oauth/terraform-provider-gatekeeper/internal/client"
)

func ResourceRole() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceRoleCreate,
		ReadContext:   resourceRoleRead,
		UpdateContext: resourceRoleUpdate,
		DeleteContext: resourceRoleDelete,
		Importer: &schema.ResourceImporter{
			StateContext: schema.ImportStatePassthroughContext,
		},
		Schema: map[string]*schema.Schema{
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "The role name.",
			},
			"display_name": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "The display name.",
			},
			"description": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "The role description.",
			},
			"is_active": {
				Type:        schema.TypeBool,
				Computed:    true,
				Description: "Whether the role is active.",
			},
			"permissions": {
				Type:     schema.TypeList,
				Computed: true,
				Elem: &schema.Schema{
					Type: schema.TypeString,
				},
				Description: "Permissions assigned to this role.",
			},
		},
	}
}

func resourceRoleCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	req := client.CreateRoleRequest{
		Name: d.Get("name").(string),
	}

	if v, ok := d.GetOk("display_name"); ok {
		s := v.(string)
		req.DisplayName = &s
	}
	if v, ok := d.GetOk("description"); ok {
		s := v.(string)
		req.Description = &s
	}

	result, err := c.CreateRole(req)
	if err != nil {
		return diag.FromErr(err)
	}

	d.SetId(result.ID)
	return resourceRoleRead(ctx, d, meta)
}

func resourceRoleRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	result, err := c.GetRole(d.Id())
	if err != nil {
		if errors.Is(err, client.ErrNotFound) {
			d.SetId("")
			return nil
		}
		return diag.FromErr(err)
	}

	d.Set("name", result.Name)
	d.Set("is_active", result.IsActive)
	d.Set("permissions", result.Permissions)
	if result.DisplayName != nil {
		d.Set("display_name", *result.DisplayName)
	}
	if result.Description != nil {
		d.Set("description", *result.Description)
	}

	return nil
}

func resourceRoleUpdate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	req := client.UpdateRoleRequest{}

	if d.HasChange("name") {
		v := d.Get("name").(string)
		req.Name = &v
	}
	if d.HasChange("display_name") {
		v := d.Get("display_name").(string)
		req.DisplayName = &v
	}
	if d.HasChange("description") {
		v := d.Get("description").(string)
		req.Description = &v
	}

	_, err := c.UpdateRole(d.Id(), req)
	if err != nil {
		return diag.FromErr(err)
	}

	return resourceRoleRead(ctx, d, meta)
}

func resourceRoleDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	if err := c.DeleteRole(d.Id()); err != nil {
		if errors.Is(err, client.ErrNotFound) {
			return nil
		}
		return diag.FromErr(err)
	}

	return nil
}
