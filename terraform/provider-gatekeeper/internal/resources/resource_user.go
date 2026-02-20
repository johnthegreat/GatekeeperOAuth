package resources

import (
	"context"
	"errors"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"

	"github.com/gatekeeper-oauth/terraform-provider-gatekeeper/internal/client"
)

func ResourceUser() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceUserCreate,
		ReadContext:   resourceUserRead,
		UpdateContext: resourceUserUpdate,
		DeleteContext: resourceUserDelete,
		Importer: &schema.ResourceImporter{
			StateContext: schema.ImportStatePassthroughContext,
		},
		Schema: map[string]*schema.Schema{
			"username": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "The username. Cannot be changed after creation.",
			},
			"email": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "The user's email address.",
			},
			"password": {
				Type:        schema.TypeString,
				Required:    true,
				Sensitive:   true,
				ForceNew:    true,
				Description: "The user's password. Write-only, changing forces recreation.",
			},
			"display_name": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "The user's display name.",
			},
			"metadata": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Custom metadata JSON string.",
			},
			"email_verified": {
				Type:        schema.TypeBool,
				Computed:    true,
				Description: "Whether the email is verified.",
			},
			"status": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The user's status.",
			},
			"is_active": {
				Type:        schema.TypeBool,
				Computed:    true,
				Description: "Whether the user is active.",
			},
		},
	}
}

func resourceUserCreate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	req := client.CreateUserRequest{
		Username: d.Get("username").(string),
		Email:    d.Get("email").(string),
		Password: d.Get("password").(string),
	}

	if v, ok := d.GetOk("display_name"); ok {
		s := v.(string)
		req.DisplayName = &s
	}
	if v, ok := d.GetOk("metadata"); ok {
		s := v.(string)
		req.Metadata = &s
	}

	result, err := c.CreateUser(req)
	if err != nil {
		return diag.FromErr(err)
	}

	d.SetId(result.ID)
	return resourceUserRead(ctx, d, meta)
}

func resourceUserRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	result, err := c.GetUser(d.Id())
	if err != nil {
		if errors.Is(err, client.ErrNotFound) {
			d.SetId("")
			return nil
		}
		return diag.FromErr(err)
	}

	d.Set("username", result.Username)
	d.Set("email", result.Email)
	d.Set("email_verified", result.EmailVerified)
	d.Set("status", result.Status)
	d.Set("is_active", result.IsActive)
	if result.DisplayName != nil {
		d.Set("display_name", *result.DisplayName)
	}

	return nil
}

func resourceUserUpdate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	req := client.UpdateUserRequest{}

	if d.HasChange("email") {
		v := d.Get("email").(string)
		req.Email = &v
	}
	if d.HasChange("display_name") {
		v := d.Get("display_name").(string)
		req.DisplayName = &v
	}
	if d.HasChange("metadata") {
		v := d.Get("metadata").(string)
		req.Metadata = &v
	}

	_, err := c.UpdateUser(d.Id(), req)
	if err != nil {
		return diag.FromErr(err)
	}

	return resourceUserRead(ctx, d, meta)
}

func resourceUserDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	if err := c.DeleteUser(d.Id()); err != nil {
		if errors.Is(err, client.ErrNotFound) {
			return nil
		}
		return diag.FromErr(err)
	}

	return nil
}
