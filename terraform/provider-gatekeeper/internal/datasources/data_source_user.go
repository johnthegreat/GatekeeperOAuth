package datasources

import (
	"context"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"

	"github.com/gatekeeper-oauth/terraform-provider-gatekeeper/internal/client"
)

func DataSourceUser() *schema.Resource {
	return &schema.Resource{
		ReadContext: dataSourceUserRead,
		Schema: map[string]*schema.Schema{
			"id": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "The user's unique ID.",
			},
			"username": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The username.",
			},
			"email": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The user's email address.",
			},
			"email_verified": {
				Type:        schema.TypeBool,
				Computed:    true,
				Description: "Whether the email is verified.",
			},
			"display_name": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The user's display name.",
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

func dataSourceUserRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	c := meta.(*client.GatekeeperClient)

	id := d.Get("id").(string)

	result, err := c.GetUser(id)
	if err != nil {
		return diag.FromErr(err)
	}

	d.SetId(result.ID)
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
