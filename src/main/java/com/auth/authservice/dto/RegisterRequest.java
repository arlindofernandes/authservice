package com.auth.authservice.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import io.swagger.v3.oas.annotations.media.Schema;

public class RegisterRequest {

    @Email
    @NotBlank
    private String email;
    @NotBlank
    @Size(min = 6, message = "Password must be at least 6 characters long")
    private String password;

    @NotBlank
    @Size(max = 255)
    @Schema(description = "Required descriptive tenant name; names may be repeated", requiredMode = Schema.RequiredMode.REQUIRED)
    private String tenantName;

    @NotBlank
    @Size(max = 255)
    @Pattern(regexp = "^[a-z0-9]+(?:-[a-z0-9]+)*$")
    @Schema(description = "Administrator-defined unique slug: lowercase ASCII letters, digits and single internal hyphens", requiredMode = Schema.RequiredMode.REQUIRED, example = "company-a")
    private String slug;

    public String getSlug() { return slug; }

    public void setSlug(String slug) { this.slug = slug; }

    public String getTenantName() {
        return tenantName;
    }

    public void setTenantName(String tenantName) {
        this.tenantName = tenantName;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public String getPassword() {
        return password;
    }

    public void setPassword(String password) {
        this.password = password;
    }

}
