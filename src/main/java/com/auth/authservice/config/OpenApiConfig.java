package com.auth.authservice.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springdoc.core.customizers.GlobalOpenApiCustomizer;

import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.security.SecurityScheme;
import io.swagger.v3.oas.models.media.Schema;
import io.swagger.v3.oas.models.media.StringSchema;
import io.swagger.v3.oas.models.media.IntegerSchema;
import io.swagger.v3.oas.models.media.ObjectSchema;
import io.swagger.v3.oas.models.media.Content;
import io.swagger.v3.oas.models.media.MediaType;
import io.swagger.v3.oas.models.responses.ApiResponse;
import io.swagger.v3.oas.models.headers.Header;

@Configuration
public class OpenApiConfig {
    @Bean
    OpenAPI authServiceOpenApi() {
        return new OpenAPI()
                .info(new Info()
                        .title("Auth Service API")
                        .version("v1")
                        .description("Authentication, authorization and tenant membership approval API. "
                                + "Requests may include X-Request-Id with 1 to 128 letters, digits, periods, underscores or hyphens. "
                                + "The response includes X-Request-Id; a missing or invalid value is replaced by a generated identifier."))
                .components(new Components().addSecuritySchemes("bearerAuth", new SecurityScheme()
                        .type(SecurityScheme.Type.HTTP)
                        .scheme("bearer")
                        .bearerFormat("JWT"))
                        .addSecuritySchemes("platformAdminToken", new SecurityScheme()
                                .type(SecurityScheme.Type.APIKEY)
                                .in(SecurityScheme.In.HEADER)
                                .name("X-Admin-Token")));
    }

    @Bean
    GlobalOpenApiCustomizer sharedContractCustomizer() {
        return openApi -> {
            if (openApi.getComponents() == null) {
                openApi.setComponents(new Components());
            }
            Components shared = sharedComponents();
            shared.getSchemas().forEach(openApi.getComponents()::addSchemas);
            shared.getResponses().forEach(openApi.getComponents()::addResponses);
        };
    }

    private Components sharedComponents() {
        Schema<?> problem = new ObjectSchema()
                .addProperty("type", new StringSchema().format("uri-reference").description("Problem type URI reference"))
                .addProperty("title", new StringSchema())
                .addProperty("status", new IntegerSchema().format("int32"))
                .addProperty("detail", new StringSchema())
                .addProperty("instance", new StringSchema().format("uri-reference"))
                .addProperty("code", new StringSchema().pattern("^[a-z0-9]+(?:-[a-z0-9]+)*$"))
                .addProperty("fieldErrors", new ObjectSchema().additionalProperties(new StringSchema())
                        .description("Field names mapped to validation messages; omitted when empty"))
                .addRequiredItem("type").addRequiredItem("title").addRequiredItem("status")
                .addRequiredItem("detail").addRequiredItem("instance").addRequiredItem("code");
        Components components = new Components().addSchemas("ProblemDetail", problem);
        components.addResponses("BadRequest", problemResponse("Invalid request or validation failure"));
        components.addResponses("Unauthorized", problemResponse("Authentication failed or is required"));
        components.addResponses("Forbidden", problemResponse("The operation is not permitted"));
        components.addResponses("NotFound", problemResponse("The requested resource was not found"));
        components.addResponses("Conflict", problemResponse("The request conflicts with existing data"));
        components.addResponses("TooManyRequests", problemResponse("The rate limit was exceeded")
                .addHeaderObject("Retry-After", new Header()
                        .description("Configured rate limit window in seconds as a decimal integer; not the remaining window")
                        .schema(new IntegerSchema().format("int64"))));
        components.addResponses("InternalServerError", problemResponse("An unexpected error occurred"));
        components.addResponses("ServiceUnavailable", problemResponse("A required authentication dependency is unavailable"));
        return components;
    }

    private ApiResponse problemResponse(String description) {
        return new ApiResponse().description(description).content(new Content().addMediaType(
                "application/problem+json", new MediaType().schema(new Schema<>().$ref("#/components/schemas/ProblemDetail"))));
    }
}
