package com.in2it.cats.threat.console;

import io.swagger.v3.oas.annotations.OpenAPIDefinition;
import io.swagger.v3.oas.annotations.enums.SecuritySchemeIn;
import io.swagger.v3.oas.annotations.enums.SecuritySchemeType;
import io.swagger.v3.oas.annotations.info.Info;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.security.SecurityScheme;
import io.swagger.v3.oas.annotations.servers.Server;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.PropertySource;


@OpenAPIDefinition(
	    servers = {
	        @Server(
	            url = "${cats.apigateway.url}",
	            description = "threat-console Server URL"
	        )
	    },
	    info = @Info(
	        title = "Cats threat-console-Service",
	        version = "1.0",
	        description = "Cats threat-console-Service Application"
	    ),
	    security = {
	        @SecurityRequirement(name = "Cats threat-console-Service")
	    }
	)
	@SecurityScheme(
	    name = "Cats threat-console-Service",
	    type = SecuritySchemeType.HTTP,
	    scheme = "bearer",
	    bearerFormat = "JWT",
	    in = SecuritySchemeIn.HEADER
	)
@PropertySource("${swagger.file.path}")
@SpringBootApplication
public class ThreatConsoleApplication {

	public static void main(String[] args) {
		SpringApplication.run(ThreatConsoleApplication.class, args);
	}

}
