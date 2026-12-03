package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.github.adorsysgis.keycloak.protocol.oid4vc.BaseKeycloakTest;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/**
 * Runs Admin UI Playwright tests against the shared {@link BaseKeycloakTest} container.
 */
@EnabledIfSystemProperty(named = "apps.admin.ui.it", matches = "true")
class AppsAdminUiIT extends BaseKeycloakTest {

    private static final String ADMIN_USERNAME = "admin";
    private static final String ADMIN_PASSWORD = "admin";

    @Test
    void runsEudiHubAdminUiBrowserTests() throws IOException, InterruptedException {
        Path logFile = Path.of("target/eudi-hub-admin-ui-playwright.log").toAbsolutePath();
        ProcessBuilder playwright = new ProcessBuilder("pnpm", "exec", "playwright", "test")
                .directory(new File("apps/admin-ui"))
                .redirectErrorStream(true)
                .redirectOutput(logFile.toFile());
        playwright.environment().put("KEYCLOAK_BASE_URL", keycloak.getAuthServerUrl());
        playwright.environment().put("KEYCLOAK_ADMIN_USERNAME", ADMIN_USERNAME);
        playwright.environment().put("KEYCLOAK_ADMIN_PASSWORD", ADMIN_PASSWORD);

        int exitCode = playwright.start().waitFor();
        if (exitCode != 0) {
            System.out.print(Files.readString(logFile));
        }
        assertEquals(0, exitCode, "EUDI Hub Admin UI Playwright tests failed");
    }
}
