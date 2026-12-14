package io.github.adorsysgis.keycloak.protocol.oid4vc.eudihub;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;

import io.github.adorsysgis.keycloak.protocol.oid4vc.BaseKeycloakTest;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/**
 * Runs Admin UI Playwright tests against the shared {@link BaseKeycloakTest} container.
 */
@EnabledIfSystemProperty(named = "apps.admin.ui.it", matches = "true")
class AppsAdminUiIT extends BaseKeycloakTest {

    private static final String ADMIN_USERNAME = "admin";
    private static final String ADMIN_PASSWORD = "admin";
    private static final Duration PLAYWRIGHT_TIMEOUT = Duration.ofMinutes(10);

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

        Process process = playwright.start();
        boolean finished;
        try {
            finished = process.waitFor(PLAYWRIGHT_TIMEOUT.toSeconds(), TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            terminate(process);
            throw e;
        }
        if (!finished) {
            terminate(process);
            System.out.print(Files.readString(logFile));
            fail("EUDI Hub Admin UI Playwright tests did not finish within " + PLAYWRIGHT_TIMEOUT);
        }

        int exitCode = process.exitValue();
        if (exitCode != 0) {
            System.out.print(Files.readString(logFile));
        }
        assertEquals(0, exitCode, "EUDI Hub Admin UI Playwright tests failed");
    }

    private static void terminate(Process process) {
        process.descendants().forEach(ProcessHandle::destroyForcibly);
        process.destroyForcibly();
    }
}
