import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(scriptDir, "../../..");

const keycloakPackages = [
  "@keycloak/keycloak-admin-client",
  "@keycloak/keycloak-admin-ui",
  "@keycloak/keycloak-ui-shared",
];

const pom = readFileSync(path.join(repoRoot, "pom.xml"), "utf8");
const keycloakVersion = /<keycloak\.version>([^<]+)<\/keycloak\.version>/.exec(pom)?.[1]?.trim();
if (!keycloakVersion) {
  console.error("Could not find keycloak.version in pom.xml.");
  process.exit(1);
}

const packageJson = JSON.parse(
  readFileSync(path.join(repoRoot, "apps/admin-ui/package.json"), "utf8"),
);

const mismatches = keycloakPackages.filter(
  (name) => packageJson.dependencies?.[name] !== keycloakVersion,
);

if (mismatches.length > 0) {
  console.error(
    `The following Keycloak UI packages must match keycloak.version (${keycloakVersion}) in pom.xml:`,
  );
  for (const name of mismatches) {
    console.error(`  ${name}: ${packageJson.dependencies?.[name] ?? "<missing>"}`);
  }
  process.exit(1);
}

console.log(`Keycloak UI packages match keycloak.version (${keycloakVersion}).`);
