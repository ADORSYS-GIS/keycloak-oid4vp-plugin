import { useEnvironment, useRealm, ViewHeader } from "@keycloak/keycloak-admin-ui";
import { AlertProvider, useAlerts } from "@keycloak/keycloak-ui-shared";
import { PageSection, Tab, Tabs, TabsComponent, TabTitleText } from "@patternfly/react-core";
import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { fetchOrganizations, type EudiHubEnvironment, type EudiHubOrganization } from "./api";
import { AccessCertificateTab } from "./eudiHub/AccessCertificateTab";
import { isJwt, normalizeToken } from "./eudiHub/helpers";
import { RegistrationCertificateTab } from "./eudiHub/RegistrationCertificateTab";

export const EudiHubPage = () => (
  <AlertProvider>
    <EudiHubPageContent />
  </AlertProvider>
);

const EudiHubPageContent = () => {
  const { t } = useTranslation();
  const { keycloak } = useEnvironment();
  const { realm } = useRealm();
  const { addError } = useAlerts();
  const [activeTab, setActiveTab] = useState(0);
  const [token, setToken] = useState("");
  const [organizationId, setOrganizationId] = useState("");
  const [environment, setEnvironment] = useState<EudiHubEnvironment>("sandbox");
  const [organizations, setOrganizations] = useState<EudiHubOrganization[]>([]);
  const [organizationsLoading, setOrganizationsLoading] = useState(false);
  const organizationIdRef = useRef(organizationId);
  // Only the latest request may update the form; a token change invalidates
  // any response that is still in flight.
  const requestSequence = useRef(0);

  organizationIdRef.current = organizationId;

  const loadOrganizations = useCallback(
    async (rawToken: string) => {
      const portalToken = normalizeToken(rawToken);
      if (!isJwt(portalToken)) {
        requestSequence.current += 1;
        setOrganizations([]);
        setOrganizationsLoading(false);
        setOrganizationId("");
        setEnvironment("sandbox");
        return;
      }

      const sequence = ++requestSequence.current;
      setOrganizationsLoading(true);
      try {
        await keycloak.updateToken(30);
        const adminToken = keycloak.token;
        if (!adminToken) {
          throw new Error("The admin console session has no access token.");
        }

        const loaded = await fetchOrganizations(realm, adminToken, portalToken);
        if (sequence !== requestSequence.current) {
          return;
        }

        const currentOrganizationId = organizationIdRef.current;
        const nextOrganizationId = loaded.some(
          (organization) => organization.id === currentOrganizationId,
        )
          ? currentOrganizationId
          : (loaded[0]?.id ?? "");
        const nextOrganization = loaded.find(
          (organization) => organization.id === nextOrganizationId,
        );

        setOrganizations(loaded);
        setOrganizationId(nextOrganizationId);
        setEnvironment((current) =>
          nextOrganization?.environments.includes(current)
            ? current
            : (nextOrganization?.environments[0] ?? "sandbox"),
        );
      } catch (error) {
        if (sequence !== requestSequence.current) {
          return;
        }
        setOrganizations([]);
        setOrganizationId("");
        setEnvironment("sandbox");
        addError("eudiHubOrganizationsLoadError", error);
      } finally {
        if (sequence === requestSequence.current) {
          setOrganizationsLoading(false);
        }
      }
    },
    [addError, keycloak, realm],
  );

  // Fetch as soon as the field contains a JWT. The short delay coalesces the
  // individual change events of a paste and still feels immediate.
  useEffect(() => {
    if (!isJwt(token)) {
      requestSequence.current += 1;
      setOrganizations([]);
      setOrganizationsLoading(false);
      setOrganizationId("");
      setEnvironment("sandbox");
      return;
    }

    const timer = window.setTimeout(() => {
      void loadOrganizations(token);
    }, 300);
    return () => {
      window.clearTimeout(timer);
      requestSequence.current += 1;
    };
  }, [token, loadOrganizations]);

  const tokenIsJwt = isJwt(token);
  const selectedOrganization = organizations.find(
    (organization) => organization.id === organizationId,
  );
  const environmentOptions = selectedOrganization?.environments ?? [];
  const organizationStatus = !tokenIsJwt
    ? null
    : organizationsLoading
      ? t("eudiHubOrganizationsLoading")
      : organizations.length === 0
        ? t("eudiHubOrganizationsEmpty")
        : null;

  const selectOrganization = (nextOrganizationId: string) => {
    setOrganizationId(nextOrganizationId);
    const organization = organizations.find((candidate) => candidate.id === nextOrganizationId);
    setEnvironment((current) =>
      organization?.environments.includes(current)
        ? current
        : (organization?.environments[0] ?? "sandbox"),
    );
  };

  return (
    <>
      <ViewHeader
        titleKey={t("eudiHub")}
        subKey={<>{t("eudiHubSubtitle")}</>}
        helpUrl="https://adorsys-gis.github.io/keycloak-oid4vp-plugin/"
        divider={false}
        noTranslate
      />
      <PageSection variant="light" className="pf-v5-u-p-0">
        <Tabs
          activeKey={activeTab}
          onSelect={(_event, tabKey) => setActiveTab(Number(tabKey))}
          component={TabsComponent.nav}
          inset={{
            default: "insetNone",
            xl: "insetLg",
            "2xl": "inset2xl",
          }}
          isBox
          mountOnEnter
          aria-label="eudi-hub-tabs"
        >
          <Tab eventKey={0} title={<TabTitleText>{t("eudiHubAccessCertificate")}</TabTitleText>}>
            <AccessCertificateTab
              token={token}
              onTokenChange={setToken}
              tokenIsJwt={tokenIsJwt}
              organizationId={organizationId}
              organizations={organizations}
              organizationsLoading={organizationsLoading}
              onOrganizationChange={selectOrganization}
              onRefreshOrganizations={() => void loadOrganizations(token)}
              organizationStatus={organizationStatus}
              environment={environment}
              onEnvironmentChange={setEnvironment}
              environmentOptions={environmentOptions}
              supportUriOptions={selectedOrganization?.supportUris ?? []}
            />
          </Tab>
          <Tab
            eventKey={1}
            title={<TabTitleText>{t("eudiHubRegistrationCertificates")}</TabTitleText>}
          >
            <RegistrationCertificateTab
              token={token}
              onTokenChange={setToken}
              tokenIsJwt={tokenIsJwt}
              organizationId={organizationId}
              organizations={organizations}
              organizationsLoading={organizationsLoading}
              onOrganizationChange={selectOrganization}
              onRefreshOrganizations={() => void loadOrganizations(token)}
              organizationStatus={organizationStatus}
              environment={environment}
              onEnvironmentChange={setEnvironment}
              environmentOptions={environmentOptions}
              selectedOrganization={selectedOrganization}
            />
          </Tab>
        </Tabs>
      </PageSection>
    </>
  );
};
