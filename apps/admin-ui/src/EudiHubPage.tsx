import { useRealm, ViewHeader } from "@keycloak/keycloak-admin-ui";
import { AlertProvider } from "@keycloak/keycloak-ui-shared";
import { PageSection, Tab, Tabs, TabsComponent, TabTitleText } from "@patternfly/react-core";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { AccessCertificateTab } from "./eudiHub/AccessCertificateTab";
import { RegistrationCertificateTab } from "./eudiHub/RegistrationCertificateTab";
import { usePortalConnection } from "./eudiHub/usePortalConnection";

export const EudiHubPage = () => {
  const { realm } = useRealm();
  // Scope all tab state and in-flight requests to the active realm. A realm
  // switch remounts the page instead of carrying the previous realm's token or
  // organization selection over.
  return (
    <AlertProvider key={realm}>
      <EudiHubPageContent />
    </AlertProvider>
  );
};

const EudiHubPageContent = () => {
  const { t } = useTranslation();
  const [activeTab, setActiveTab] = useState(0);
  const accessPortal = usePortalConnection();
  const registrationPortal = usePortalConnection();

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
              token={accessPortal.token}
              onTokenChange={accessPortal.setToken}
              onClearTokenAfterSuccess={accessPortal.clearTokenAfterSuccess}
              tokenIsJwt={accessPortal.tokenIsJwt}
              organizationId={accessPortal.organizationId}
              organizations={accessPortal.organizations}
              organizationsLoading={accessPortal.organizationsLoading}
              onOrganizationChange={accessPortal.selectOrganization}
              onRefreshOrganizations={accessPortal.refreshOrganizations}
              organizationStatus={accessPortal.organizationStatus}
              environment={accessPortal.environment}
              onEnvironmentChange={accessPortal.setEnvironment}
              environmentOptions={accessPortal.environmentOptions}
              supportUriOptions={accessPortal.selectedOrganization?.supportUris ?? []}
            />
          </Tab>
          <Tab
            eventKey={1}
            title={<TabTitleText>{t("eudiHubRegistrationCertificates")}</TabTitleText>}
          >
            <RegistrationCertificateTab
              token={registrationPortal.token}
              onTokenChange={registrationPortal.setToken}
              onClearTokenAfterSuccess={registrationPortal.clearTokenAfterSuccess}
              tokenIsJwt={registrationPortal.tokenIsJwt}
              organizationId={registrationPortal.organizationId}
              organizations={registrationPortal.organizations}
              organizationsLoading={registrationPortal.organizationsLoading}
              onOrganizationChange={registrationPortal.selectOrganization}
              onRefreshOrganizations={registrationPortal.refreshOrganizations}
              organizationStatus={registrationPortal.organizationStatus}
              environment={registrationPortal.environment}
              onEnvironmentChange={registrationPortal.setEnvironment}
              environmentOptions={registrationPortal.environmentOptions}
              selectedOrganization={registrationPortal.selectedOrganization}
            />
          </Tab>
        </Tabs>
      </PageSection>
    </>
  );
};
