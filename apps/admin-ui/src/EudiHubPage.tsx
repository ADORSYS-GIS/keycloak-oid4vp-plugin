import { useEnvironment, useRealm, ViewHeader } from "@keycloak/keycloak-admin-ui";
import { AlertProvider, useAlerts } from "@keycloak/keycloak-ui-shared";
import {
  ActionGroup,
  AlertVariant,
  Button,
  Form,
  FormGroup,
  FormHelperText,
  FormSelect,
  FormSelectOption,
  HelperText,
  HelperTextItem,
  InputGroup,
  InputGroupItem,
  PageSection,
  Spinner,
  Tab,
  Tabs,
  TabsComponent,
  TabTitleText,
  TextArea,
  TextInput,
} from "@patternfly/react-core";
import { SyncAltIcon } from "@patternfly/react-icons";
import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { Trans, useTranslation } from "react-i18next";
import {
  fetchOrganizations,
  requestAccessCertificate,
  type EudiHubEnvironment,
  type EudiHubOrganization,
} from "./api";
import { HelpLabel } from "./HelpLabel";

type AccessCertificateForm = {
  token: string;
  organizationId: string;
  environment: EudiHubEnvironment;
  supportUri: string;
  name: string;
};

const CERTIFICATE_NAME_PREFIX = "Access Certificate";
const MAX_CERTIFICATE_NAME_LENGTH = 90;

// A short random suffix keeps the default name recognizable and avoids
// collisions when several certificates are requested from the same realm.
const createDefaultCertificateName = () => {
  const suffix = Array.from(crypto.getRandomValues(new Uint8Array(4)))
    .map((byte) => byte.toString(36).padStart(2, "0"))
    .join("")
    .slice(0, 6)
    .toUpperCase();
  return `${CERTIFICATE_NAME_PREFIX} ${suffix}`;
};

const createDefaultForm = (): AccessCertificateForm => ({
  token: "",
  organizationId: "",
  environment: "sandbox",
  supportUri: "",
  name: createDefaultCertificateName(),
});

const withOrganization = (
  current: AccessCertificateForm,
  organizationId: string,
  organizations: EudiHubOrganization[],
): AccessCertificateForm => {
  const organization = organizations.find((candidate) => candidate.id === organizationId);
  return {
    ...current,
    organizationId,
    environment: organization?.environments.includes(current.environment)
      ? current.environment
      : (organization?.environments[0] ?? "sandbox"),
    supportUri: organization?.supportUris.includes(current.supportUri)
      ? current.supportUri
      : (organization?.supportUris[0] ?? ""),
  };
};

const withoutOrganization = (current: AccessCertificateForm): AccessCertificateForm => ({
  ...current,
  organizationId: "",
  environment: "sandbox",
  supportUri: "",
});

const BEARER_PREFIX = "bearer ";
const JWT_PATTERN = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

// The portal hands out the value of the Authorization header, so the pasted
// token may or may not start with "Bearer ". This method normalizes the value
// to not include the prefix
const normalizeToken = (value: string) => {
  const trimmed = value.trim();
  return trimmed.toLowerCase().startsWith(BEARER_PREFIX)
    ? trimmed.slice(BEARER_PREFIX.length).trim()
    : trimmed;
};

const isJwt = (value: string) => JWT_PATTERN.test(normalizeToken(value));

export const EudiHubPage = () => {
  const { realm } = useRealm();
  // Scope all page state to the active realm. A realm switch remounts the
  // content, resetting the form and aborting any pending request so a response
  // from the previous realm cannot update the current page.
  return (
    <AlertProvider key={realm}>
      <EudiHubPageContent />
    </AlertProvider>
  );
};

const EudiHubPageContent = () => {
  const { t } = useTranslation();
  const { keycloak } = useEnvironment();
  const { realm } = useRealm();
  const { addAlert, addError } = useAlerts();
  const [form, setForm] = useState<AccessCertificateForm>(createDefaultForm);
  const [organizations, setOrganizations] = useState<EudiHubOrganization[]>([]);
  const [organizationsLoading, setOrganizationsLoading] = useState(false);
  const [requesting, setRequesting] = useState(false);
  const [accessCertificate, setAccessCertificate] = useState<string | null>(null);
  // Only the latest request may update the form; a token or realm change
  // invalidates any response that is still in flight.
  const requestSequence = useRef(0);
  const organizationsAbort = useRef<AbortController | null>(null);
  const issuanceAbort = useRef<AbortController | null>(null);

  const set = <K extends keyof AccessCertificateForm>(key: K, value: AccessCertificateForm[K]) =>
    setForm((current) => ({ ...current, [key]: value }));

  const loadOrganizations = useCallback(
    async (rawToken: string) => {
      const portalToken = normalizeToken(rawToken);
      if (!isJwt(portalToken)) {
        requestSequence.current += 1;
        organizationsAbort.current?.abort();
        setOrganizations([]);
        setOrganizationsLoading(false);
        setForm(withoutOrganization);
        return;
      }

      const sequence = ++requestSequence.current;
      organizationsAbort.current?.abort();
      const controller = new AbortController();
      organizationsAbort.current = controller;
      setOrganizationsLoading(true);
      try {
        await keycloak.updateToken(30);
        if (controller.signal.aborted || sequence !== requestSequence.current) {
          return;
        }
        const adminToken = keycloak.token;
        if (!adminToken) {
          throw new Error("The admin console session has no access token.");
        }

        const loaded = await fetchOrganizations(realm, adminToken, portalToken, controller.signal);
        if (controller.signal.aborted || sequence !== requestSequence.current) {
          return;
        }

        setOrganizations(loaded);
        setForm((current) => {
          const organizationId = loaded.some(
            (organization) => organization.id === current.organizationId,
          )
            ? current.organizationId
            : (loaded[0]?.id ?? "");
          return withOrganization(current, organizationId, loaded);
        });
      } catch (error) {
        if (controller.signal.aborted || sequence !== requestSequence.current) {
          return;
        }
        setOrganizations([]);
        setForm(withoutOrganization);
        addError("eudiHubOrganizationsLoadError", error);
      } finally {
        if (organizationsAbort.current === controller) {
          organizationsAbort.current = null;
        }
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
    if (!isJwt(form.token)) {
      requestSequence.current += 1;
      organizationsAbort.current?.abort();
      setOrganizationsLoading(false);
      // After a successful issuance the token is cleared. Keep the submitted
      // organization context visible (and disabled) instead of wiping it.
      if (accessCertificate === null) {
        setOrganizations([]);
        setForm(withoutOrganization);
      }
      return;
    }

    const timer = window.setTimeout(() => {
      void loadOrganizations(form.token);
    }, 300);
    return () => {
      window.clearTimeout(timer);
      requestSequence.current += 1;
      organizationsAbort.current?.abort();
    };
  }, [form.token, loadOrganizations]);

  // Abort a pending issuance if the token or realm changes, or the page is
  // left, so a stale response cannot populate state for another context.
  useEffect(
    () => () => {
      issuanceAbort.current?.abort();
    },
    [form.token, realm],
  );

  const tokenIsJwt = isJwt(form.token);
  const selectedOrganization = organizations.find(
    (organization) => organization.id === form.organizationId,
  );
  const environmentOptions = selectedOrganization?.environments ?? [];
  const supportUriOptions = selectedOrganization?.supportUris ?? [];
  const certificateRequested = accessCertificate !== null;
  const formDisabled = requesting || certificateRequested;
  const canRequest = tokenIsJwt && !!form.organizationId && !organizationsLoading && !formDisabled;
  const organizationStatus = !tokenIsJwt
    ? null
    : organizationsLoading
      ? t("eudiHubOrganizationsLoading")
      : organizations.length === 0
        ? t("eudiHubOrganizationsEmpty")
        : null;

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!canRequest) {
      return;
    }

    const controller = new AbortController();
    issuanceAbort.current = controller;
    setRequesting(true);
    try {
      await keycloak.updateToken(30);
      if (controller.signal.aborted) {
        return;
      }
      const adminToken = keycloak.token;
      if (!adminToken) {
        throw new Error("The admin console session has no access token.");
      }

      const result = await requestAccessCertificate(
        realm,
        adminToken,
        {
          token: normalizeToken(form.token),
          organizationId: form.organizationId,
          environment: form.environment,
          supportUri: form.supportUri,
          name: form.name.trim(),
        },
        controller.signal,
      );
      if (controller.signal.aborted) {
        return;
      }
      setAccessCertificate(result.accessCertificate);
      const certificateName = result.name;
      setForm((current) => ({
        ...current,
        token: "",
        name: certificateName ?? current.name,
      }));
      addAlert(t("eudiHubCertificateRequestSuccess"), AlertVariant.success);
    } catch (error) {
      if (controller.signal.aborted) {
        return;
      }
      addError("eudiHubCertificateRequestError", error);
    } finally {
      if (issuanceAbort.current === controller) {
        issuanceAbort.current = null;
        setRequesting(false);
      }
    }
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
          activeKey={0}
          onSelect={() => undefined}
          component={TabsComponent.nav}
          inset={{
            default: "insetNone",
            xl: "insetLg",
            "2xl": "inset2xl",
          }}
          isBox
          mountOnEnter
          unmountOnExit
          aria-label="eudi-hub-tabs"
        >
          <Tab eventKey={0} title={<TabTitleText>{t("eudiHubAccessCertificate")}</TabTitleText>}>
            <PageSection variant="light" className="keycloak__form">
              <Form isHorizontal onSubmit={submit}>
                <FormGroup
                  label={t("eudiHubToken")}
                  fieldId="eudiHubToken"
                  labelIcon={
                    <HelpLabel helpText={t("eudiHubTokenHelp")} fieldLabelId="eudiHubToken" />
                  }
                  isRequired
                >
                  <TextArea
                    id="eudiHubToken"
                    data-testid="eudiHubToken"
                    value={form.token}
                    onChange={(_event, value) => {
                      // Invalidate organizations from the previous token in
                      // the same update as the token change, so a stale
                      // selection cannot be submitted during the debounce.
                      const tokenChanged = normalizeToken(value) !== normalizeToken(form.token);
                      setForm((current) => {
                        const next = { ...current, token: value };
                        return tokenChanged ? withoutOrganization(next) : next;
                      });
                      if (tokenChanged) {
                        requestSequence.current += 1;
                        organizationsAbort.current?.abort();
                        setOrganizations([]);
                      }
                    }}
                    rows={3}
                    autoComplete="off"
                    spellCheck={false}
                    resizeOrientation="vertical"
                    isDisabled={formDisabled}
                    isRequired
                  />
                  <FormHelperText>
                    <HelperText>
                      <HelperTextItem>
                        <Trans
                          i18nKey="eudiHubTokenGuidance"
                          components={{
                            portalLink: (
                              <a
                                href="https://portal.eudi-hub.gov.de/"
                                target="_blank"
                                rel="noopener noreferrer"
                              />
                            ),
                            apiCode: <code />,
                            headerCode: <code />,
                          }}
                        />
                      </HelperTextItem>
                    </HelperText>
                  </FormHelperText>
                </FormGroup>

                <FormGroup
                  label={t("eudiHubOrganization")}
                  fieldId="eudiHubOrganizationId"
                  labelIcon={
                    <HelpLabel
                      helpText={t("eudiHubOrganizationHelp")}
                      fieldLabelId="eudiHubOrganizationId"
                    />
                  }
                  isRequired
                >
                  <InputGroup>
                    <InputGroupItem isFill>
                      <FormSelect
                        id="eudiHubOrganizationId"
                        data-testid="eudiHubOrganizationId"
                        value={form.organizationId}
                        onChange={(_event, value) =>
                          setForm((current) => withOrganization(current, value, organizations))
                        }
                        isRequired
                        isDisabled={formDisabled || !tokenIsJwt || organizationsLoading}
                      >
                        <FormSelectOption
                          value=""
                          label={t("eudiHubSelectOrganization")}
                          isPlaceholder
                        />
                        {organizations.map((organization) => (
                          <FormSelectOption
                            key={organization.id}
                            value={organization.id}
                            label={organization.name}
                          />
                        ))}
                      </FormSelect>
                    </InputGroupItem>
                    <InputGroupItem>
                      <Button
                        variant="control"
                        type="button"
                        aria-label={t("eudiHubRefreshOrganizations")}
                        data-testid="eudiHubOrganizationsRefresh"
                        onClick={() => void loadOrganizations(form.token)}
                        isDisabled={formDisabled || !tokenIsJwt || organizationsLoading}
                      >
                        {organizationsLoading ? <Spinner size="md" /> : <SyncAltIcon />}
                      </Button>
                    </InputGroupItem>
                  </InputGroup>
                  <FormHelperText>
                    <HelperText>
                      <HelperTextItem>{t("eudiHubOrganizationGuidance")}</HelperTextItem>
                      {organizationStatus && <HelperTextItem>{organizationStatus}</HelperTextItem>}
                    </HelperText>
                  </FormHelperText>
                </FormGroup>

                {environmentOptions.length > 0 && (
                  <FormGroup
                    label={t("eudiHubEnvironment")}
                    fieldId="eudiHubEnvironment"
                    labelIcon={
                      <HelpLabel
                        helpText={t("eudiHubEnvironmentHelp")}
                        fieldLabelId="eudiHubEnvironment"
                      />
                    }
                    isRequired
                  >
                    <FormSelect
                      id="eudiHubEnvironment"
                      data-testid="eudiHubEnvironment"
                      value={form.environment}
                      onChange={(_event, value) => set("environment", value as EudiHubEnvironment)}
                      isDisabled={formDisabled || organizationsLoading}
                      isRequired
                    >
                      {environmentOptions.map((environment) => (
                        <FormSelectOption
                          key={environment}
                          value={environment}
                          label={t(`eudiHubEnvironment_${environment}`)}
                        />
                      ))}
                    </FormSelect>
                  </FormGroup>
                )}

                {supportUriOptions.length > 1 && (
                  <FormGroup
                    label={t("eudiHubSupportUri")}
                    fieldId="eudiHubSupportUri"
                    labelIcon={
                      <HelpLabel
                        helpText={t("eudiHubSupportUriHelp")}
                        fieldLabelId="eudiHubSupportUri"
                      />
                    }
                    isRequired
                  >
                    <FormSelect
                      id="eudiHubSupportUri"
                      data-testid="eudiHubSupportUri"
                      value={form.supportUri}
                      onChange={(_event, value) => set("supportUri", value)}
                      isDisabled={formDisabled || organizationsLoading}
                      isRequired
                    >
                      {supportUriOptions.map((supportUri) => (
                        <FormSelectOption key={supportUri} value={supportUri} label={supportUri} />
                      ))}
                    </FormSelect>
                  </FormGroup>
                )}

                <FormGroup
                  label={t("eudiHubName")}
                  fieldId="eudiHubName"
                  labelIcon={
                    <HelpLabel helpText={t("eudiHubNameHelp")} fieldLabelId="eudiHubName" />
                  }
                >
                  <TextInput
                    id="eudiHubName"
                    data-testid="eudiHubName"
                    value={form.name}
                    onChange={(_event, value) => set("name", value)}
                    maxLength={MAX_CERTIFICATE_NAME_LENGTH}
                    isDisabled={formDisabled}
                  />
                </FormGroup>

                {accessCertificate !== null && (
                  <FormGroup
                    label={t("eudiHubAccessCertificate")}
                    fieldId="eudiHubAccessCertificate"
                    labelIcon={
                      <HelpLabel
                        helpText={t("eudiHubAccessCertificateHelp")}
                        fieldLabelId="eudiHubAccessCertificate"
                      />
                    }
                  >
                    <TextArea
                      id="eudiHubAccessCertificate"
                      data-testid="eudiHubAccessCertificate"
                      value={accessCertificate}
                      readOnly
                      readOnlyVariant="default"
                      rows={6}
                      resizeOrientation="vertical"
                    />
                  </FormGroup>
                )}

                <ActionGroup>
                  <Button
                    variant="primary"
                    type="submit"
                    data-testid="eudiHubAccessCertificate-save"
                    isDisabled={!canRequest}
                    isLoading={requesting}
                  >
                    {t("eudiHubRequestCertificate")}
                  </Button>
                  <Button
                    variant="link"
                    type="button"
                    data-testid="eudiHubAccessCertificate-reset"
                    isDisabled={requesting}
                    onClick={() => {
                      setForm(createDefaultForm());
                      setAccessCertificate(null);
                      setOrganizations([]);
                    }}
                  >
                    {t("eudiHubReset")}
                  </Button>
                </ActionGroup>
              </Form>
            </PageSection>
          </Tab>
        </Tabs>
      </PageSection>
    </>
  );
};
