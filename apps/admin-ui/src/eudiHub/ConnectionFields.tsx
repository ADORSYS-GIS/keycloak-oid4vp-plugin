import {
  Button,
  FormGroup,
  FormHelperText,
  FormSelect,
  FormSelectOption,
  HelperText,
  HelperTextItem,
  InputGroup,
  InputGroupItem,
  Spinner,
  TextArea,
} from "@patternfly/react-core";
import { SyncAltIcon } from "@patternfly/react-icons";
import type { ReactNode } from "react";
import { Trans, useTranslation } from "react-i18next";
import type { EudiHubEnvironment, EudiHubOrganization } from "../api";
import { HelpLabel } from "../HelpLabel";

/** The exact portal-token guidance shared by both certificate tabs. */
export const PortalTokenGuidance = () => (
  <Trans
    i18nKey="eudiHubTokenGuidance"
    components={{
      portalLink: (
        <a href="https://portal.eudi-hub.gov.de/" target="_blank" rel="noopener noreferrer" />
      ),
      apiCode: <code />,
      headerCode: <code />,
    }}
  />
);

type ConnectionFieldsProps = {
  idPrefix: string;
  token: string;
  onTokenChange: (value: string) => void;
  tokenGuidance: ReactNode;
  disabled?: boolean;
  organizationId: string;
  onOrganizationChange: (organizationId: string) => void;
  organizations: EudiHubOrganization[];
  organizationsLoading: boolean;
  onRefreshOrganizations: () => void;
  tokenIsJwt: boolean;
  organizationStatus: string | null;
  environment: EudiHubEnvironment;
  onEnvironmentChange: (environment: EudiHubEnvironment) => void;
  environmentOptions: EudiHubEnvironment[];
};

/** The portal connection fields shared by the access and registration certificate tabs. */
export const ConnectionFields = ({
  idPrefix,
  token,
  onTokenChange,
  tokenGuidance,
  disabled = false,
  organizationId,
  onOrganizationChange,
  organizations,
  organizationsLoading,
  onRefreshOrganizations,
  tokenIsJwt,
  organizationStatus,
  environment,
  onEnvironmentChange,
  environmentOptions,
}: ConnectionFieldsProps) => {
  const { t } = useTranslation();

  return (
    <>
      <FormGroup
        label={t("eudiHubToken")}
        fieldId={`${idPrefix}Token`}
        labelIcon={<HelpLabel helpText={t("eudiHubTokenHelp")} fieldLabelId={`${idPrefix}Token`} />}
        isRequired
      >
        <TextArea
          id={`${idPrefix}Token`}
          data-testid={`${idPrefix}Token`}
          value={token}
          onChange={(_event, value) => onTokenChange(value)}
          rows={3}
          autoComplete="off"
          spellCheck={false}
          resizeOrientation="vertical"
          isDisabled={disabled}
          isRequired
        />
        <FormHelperText>
          <HelperText>
            <HelperTextItem>{tokenGuidance}</HelperTextItem>
          </HelperText>
        </FormHelperText>
      </FormGroup>

      <FormGroup
        label={t("eudiHubOrganization")}
        fieldId={`${idPrefix}OrganizationId`}
        labelIcon={
          <HelpLabel
            helpText={t("eudiHubOrganizationHelp")}
            fieldLabelId={`${idPrefix}OrganizationId`}
          />
        }
        isRequired
      >
        <InputGroup>
          <InputGroupItem isFill>
            <FormSelect
              id={`${idPrefix}OrganizationId`}
              data-testid={`${idPrefix}OrganizationId`}
              value={organizationId}
              onChange={(_event, value) => onOrganizationChange(value)}
              isRequired
              isDisabled={disabled || !tokenIsJwt || organizationsLoading}
            >
              <FormSelectOption value="" label={t("eudiHubSelectOrganization")} isPlaceholder />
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
              data-testid={`${idPrefix}OrganizationsRefresh`}
              onClick={onRefreshOrganizations}
              isDisabled={disabled || !tokenIsJwt || organizationsLoading}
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

      {environmentOptions.length > 1 && (
        <FormGroup
          label={t("eudiHubEnvironment")}
          fieldId={`${idPrefix}Environment`}
          labelIcon={
            <HelpLabel
              helpText={t("eudiHubEnvironmentHelp")}
              fieldLabelId={`${idPrefix}Environment`}
            />
          }
          isRequired
        >
          <FormSelect
            id={`${idPrefix}Environment`}
            data-testid={`${idPrefix}Environment`}
            value={environment}
            onChange={(_event, value) => onEnvironmentChange(value as EudiHubEnvironment)}
            isDisabled={disabled || organizationsLoading}
            isRequired
          >
            {environmentOptions.map((option) => (
              <FormSelectOption
                key={option}
                value={option}
                label={t(`eudiHubEnvironment_${option}`)}
              />
            ))}
          </FormSelect>
        </FormGroup>
      )}
    </>
  );
};
