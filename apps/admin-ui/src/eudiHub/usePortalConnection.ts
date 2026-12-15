import { useEnvironment, useRealm } from "@keycloak/keycloak-admin-ui";
import { useAlerts } from "@keycloak/keycloak-ui-shared";
import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { fetchOrganizations, type EudiHubEnvironment, type EudiHubOrganization } from "../api";
import { isJwt, normalizeToken } from "./helpers";

export const usePortalConnection = () => {
  const { t } = useTranslation();
  const { keycloak } = useEnvironment();
  const { realm } = useRealm();
  const { addError } = useAlerts();
  const [token, setTokenState] = useState("");
  const [organizationId, setOrganizationId] = useState("");
  const [environment, setEnvironment] = useState<EudiHubEnvironment>("sandbox");
  const [organizations, setOrganizations] = useState<EudiHubOrganization[]>([]);
  const [organizationsLoading, setOrganizationsLoading] = useState(false);
  const organizationIdRef = useRef(organizationId);
  // Only the latest request may update the form; a token or realm change
  // invalidates any response that is still in flight.
  const requestSequence = useRef(0);
  const organizationsAbort = useRef<AbortController | null>(null);
  // Successful issuance clears the portal token but keeps the submitted
  // organization context visible and disabled.
  const preserveConnection = useRef(false);

  organizationIdRef.current = organizationId;

  const resetConnection = useCallback(() => {
    requestSequence.current += 1;
    organizationsAbort.current?.abort();
    setOrganizations([]);
    setOrganizationsLoading(false);
    setOrganizationId("");
    setEnvironment("sandbox");
  }, []);

  const setToken = useCallback(
    (value: string) => {
      setTokenState(value);
      // Invalidate immediately instead of leaving the previous organizations
      // selectable during the debounce.
      if (!preserveConnection.current) {
        resetConnection();
      }
      preserveConnection.current = false;
    },
    [resetConnection],
  );

  const clearTokenAfterSuccess = useCallback(() => {
    preserveConnection.current = true;
    setTokenState("");
  }, []);

  const loadOrganizations = useCallback(
    async (rawToken: string) => {
      const portalToken = normalizeToken(rawToken);
      if (!isJwt(portalToken)) {
        requestSequence.current += 1;
        organizationsAbort.current?.abort();
        setOrganizationsLoading(false);
        if (!preserveConnection.current) {
          setOrganizations([]);
          setOrganizationId("");
          setEnvironment("sandbox");
        }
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
        if (controller.signal.aborted || sequence !== requestSequence.current) {
          return;
        }
        setOrganizations([]);
        setOrganizationId("");
        setEnvironment("sandbox");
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
    if (!isJwt(token)) {
      requestSequence.current += 1;
      organizationsAbort.current?.abort();
      setOrganizationsLoading(false);
      if (!preserveConnection.current) {
        setOrganizations([]);
        setOrganizationId("");
        setEnvironment("sandbox");
      }
      preserveConnection.current = false;
      return;
    }

    const timer = window.setTimeout(() => {
      void loadOrganizations(token);
    }, 300);
    return () => {
      window.clearTimeout(timer);
      requestSequence.current += 1;
      organizationsAbort.current?.abort();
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

  const refreshOrganizations = useCallback(() => {
    void loadOrganizations(token);
  }, [loadOrganizations, token]);

  return {
    token,
    setToken,
    clearTokenAfterSuccess,
    tokenIsJwt,
    organizationId,
    organizations,
    organizationsLoading,
    selectOrganization,
    refreshOrganizations,
    organizationStatus,
    environment,
    setEnvironment,
    environmentOptions,
    selectedOrganization,
  };
};
