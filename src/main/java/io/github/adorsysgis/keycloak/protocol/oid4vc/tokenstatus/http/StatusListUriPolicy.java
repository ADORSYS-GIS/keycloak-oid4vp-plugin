package io.github.adorsysgis.keycloak.protocol.oid4vc.tokenstatus.http;

import io.github.adorsysgis.keycloak.protocol.oid4vc.tokenstatus.ReferencedTokenValidator.ReferencedTokenValidationException;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.List;
import java.util.Locale;
import org.keycloak.utils.StringUtil;

/** Destination policy for Status List JWT retrieval. */
public final class StatusListUriPolicy {

    private StatusListUriPolicy() {}

    /**
     * Parses a comma-separated list of exact DNS names or {@code *.example.org} subdomain patterns.
     * An empty list intentionally permits no destinations.
     */
    public static List<String> parseHosts(String configuredHosts) {
        if (StringUtil.isBlank(configuredHosts)) {
            return List.of();
        }

        return java.util.Arrays.stream(configuredHosts.split(",", -1))
                .map(String::trim)
                .map(StatusListUriPolicy::normalizePattern)
                .distinct()
                .toList();
    }

    private static String normalizePattern(String pattern) {
        boolean wildcard = pattern.startsWith("*.");
        String host = wildcard ? pattern.substring(2) : pattern;
        if (host.endsWith(".")) {
            host = host.substring(0, host.length() - 1);
        }
        if (host.isEmpty()
                || host.contains("*")
                || host.contains("/")
                || host.contains(":")
                || host.contains("@")) {
            throw new IllegalStateException("Invalid status-list host pattern: " + pattern);
        }
        String normalized = host.toLowerCase(Locale.ROOT);
        if (!isValidHostname(normalized) || wildcard && normalized.indexOf('.') < 0) {
            throw new IllegalStateException("Invalid status-list host pattern: " + pattern);
        }
        return wildcard ? "*." + normalized : normalized;
    }

    private static boolean isValidHostname(String host) {
        if (host.length() > 253) {
            return false;
        }
        for (String label : host.split("\\.", -1)) {
            if (label.isEmpty()
                    || label.length() > 63
                    || !label.matches("[a-z0-9](?:[a-z0-9-]*[a-z0-9])?")) {
                return false;
            }
        }
        return true;
    }

    /** Validates scheme, URI structure and hostname against the configured policy. */
    public static URI validate(String value, List<String> allowedHostPatterns)
            throws ReferencedTokenValidationException {
        final URI uri;
        try {
            uri = new URI(value);
        } catch (URISyntaxException | NullPointerException e) {
            throw new ReferencedTokenValidationException("Malformed Status List JWT URI", e);
        }

        if (!"https".equalsIgnoreCase(uri.getScheme())
                || !uri.isAbsolute()
                || uri.getHost() == null
                || uri.getRawUserInfo() != null) {
            throw new ReferencedTokenValidationException("Status List JWT URI must be an absolute HTTPS URI");
        }

        String host = uri.getHost().toLowerCase(Locale.ROOT);
        if (host.endsWith(".")) {
            host = host.substring(0, host.length() - 1);
        }
        final String normalizedHost = host;
        boolean allowed = allowedHostPatterns != null && allowedHostPatterns.stream().anyMatch(pattern ->
                pattern.startsWith("*.")
                        ? normalizedHost.endsWith(pattern.substring(1))
                                && normalizedHost.length() > pattern.length() - 1
                        : normalizedHost.equals(pattern));
        if (!allowed) {
            throw new ReferencedTokenValidationException("Status List JWT host is not allowed: " + host);
        }
        return uri;
    }
}
