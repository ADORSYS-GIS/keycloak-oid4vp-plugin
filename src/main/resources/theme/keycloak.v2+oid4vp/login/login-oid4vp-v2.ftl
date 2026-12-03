<#import "template.ftl" as layout>
<#import "login-oid4vp-v2-macros.ftl" as oid4vpLayout>

<#-- OID4VP has no username step; prevent keycloak.v2 from rendering its attempted-username block. -->
<#global auth = {}>

<@layout.registrationLayout displayMessage=false displayInfo=false; section>
    <!-- template: login-oid4vp-v2.ftl -->

    <#if oid4vp.isPresentationDuringIssuance()>
        <@oid4vpLayout.presentationDuringIssuance section=section />
    <#else>
        <#if section = "form">
            <#-- Title/copy live inside each panel (dyou-style), not in the Keycloak page header. -->
            <div id="kc-oid4vp-default" class="pf-v5-u-p-lg pf-v5-u-text-align-center">
                <h1 class="pf-v5-u-mt-0 pf-v5-u-mb-md pf-v5-u-font-size-4xl pf-v5-u-font-weight-bold">
                    ${msg('oid4vpScanPageTitle')}
                </h1>

                <#-- The QR image has no padding of its own, so a white quiet zone should be drawn,
                     especially for dark-mode renderings. -->
                <div class="pf-v5-u-display-inline-block" style="background: white; border-radius: 16px;">
                    <img src="${oid4vp.authContext.authReqQrCode}"
                         class="pf-v5-u-display-block pf-v5-u-p-md"
                         style="width: 250px;"
                         id="kc-oid4vp-qrcode"
                         alt="QR Code" />
                </div>

                <p class="pf-v5-u-mt-lg pf-v5-u-mb-sm pf-v5-u-font-size-md">${msg('oid4vpSameDevicePrompt')}</p>
                <p>
                    <a href="${oid4vp.authContext.authReqLink}"
                       id="kc-oid4vp-link">
                        ${msg('oid4vpSameDeviceLinkLbl')}
                    </a>
                </p>
            </div>

            <div id="kc-oid4vp-loading"
                 class="pf-v5-u-p-lg pf-v5-u-text-align-center"
                 hidden
                 aria-live="polite">
                <h1 class="pf-v5-u-mt-0 pf-v5-u-mb-md pf-v5-u-font-size-4xl pf-v5-u-font-weight-bold">
                    ${msg('oid4vpLoadingTitle')}
                </h1>
                <p class="pf-v5-u-mt-0 pf-v5-u-mb-lg pf-v5-u-font-size-md">${msg('oid4vpLoadingText')}</p>
                <div class="kc-oid4vp-status-visual" aria-hidden="true">
                    <span class="kc-oid4vp-spinner"></span>
                </div>
            </div>

            <div id="kc-oid4vp-success"
                 class="pf-v5-u-p-lg pf-v5-u-text-align-center"
                 hidden
                 aria-live="polite">
                <h1 class="pf-v5-u-mt-0 pf-v5-u-mb-md pf-v5-u-font-size-4xl pf-v5-u-font-weight-bold">
                    ${msg('oid4vpSuccessTitle')}
                </h1>
                <p class="pf-v5-u-mt-0 pf-v5-u-mb-lg pf-v5-u-font-size-md">${msg('oid4vpSuccessText')}</p>
                <div class="kc-oid4vp-status-visual" aria-hidden="true">
                    <svg viewBox="0 0 96 96" width="64" height="64" focusable="false">
                        <circle cx="48" cy="48" r="48" fill="#151515"/>
                        <path d="M28 49.5 L42 63.5 L68 33.5"
                              fill="none"
                              stroke="#FFFFFF"
                              stroke-width="7"
                              stroke-linecap="round"
                              stroke-linejoin="round"/>
                    </svg>
                </div>
            </div>

            <@oid4vpLayout.completionForm />
        </#if>
    </#if>

</@layout.registrationLayout>
