import type { AppConfig, OidcProvider } from "@easy-auth/core";

const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;

export const HOSTED_LOGIN_CSP =
  "default-src 'none'; style-src 'self'; img-src https:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

/** Strict HTML entity escaping preventing XSS in server-rendered attributes and text (SEC-007). */
export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/\//g, "&#x2F;");
}

function safeHexColor(value: string | undefined, fallback: string): string {
  if (value !== undefined && HEX_COLOR_RE.test(value)) {
    return value;
  }
  return fallback;
}

function safeHttpsLogoUrl(value: string | undefined): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  try {
    const parsed = new URL(value);
    return parsed.protocol === "https:" ? parsed.href : undefined;
  } catch {
    return undefined;
  }
}

export interface HostedLoginRenderParams {
  readonly appConfig: AppConfig;
  readonly authPrefix: string;
  readonly redirectUri: string;
  readonly codeChallenge?: string | undefined;
  readonly codeChallengeMethod?: string | undefined;
  readonly state?: string | undefined;
}

function renderProviderButton(
  provider: OidcProvider,
  label: string,
  params: HostedLoginRenderParams,
): string {
  const action = escapeHtml(`${params.authPrefix}/login`);
  const hiddenInputs = [
    `<input type="hidden" name="provider" value="${escapeHtml(provider)}" />`,
    `<input type="hidden" name="redirect_uri" value="${escapeHtml(params.redirectUri)}" />`,
  ];
  if (params.codeChallenge !== undefined) {
    hiddenInputs.push(`<input type="hidden" name="code_challenge" value="${escapeHtml(params.codeChallenge)}" />`);
  }
  if (params.codeChallengeMethod !== undefined) {
    hiddenInputs.push(
      `<input type="hidden" name="code_challenge_method" value="${escapeHtml(params.codeChallengeMethod)}" />`,
    );
  }
  if (params.state !== undefined) {
    hiddenInputs.push(`<input type="hidden" name="state" value="${escapeHtml(params.state)}" />`);
  }

  return `<form method="GET" action="${action}" class="provider-form">
    ${hiddenInputs.join("\n    ")}
    <button type="submit" class="btn btn-${escapeHtml(provider)}">${escapeHtml(label)}</button>
  </form>`;
}

/**
 * Renders the Hosted Login Page using validated theme tokens and strict HTML escaping (SEC-007).
 * Contains zero inline `<script>` or `<style>` blocks so CSP operates with zero `'unsafe-inline'`.
 */
export function renderHostedLoginHtml(params: HostedLoginRenderParams): string {
  const branding = params.appConfig.branding;
  const title = escapeHtml(branding?.title ?? `Sign in to ${params.appConfig.appId}`);
  const subtitle = escapeHtml(branding?.subtitle ?? "Choose an identity provider to continue.");
  const logoUrl = safeHttpsLogoUrl(branding?.logoUrl);
  const cssHref = escapeHtml(`${params.authPrefix}/assets/login.css`);

  const buttons: string[] = [];
  if (params.appConfig.providers.google !== undefined) {
    buttons.push(renderProviderButton("google", "Continue with Google", params));
  }
  if (params.appConfig.providers.microsoft !== undefined) {
    buttons.push(renderProviderButton("microsoft", "Continue with Microsoft", params));
  }

  const logoMarkup =
    logoUrl !== undefined
      ? `<img src="${escapeHtml(logoUrl)}" alt="${title}" class="logo" />`
      : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${title}</title>
  <link rel="stylesheet" href="${cssHref}" />
</head>
<body>
  <main class="card">
    ${logoMarkup}
    <h1>${title}</h1>
    <p class="subtitle">${subtitle}</p>
    <div class="providers">
      ${buttons.join("\n      ")}
    </div>
  </main>
</body>
</html>`;
}

/** Renders validated CSS for the Hosted Login Page served from `style-src 'self'` (SEC-007). */
export function renderHostedLoginCss(appConfig: AppConfig): string {
  const primary = safeHexColor(appConfig.branding?.primaryColor, "#2563eb");
  const background = safeHexColor(appConfig.branding?.backgroundColor, "#f8fafc");

  return `:root {
  --bg: ${background};
  --primary: ${primary};
}
* { box-sizing: border-box; }
body {
  margin: 0;
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  background: var(--bg);
  color: #0f172a;
  padding: 24px;
}
.card {
  width: 100%;
  max-width: 400px;
  background: #ffffff;
  border: 1px solid #e2e8f0;
  border-radius: 12px;
  padding: 32px;
  box-shadow: 0 10px 25px rgba(15, 23, 42, 0.08);
  text-align: center;
}
.logo {
  max-height: 48px;
  max-width: 180px;
  margin-bottom: 16px;
}
h1 {
  margin: 0 0 8px;
  font-size: 1.35rem;
}
.subtitle {
  margin: 0 0 24px;
  font-size: 0.92rem;
  color: #475569;
}
.providers {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.btn {
  width: 100%;
  padding: 12px 16px;
  border-radius: 8px;
  border: 1px solid #cbd5e1;
  background: #ffffff;
  color: #0f172a;
  font-size: 0.95rem;
  font-weight: 600;
  cursor: pointer;
}
.btn:hover {
  border-color: var(--primary);
  background: #f1f5f9;
}
.btn-google {
  border-color: var(--primary);
}
`;
}
