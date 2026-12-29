// Google の OpenID Connect で、ログインした人の `sub` を得る。
// 入口は https://accounts.google.com/.well-known/openid-configuration のもの。

export const GOOGLE_ISSUERS = [
  "https://accounts.google.com",
  "accounts.google.com",
];
export const GOOGLE_AUTHORIZE_ENDPOINT =
  "https://accounts.google.com/o/oauth2/v2/auth";
export const GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token";

export interface GoogleIdClaims {
  iss: string;
  aud: string;
  sub: string;
  exp: number;
  nonce?: string;
}

const encoder = new TextEncoder();

export function base64url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function base64urlDecode(value: string): string {
  const padded = value
    .replace(/-/g, "+")
    .replace(/_/g, "/")
    .padEnd(Math.ceil(value.length / 4) * 4, "=");
  const binary = atob(padded);
  return new TextDecoder().decode(
    Uint8Array.from(binary, (char) => char.charCodeAt(0)),
  );
}

export function randomToken(): string {
  return base64url(crypto.getRandomValues(new Uint8Array(32)));
}

export async function codeChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(verifier),
  );
  return base64url(new Uint8Array(digest));
}

export function googleAuthorizeUrl(options: {
  clientId: string;
  redirectUri: string;
  state: string;
  codeChallenge: string;
  nonce: string;
}): string {
  const url = new URL(GOOGLE_AUTHORIZE_ENDPOINT);
  url.search = new URLSearchParams({
    response_type: "code",
    client_id: options.clientId,
    redirect_uri: options.redirectUri,
    scope: "openid",
    state: options.state,
    code_challenge: options.codeChallenge,
    code_challenge_method: "S256",
    nonce: options.nonce,
  }).toString();
  return url.toString();
}

/**
 * 認可コードを Google のトークン窓口で ID トークンに替え、その中身を返す。
 * ID トークンの署名は確かめない。OpenID Connect Core 1.0 の 3.1.3.7 は、トークン窓口から TLS で
 * 直接受け取った ID トークンについて、署名の代わりに TLS のサーバー検証で発行者を確かめてよいとしている。
 */
export async function exchangeGoogleCode(
  tokenFetcher: Pick<Fetcher, "fetch">,
  options: {
    code: string;
    verifier: string;
    clientId: string;
    clientSecret: string;
    redirectUri: string;
  },
): Promise<GoogleIdClaims> {
  const response = await tokenFetcher.fetch(GOOGLE_TOKEN_ENDPOINT, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: options.code,
      code_verifier: options.verifier,
      client_id: options.clientId,
      client_secret: options.clientSecret,
      redirect_uri: options.redirectUri,
    }),
  });
  if (!response.ok)
    throw new Error(`Google token endpoint answered ${response.status}`);
  const body = await response.json<{ id_token?: string }>();
  if (!body.id_token) throw new Error("Google token response has no id_token");
  const payload = body.id_token.split(".")[1];
  if (!payload) throw new Error("Malformed id_token");
  return JSON.parse(base64urlDecode(payload)) as GoogleIdClaims;
}

/** ID トークンの中身が、このログインのために、このクライアントへ出されたものかを確かめる。問題があればその理由を返す。 */
export function checkIdClaims(
  claims: GoogleIdClaims,
  expected: { clientId: string; nonce: string; nowSeconds: number },
): string | null {
  if (!GOOGLE_ISSUERS.includes(claims.iss)) return "issuer";
  if (claims.aud !== expected.clientId) return "audience";
  if (typeof claims.exp !== "number" || claims.exp <= expected.nowSeconds)
    return "expired";
  if (claims.nonce !== expected.nonce) return "nonce";
  if (typeof claims.sub !== "string" || claims.sub === "") return "subject";
  return null;
}
