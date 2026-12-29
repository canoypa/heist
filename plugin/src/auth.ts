import { requestUrl } from "obsidian";

/** Obsidian が obsidian://<action> で受ける action。OAuth の戻り先になる。 */
export const CALLBACK_ACTION = "heist-auth";
export const REDIRECT_URI = `obsidian://${CALLBACK_ACTION}`;
export const SCOPE = "vault:read vault:write offline_access";

export interface Tokens {
  accessToken: string;
  refreshToken?: string;
  /** ミリ秒。少し早めに切れたものとして扱う。 */
  expiresAt: number;
}

export interface PendingLogin {
  state: string;
  verifier: string;
  clientId: string;
}

export interface AuthState {
  serverUrl: string;
  clientId?: string;
  /** 登録したときの serverUrl。変わったら登録し直す。 */
  clientRegisteredFor?: string;
  tokens?: Tokens;
  pending?: PendingLogin;
}

function base64url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function randomToken(): string {
  return base64url(crypto.getRandomValues(new Uint8Array(32)));
}

async function s256(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier),
  );
  return base64url(new Uint8Array(digest));
}

export function normalizeServerUrl(value: string): string {
  return value.trim().replace(/\/+$/, "");
}

export const syncResource = (serverUrl: string) => `${serverUrl}/sync`;

async function registerClient(serverUrl: string): Promise<string> {
  const response = await requestUrl({
    url: `${serverUrl}/oauth/register`,
    method: "POST",
    contentType: "application/json",
    body: JSON.stringify({
      client_name: "Heist",
      redirect_uris: [REDIRECT_URI],
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
    }),
    throw: false,
  });
  if (response.status !== 201 && response.status !== 200) {
    throw new Error(`クライアントの登録に失敗しました（${response.status}）`);
  }
  return (response.json as { client_id: string }).client_id;
}

/** ログインを始める。ブラウザで開く URL を返し、戻りを照らすための値を state に残す。 */
export async function beginLogin(state: AuthState): Promise<string> {
  const serverUrl = normalizeServerUrl(state.serverUrl);
  if (!serverUrl) throw new Error("サーバーの URL を設定してください");
  if (!state.clientId || state.clientRegisteredFor !== serverUrl) {
    state.clientId = await registerClient(serverUrl);
    state.clientRegisteredFor = serverUrl;
  }
  const pending: PendingLogin = {
    state: randomToken(),
    verifier: randomToken(),
    clientId: state.clientId,
  };
  state.pending = pending;
  const url = new URL(`${serverUrl}/authorize`);
  url.search = new URLSearchParams({
    response_type: "code",
    client_id: pending.clientId,
    redirect_uri: REDIRECT_URI,
    scope: SCOPE,
    state: pending.state,
    code_challenge: await s256(pending.verifier),
    code_challenge_method: "S256",
    resource: syncResource(serverUrl),
  }).toString();
  return url.toString();
}

async function tokenRequest(
  serverUrl: string,
  body: Record<string, string>,
): Promise<Tokens> {
  const response = await requestUrl({
    url: `${serverUrl}/oauth/token`,
    method: "POST",
    contentType: "application/x-www-form-urlencoded",
    body: new URLSearchParams(body).toString(),
    throw: false,
  });
  if (response.status !== 200) {
    const error =
      (response.json as { error?: string } | undefined)?.error ??
      response.status;
    throw new Error(`トークンを受け取れませんでした（${error}）`);
  }
  const json = response.json as {
    access_token: string;
    refresh_token?: string;
    expires_in?: number;
  };
  return {
    accessToken: json.access_token,
    refreshToken: json.refresh_token,
    expiresAt: Date.now() + Math.max(0, (json.expires_in ?? 3600) - 60) * 1000,
  };
}

/** obsidian://heist-auth の戻りを受けて、トークンに替える。 */
export async function finishLogin(
  state: AuthState,
  params: Record<string, string>,
): Promise<void> {
  const pending = state.pending;
  if (!pending || params.state !== pending.state)
    throw new Error("このログインは始めたものと一致しません");
  state.pending = undefined;
  if (params.error)
    throw new Error(`ログインできませんでした（${params.error}）`);
  if (!params.code) throw new Error("認可コードがありません");
  const serverUrl = normalizeServerUrl(state.serverUrl);
  state.tokens = await tokenRequest(serverUrl, {
    grant_type: "authorization_code",
    code: params.code,
    redirect_uri: REDIRECT_URI,
    client_id: pending.clientId,
    code_verifier: pending.verifier,
    resource: syncResource(serverUrl),
  });
}

/** 使えるアクセストークンを返す。切れていれば更新する。更新できなければ undefined（ログインし直す）。 */
export async function accessToken(
  state: AuthState,
): Promise<string | undefined> {
  const tokens = state.tokens;
  if (!tokens) return undefined;
  if (Date.now() < tokens.expiresAt) return tokens.accessToken;
  if (!tokens.refreshToken || !state.clientId) return undefined;
  const serverUrl = normalizeServerUrl(state.serverUrl);
  try {
    state.tokens = await tokenRequest(serverUrl, {
      grant_type: "refresh_token",
      refresh_token: tokens.refreshToken,
      client_id: state.clientId,
      resource: syncResource(serverUrl),
    });
  } catch {
    state.tokens = undefined;
    return undefined;
  }
  return state.tokens.accessToken;
}
