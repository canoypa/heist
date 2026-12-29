import {
  AuthorizationError,
  CimdFetchError,
  OAuthAuthorizationServer,
  OAuthResourceServer,
  authorizationErrorRedirect,
  insufficientScope,
  type AuthRequest,
  type OAuthHelpers,
  type OAuthResourceHandler,
} from "@cloudflare/workers-oauth-provider";
import { env } from "cloudflare:workers";
import { Hono, type Context } from "hono";

import {
  checkIdClaims,
  codeChallenge,
  exchangeGoogleCode,
  googleAuthorizeUrl,
  randomToken,
} from "./google";
import { consentPage, escapeHtml, messagePage } from "./pages";

declare global {
  namespace Cloudflare {
    // `import { env } from 'cloudflare:workers'` の型を、この Worker の Env にする。
    interface Env extends WorkerEnv {}
  }
}

type WorkerEnv = Env;

export interface Env {
  ORIGIN: string;
  OAUTH_KV: KVNamespace;
  VAULT: R2Bucket;
  GOOGLE_CLIENT_ID: string;
  GOOGLE_CLIENT_SECRET: string;
  /** 通す Google アカウントの `sub`。未設定のあいだは誰も通さない。 */
  ALLOWED_GOOGLE_SUB?: string;
  /** 同意を覚えておく cookie の署名鍵（32 文字以上）。 */
  CONSENT_SECRET: string;
  /** テストでだけ束ねる、偽の Google のトークン窓口。 */
  GOOGLE_TOKEN?: Fetcher;
}

export interface Props {
  sub: string;
}

const ORIGIN = env.ORIGIN;
const SYNC_RESOURCE = `${ORIGIN}/sync`;
const MCP_RESOURCE = `${ORIGIN}/mcp`;
const CALLBACK_URI = `${ORIGIN}/callback`;
const SCOPES = ["vault:read", "vault:write", "offline_access"];
const DAY = 24 * 60 * 60;

const authorizationServer = new OAuthAuthorizationServer<Env>({
  issuer: ORIGIN,
  resources: [SYNC_RESOURCE, MCP_RESOURCE],
  scopesSupported: SCOPES,
  // Claude のコネクタは Client ID Metadata Document で名乗る。
  clientIdMetadataDocumentEnabled: true,
  // 同期プラグインは端末ごとに動的登録し、戻り先を obsidian:// にする。
  clientRegistrationEndpoint: "/oauth/register",
  allowPrivateUseRedirectUris: true,
  // 同期プラグインが使っているあいだはログインを保ち、90 日使わなければ切る。
  refreshTokenTTL: 90 * DAY,
  refreshTokenIdleTTL: 90 * DAY,
});

const validateLocally = (workerEnv: Env) => (resource: string, token: string) =>
  authorizationServer.validateToken(resource, token, workerEnv);

const syncHandler: OAuthResourceHandler<Env, Props> = {
  async fetch(request, _env, ctx) {
    // 同期は書き込みと削除をするので、読む・書くの両方が要る。
    const needed = ["vault:read", "vault:write"];
    if (!needed.every((scope) => ctx.auth.scope.includes(scope)))
      return insufficientScope(ctx.auth, needed);
    const path = new URL(request.url).pathname;
    if (path === "/sync/whoami" && request.method === "GET")
      return Response.json({ sub: ctx.props.sub });
    return new Response("Not found", { status: 404 });
  },
};

const mcpHandler: OAuthResourceHandler<Env, Props> = {
  async fetch(_request, _env, ctx) {
    if (!ctx.auth.scope.includes("vault:read"))
      return insufficientScope(ctx.auth, ["vault:read"]);
    return new Response("MCP is not implemented yet", { status: 501 });
  },
};

const syncServer = new OAuthResourceServer<Env, Props>({
  resourceMetadata: {
    resource: SYNC_RESOURCE,
    authorization_servers: [ORIGIN],
  },
  requiredScopes: ["vault:read", "vault:write"],
  validateToken: validateLocally,
  handler: syncHandler,
});

const mcpServer = new OAuthResourceServer<Env, Props>({
  resourceMetadata: { resource: MCP_RESOURCE, authorization_servers: [ORIGIN] },
  requiredScopes: ["vault:read"],
  validateToken: validateLocally,
  handler: mcpHandler,
});

interface UpstreamData {
  verifier: string;
  nonce: string;
}

function renderAuthorizationError(error: unknown): Response {
  if (error instanceof AuthorizationError && error.redirectTo)
    return Response.redirect(error.redirectTo, 302);
  if (error instanceof AuthorizationError) {
    return messagePage(
      "ログインを続けられません",
      `<p>${escapeHtml(error.description ?? error.message)}</p>`,
      400,
    );
  }
  if (error instanceof CimdFetchError) {
    return messagePage(
      "アプリを確かめられません",
      "<p>このアプリの情報を取得できませんでした。</p>",
      400,
    );
  }
  throw error;
}

async function startGoogleSignIn(
  oauth: OAuthHelpers,
  request: AuthRequest,
  headers: Headers,
  workerEnv: Env,
) {
  const verifier = randomToken();
  const nonce = randomToken();
  const { state, headers: upstreamHeaders } = await oauth.beginUpstream(
    request,
    {
      data: { verifier, nonce } satisfies UpstreamData,
      headers,
    },
  );
  upstreamHeaders.set(
    "Location",
    googleAuthorizeUrl({
      clientId: workerEnv.GOOGLE_CLIENT_ID,
      redirectUri: CALLBACK_URI,
      state,
      codeChallenge: await codeChallenge(verifier),
      nonce,
    }),
  );
  return new Response(null, { status: 302, headers: upstreamHeaders });
}

/** 同意を覚えていれば Google へ、そうでなければ同意の画面を出す。 */
async function showConsent(
  request: Request,
  workerEnv: Env,
): Promise<Response> {
  const oauth = authorizationServer.getOAuthApi(workerEnv);
  try {
    const authRequest = await oauth.parseAuthRequest(request);
    if (
      await oauth.isConsentRemembered(request, authRequest, {
        secret: workerEnv.CONSENT_SECRET,
      })
    ) {
      return await startGoogleSignIn(
        oauth,
        authRequest,
        new Headers(),
        workerEnv,
      );
    }
    const details = await oauth.describeConsent(authRequest);
    const consent = await oauth.beginConsent(authRequest);
    consent.headers.set("Content-Type", "text/html; charset=utf-8");
    return new Response(consentPage(details, consent.handle), {
      headers: consent.headers,
    });
  } catch (error) {
    return renderAuthorizationError(error);
  }
}

/** 同意の画面の答えを受ける。 */
async function decideConsent(
  request: Request,
  workerEnv: Env,
): Promise<Response> {
  const oauth = authorizationServer.getOAuthApi(workerEnv);
  try {
    const form = await request.formData();
    const handle = form.get("handle");
    if (typeof handle !== "string")
      return messagePage("ログインを続けられません", "", 400);
    if (form.get("decision") !== "approve") {
      const denied = await oauth.denyConsent(request, handle);
      return new Response(null, { status: 302, headers: denied.headers });
    }
    const approved = await oauth.approveConsent(request, handle, {
      scope: form.getAll("scope").filter((scope) => typeof scope === "string"),
      remember: { secret: workerEnv.CONSENT_SECRET },
    });
    return await startGoogleSignIn(
      oauth,
      approved.request,
      approved.headers,
      workerEnv,
    );
  } catch (error) {
    return renderAuthorizationError(error);
  }
}

async function callback(request: Request, workerEnv: Env): Promise<Response> {
  const oauth = authorizationServer.getOAuthApi(workerEnv);
  let resumed;
  try {
    resumed = await oauth.finishUpstream<UpstreamData>(request);
  } catch (error) {
    return renderAuthorizationError(error);
  }
  const { request: original, data, headers } = resumed;
  const deny = (description: string) => {
    headers.set(
      "Location",
      authorizationErrorRedirect(original, "access_denied", description),
    );
    return new Response(null, { status: 302, headers });
  };

  const params = new URL(request.url).searchParams;
  const code = params.get("code");
  if (params.get("error") || !code)
    return deny("Google sign-in was not completed");

  const claims = await exchangeGoogleCode(
    workerEnv.GOOGLE_TOKEN ?? { fetch: (input, init) => fetch(input, init) },
    {
      code,
      verifier: data.verifier,
      clientId: workerEnv.GOOGLE_CLIENT_ID,
      clientSecret: workerEnv.GOOGLE_CLIENT_SECRET,
      redirectUri: CALLBACK_URI,
    },
  );
  const problem = checkIdClaims(claims, {
    clientId: workerEnv.GOOGLE_CLIENT_ID,
    nonce: data.nonce,
    nowSeconds: Math.floor(Date.now() / 1000),
  });
  if (problem) return deny(`Invalid Google ID token (${problem})`);

  if (!workerEnv.ALLOWED_GOOGLE_SUB) {
    // 初めて設定するときに、自分の sub を知るための画面。誰も通さない。
    return messagePage(
      "通すアカウントが設定されていません",
      `<p>この Google アカウントの sub は <code>${escapeHtml(claims.sub)}</code> です。` +
        "これを Worker の secret <code>ALLOWED_GOOGLE_SUB</code> に入れると、このアカウントだけが通ります。</p>",
      403,
    );
  }
  if (claims.sub !== workerEnv.ALLOWED_GOOGLE_SUB)
    return deny("This Google account is not allowed");

  const { redirectTo } = await oauth.completeAuthorization({
    request: original,
    userId: claims.sub,
    metadata: {},
    scope: original.scope.filter((scope) => SCOPES.includes(scope)),
    props: { sub: claims.sub } satisfies Props,
  });
  headers.set("Location", redirectTo);
  return new Response(null, { status: 302, headers });
}

const app = new Hono<{ Bindings: Env }>();

// Hono は Workers から受けた ctx をそのまま持つが、型は Hono が自分で定めた狭いものになっている。
const workersCtx = (c: Context<{ Bindings: Env }>) =>
  c.executionCtx as ExecutionContext;

app.get("/authorize", (c) => showConsent(c.req.raw, c.env));
app.post("/authorize", (c) => decideConsent(c.req.raw, c.env));
app.get("/callback", (c) => callback(c.req.raw, c.env));

// 保護リソースは、その URL の下と RFC 9728 のメタデータを OAuthResourceServer がまとめて受ける。
for (const [base, server] of [
  ["/sync", syncServer],
  ["/mcp", mcpServer],
] as const) {
  const toServer = (c: Context<{ Bindings: Env }>) =>
    server.fetch(c.req.raw, c.env, workersCtx(c));
  app.all(base, toServer);
  app.all(`${base}/*`, toServer);
  app.all(`/.well-known/oauth-protected-resource${base}`, toServer);
}

// 発見・トークン・取り消し・動的登録はライブラリが受ける。
app.all("*", (c) => authorizationServer.fetch(c.req.raw, c.env, workersCtx(c)));

export default app;
