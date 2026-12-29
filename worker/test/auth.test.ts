import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createTestHarness } from "wrangler";

const ORIGIN = "http://localhost:8787";
const SYNC = `${ORIGIN}/sync`;
const MCP = `${ORIGIN}/mcp`;
const REDIRECT_URI = "obsidian://heist-auth";
const ALLOWED_SUB = "111111111111111111111";
const CLIENT_ID = "test-client.apps.googleusercontent.com";

const harness = createTestHarness({
  workers: [
    {
      configPath: "./wrangler.jsonc",
      env: "test",
      secrets: {
        GOOGLE_CLIENT_ID: CLIENT_ID,
        GOOGLE_CLIENT_SECRET: "test-secret",
        ALLOWED_GOOGLE_SUB: ALLOWED_SUB,
        CONSENT_SECRET: "test-consent-secret-that-is-long-enough-32",
      },
    },
    { configPath: "./test/fake-google/wrangler.jsonc" },
  ],
});
const worker = harness.getWorker("heist-test");

beforeAll(() => harness.listen());
afterAll(() => harness.close());

/** ブラウザの代わりに cookie を持ち回る。 */
class Jar {
  private cookies = new Map<string, string>();
  take(response: Response) {
    for (const line of response.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const index = pair.indexOf("=");
      const name = pair.slice(0, index);
      const value = pair.slice(index + 1);
      if (/max-age=0/i.test(line) || value === "") this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
  }
  header() {
    return [...this.cookies]
      .map(([name, value]) => `${name}=${value}`)
      .join("; ");
  }
}

async function s256(verifier: string) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier),
  );
  return btoa(String.fromCharCode(...new Uint8Array(digest)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

async function registerClient(redirectUri = REDIRECT_URI) {
  const response = await worker.fetch(`${ORIGIN}/oauth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      client_name: "Heist",
      redirect_uris: [redirectUri],
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
    }),
  });
  return { response, body: (await response.json()) as { client_id: string } };
}

/** 同意から Google の戻りまで歩き、クライアントへ戻るときの Location を返す。 */
async function signIn(options: {
  clientId: string;
  jar: Jar;
  sub: string;
  resource: string;
  scope: string;
}) {
  const verifier = crypto.randomUUID() + crypto.randomUUID();
  const authorizeUrl = new URL(`${ORIGIN}/authorize`);
  authorizeUrl.search = new URLSearchParams({
    response_type: "code",
    client_id: options.clientId,
    redirect_uri: REDIRECT_URI,
    scope: options.scope,
    state: "client-state",
    code_challenge: await s256(verifier),
    code_challenge_method: "S256",
    resource: options.resource,
  }).toString();

  let response = await worker.fetch(authorizeUrl, {
    redirect: "manual",
    headers: { Cookie: options.jar.header() },
  });
  options.jar.take(response);
  if (response.status === 200) {
    const html = await response.text();
    const handle = /name="handle" value="([^"]+)"/.exec(html)![1];
    const form = new URLSearchParams({ handle, decision: "approve" });
    for (const scope of options.scope.split(" ")) form.append("scope", scope);
    response = await worker.fetch(`${ORIGIN}/authorize`, {
      method: "POST",
      redirect: "manual",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: options.jar.header(),
      },
      body: form,
    });
    options.jar.take(response);
  }
  expect(response.status).toBe(302);
  const google = new URL(response.headers.get("Location")!);
  expect(google.origin + google.pathname).toBe(
    "https://accounts.google.com/o/oauth2/v2/auth",
  );
  expect(google.searchParams.get("client_id")).toBe(CLIENT_ID);
  expect(google.searchParams.get("redirect_uri")).toBe(`${ORIGIN}/callback`);

  const code = btoa(
    JSON.stringify({
      sub: options.sub,
      nonce: google.searchParams.get("nonce"),
    }),
  );
  const callback = new URL(`${ORIGIN}/callback`);
  callback.search = new URLSearchParams({
    code,
    state: google.searchParams.get("state")!,
  }).toString();
  const back = await worker.fetch(callback, {
    redirect: "manual",
    headers: { Cookie: options.jar.header() },
  });
  options.jar.take(back);
  return { back, verifier };
}

async function exchange(
  clientId: string,
  code: string,
  verifier: string,
  resource: string,
) {
  const response = await worker.fetch(`${ORIGIN}/oauth/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      client_id: clientId,
      code_verifier: verifier,
      resource,
    }),
  });
  expect(response.status).toBe(200);
  return (await response.json()) as {
    access_token: string;
    refresh_token?: string;
  };
}

describe("ログイン", () => {
  it("トークンが無ければ同期 API は 401 で、認可サーバーの場所を返す", async () => {
    const response = await worker.fetch(`${SYNC}/whoami`);
    expect(response.status).toBe(401);
    expect(response.headers.get("WWW-Authenticate")).toContain(
      "/.well-known/oauth-protected-resource/sync",
    );
  });

  it("obsidian:// の戻り先でクライアントを登録できる", async () => {
    const { response, body } = await registerClient();
    expect(response.status).toBe(201);
    expect(body.client_id).toBeTruthy();
  });

  it("許可した Google アカウントでログインし、同期 API を呼べる。2 回目は同意の画面を飛ばす", async () => {
    const { body } = await registerClient();
    const jar = new Jar();
    const { back, verifier } = await signIn({
      clientId: body.client_id,
      jar,
      sub: ALLOWED_SUB,
      resource: SYNC,
      scope: "vault:read vault:write offline_access",
    });
    expect(back.status).toBe(302);
    const location = new URL(back.headers.get("Location")!);
    expect(location.protocol).toBe("obsidian:");
    expect(location.searchParams.get("state")).toBe("client-state");
    const tokens = await exchange(
      body.client_id,
      location.searchParams.get("code")!,
      verifier,
      SYNC,
    );
    expect(tokens.refresh_token).toBeTruthy();

    const whoami = await worker.fetch(`${SYNC}/whoami`, {
      headers: { Authorization: `Bearer ${tokens.access_token}` },
    });
    expect(whoami.status).toBe(200);
    expect(await whoami.json()).toEqual({ sub: ALLOWED_SUB });

    // 同じブラウザで 2 回目: 同意を覚えているので、Google へまっすぐ行く。
    const again = await signIn({
      clientId: body.client_id,
      jar,
      sub: ALLOWED_SUB,
      resource: SYNC,
      scope: "vault:read vault:write offline_access",
    });
    expect(again.back.status).toBe(302);
  });

  it("ほかの Google アカウントは access_denied で断る", async () => {
    const { body } = await registerClient();
    const { back } = await signIn({
      clientId: body.client_id,
      jar: new Jar(),
      sub: "999999999999999999999",
      resource: SYNC,
      scope: "vault:read vault:write",
    });
    expect(back.status).toBe(302);
    const location = new URL(back.headers.get("Location")!);
    expect(location.protocol).toBe("obsidian:");
    expect(location.searchParams.get("error")).toBe("access_denied");
    expect(location.searchParams.get("code")).toBeNull();
  });

  it("MCP 用に出したトークンでは同期 API に入れない", async () => {
    const { body } = await registerClient();
    const { back, verifier } = await signIn({
      clientId: body.client_id,
      jar: new Jar(),
      sub: ALLOWED_SUB,
      resource: MCP,
      scope: "vault:read",
    });
    const code = new URL(back.headers.get("Location")!).searchParams.get(
      "code",
    )!;
    const tokens = await exchange(body.client_id, code, verifier, MCP);
    const response = await worker.fetch(`${SYNC}/whoami`, {
      headers: { Authorization: `Bearer ${tokens.access_token}` },
    });
    expect(response.status).toBe(401);
  });

  it("読むだけのトークンでは同期 API は 403 で、足りないスコープを返す", async () => {
    const { body } = await registerClient();
    const { back, verifier } = await signIn({
      clientId: body.client_id,
      jar: new Jar(),
      sub: ALLOWED_SUB,
      resource: SYNC,
      scope: "vault:read",
    });
    const code = new URL(back.headers.get("Location")!).searchParams.get(
      "code",
    )!;
    const tokens = await exchange(body.client_id, code, verifier, SYNC);
    const response = await worker.fetch(`${SYNC}/whoami`, {
      headers: { Authorization: `Bearer ${tokens.access_token}` },
    });
    expect(response.status).toBe(403);
    expect(response.headers.get("WWW-Authenticate")).toContain(
      "insufficient_scope",
    );
  });
});
